"""ScopePolicy path projection, scratchpad isolation, and artifact access control."""

from __future__ import annotations

import json
import re
from collections.abc import Mapping, Sequence
from typing import Any

from ctx_handoff.core.canonical import canonical_bytes
from ctx_handoff.core.errors import ScopeAccessDeniedError
from ctx_handoff.generated import ArtifactPointer, ScopePolicy, ScratchEvent
from ctx_handoff.policy.redactor import REDACTED_DROP, PiiRedactor, parse_rule_path

_INDEX_SUFFIX_RE = re.compile(r"\[\d+\]$")


def _normalize_segments(raw_path: str) -> tuple[bool, tuple[str, ...]]:
    is_desc, segs = parse_rule_path(raw_path)
    cleaned = tuple(_INDEX_SUFFIX_RE.sub("", s) for s in segs if s)
    return is_desc, cleaned


def _path_matches(
    current: tuple[str, ...],
    rules: Sequence[tuple[bool, tuple[str, ...]]],
) -> bool:
    for is_desc, segs in rules:
        if not segs:
            continue
        if is_desc:
            if len(current) >= len(segs) and current[-len(segs) :] == segs:
                return True
        else:
            if current == segs:
                return True
    return False


def _path_allowed(
    current: tuple[str, ...],
    allow_rules: Sequence[tuple[bool, tuple[str, ...]]],
) -> tuple[bool, bool]:
    """Return (exact_or_subtree_allowed, prefix_of_allowed_path)."""
    if not allow_rules:
        return True, True
    exact = False
    prefix = False
    for is_desc, segs in allow_rules:
        if not segs:
            return True, True
        if is_desc:
            if len(current) >= len(segs) and segs in (
                current[i : i + len(segs)] for i in range(len(current) - len(segs) + 1)
            ):
                exact = True
            prefix = True
            continue
        if len(current) >= len(segs) and current[: len(segs)] == segs:
            exact = True
        if len(current) < len(segs) and segs[: len(current)] == current:
            prefix = True
    return exact, prefix


def _has_possible_descendant_deny(
    current: tuple[str, ...],
    deny_rules: Sequence[tuple[bool, tuple[str, ...]]],
) -> bool:
    for is_desc, segs in deny_rules:
        if not segs:
            continue
        if is_desc:
            return True
        if len(segs) > len(current) and segs[: len(current)] == current:
            return True
    return False


def _filter_paths(
    node: Any,
    current: tuple[str, ...],
    allow_rules: Sequence[tuple[bool, tuple[str, ...]]],
    deny_rules: Sequence[tuple[bool, tuple[str, ...]]],
) -> Any:
    if _path_matches(current, deny_rules):
        return _DROP

    exact_ok, prefix_ok = _path_allowed(current, allow_rules)
    if current and not exact_ok and not prefix_ok:
        return _DROP

    if exact_ok and not _has_possible_descendant_deny(current, deny_rules):
        return node

    if isinstance(node, Mapping):
        out: dict[str, Any] = {}
        for k, v in node.items():
            child_path = (*current, str(k))
            filtered = _filter_paths(v, child_path, allow_rules, deny_rules)
            if filtered is not _DROP:
                out[str(k)] = filtered
        if current and not exact_ok and not out:
            return _DROP
        return out

    if isinstance(node, list):
        out_list: list[Any] = []
        for item in node:
            filtered = _filter_paths(item, current, allow_rules, deny_rules)
            if filtered is not _DROP:
                out_list.append(filtered)
        return out_list

    return node


_DROP = object()


def project_state(
    state: Mapping[str, Any],
    policy: ScopePolicy,
    hmac_key: bytes,
) -> tuple[dict[str, Any], int]:
    """Project state tree through ScopePolicy allow/deny paths and PII redaction."""
    allow_rules = [_normalize_segments(p) for p in policy.allow_paths]
    deny_rules = [_normalize_segments(p) for p in policy.deny_paths]
    filtered = _filter_paths(dict(state), (), allow_rules, deny_rules)
    projected_dict: dict[str, Any] = {} if filtered is _DROP else filtered
    redactor = PiiRedactor(policy, hmac_key)
    redacted, count = redactor.redact(projected_dict)
    return dict(redacted), count


def project_scratch(
    events: Sequence[ScratchEvent],
    branch: str,
    policy: ScopePolicy,
    hmac_key: bytes,
) -> tuple[list[ScratchEvent], int]:
    """Filter scratchpad events to caller branch and redact each event payload."""
    allow_rules = [_normalize_segments(p) for p in policy.allow_paths]
    deny_rules = [_normalize_segments(p) for p in policy.deny_paths]
    redactor = PiiRedactor(policy, hmac_key)

    projected: list[ScratchEvent] = []
    for ev in events:
        if ev.branch != branch:
            continue
        filtered = _filter_paths(ev.payload, (), allow_rules, deny_rules)
        clean_payload: dict[str, Any] = {} if filtered is _DROP else dict(filtered)
        redacted_payload, _ = redactor.redact(clean_payload)
        projected.append(ev.model_copy(update={"payload": dict(redacted_payload)}))
    return projected, redactor.redactions_count


def check_artifact_access(pointer: ArtifactPointer, policy: ScopePolicy) -> None:
    """Enforce ScopePolicy over artifact:// claim-check dereferencing (prevent confused deputy)."""
    if not policy.allow_artifacts:
        raise ScopeAccessDeniedError(
            f"Policy {policy.policy_id!r} forbids artifact resolution",
            details={"policy_id": policy.policy_id, "uri": pointer.uri},
        )
    _, origin_segs = _normalize_segments(pointer.origin_path)
    if not origin_segs:
        return
    deny_rules = [_normalize_segments(p) for p in policy.deny_paths]
    if _path_matches(origin_segs, deny_rules) or any(
        not is_desc and segs and origin_segs[: len(segs)] == segs for is_desc, segs in deny_rules
    ):
        raise ScopeAccessDeniedError(
            f"Artifact origin path {pointer.origin_path!r} is denied by policy",
            details={"origin_path": pointer.origin_path, "uri": pointer.uri},
        )
    allow_rules = [_normalize_segments(p) for p in policy.allow_paths]
    exact_ok = True
    if allow_rules:
        exact_ok, prefix_ok = _path_allowed(origin_segs, allow_rules)
        if not exact_ok and not prefix_ok:
            raise ScopeAccessDeniedError(
                f"Artifact origin path {pointer.origin_path!r} is outside allow_paths",
                details={"origin_path": pointer.origin_path, "uri": pointer.uri},
            )
    if pointer.media_type != "application/json" and (
        _has_possible_descendant_deny(origin_segs, deny_rules) or (allow_rules and not exact_ok)
    ):
        raise ScopeAccessDeniedError(
            f"Opaque artifact at {pointer.origin_path!r} cannot be sub-path filtered",
            details={
                "origin_path": pointer.origin_path,
                "media_type": pointer.media_type,
                "uri": pointer.uri,
            },
        )


def _rule_targets_path_or_descendant(
    raw_rule_path: str,
    origin_segs: tuple[str, ...],
) -> bool:
    is_desc, segs = _normalize_segments(raw_rule_path)
    if not segs:
        return False
    if is_desc:
        return True
    if not origin_segs:
        return True
    n = min(len(origin_segs), len(segs))
    return origin_segs[:n] == segs[:n]


def _has_applicable_redaction_rule(
    origin_segs: tuple[str, ...],
    policy: ScopePolicy,
) -> bool:
    for p in policy.mask_paths:
        if _rule_targets_path_or_descendant(p, origin_segs):
            return True
    for p in policy.tokenize_pii:
        if _rule_targets_path_or_descendant(p, origin_segs):
            return True
    for rule in policy.redaction_rules:
        if _rule_targets_path_or_descendant(rule.path, origin_segs):
            return True
    return False


def project_artifact_payload(
    payload: bytes,
    pointer: ArtifactPointer,
    policy: ScopePolicy,
    hmac_key: bytes,
) -> tuple[bytes, int]:
    """Project and PII-redact dereferenced artifact bytes under caller ScopePolicy."""
    if (
        not policy.deny_paths
        and not policy.allow_paths
        and not policy.mask_paths
        and not policy.tokenize_pii
        and not policy.redaction_rules
        and not policy.enable_regex_pii_scan
    ):
        return payload, 0

    _, origin_segs = _normalize_segments(pointer.origin_path)
    allow_rules = [_normalize_segments(p) for p in policy.allow_paths]
    deny_rules = [_normalize_segments(p) for p in policy.deny_paths]
    exact_ok = True
    if allow_rules:
        exact_ok, _ = _path_allowed(origin_segs, allow_rules)

    if pointer.media_type == "application/json":
        parsed: Any
        is_json = True
        try:
            parsed = json.loads(payload.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            is_json = False

        if not is_json:
            if (origin_segs and _has_possible_descendant_deny(origin_segs, deny_rules)) or (
                origin_segs and allow_rules and not exact_ok
            ):
                raise ScopeAccessDeniedError(
                    f"Malformed JSON artifact at {pointer.origin_path!r} "
                    "cannot be sub-path filtered",
                    details={"origin_path": pointer.origin_path, "uri": pointer.uri},
                )
        else:
            filtered = _filter_paths(parsed, origin_segs, allow_rules, deny_rules)
            if filtered is _DROP:
                raise ScopeAccessDeniedError(
                    "Artifact payload fully denied by ScopePolicy",
                    details={"origin_path": pointer.origin_path, "uri": pointer.uri},
                )
            redactor = PiiRedactor(policy, hmac_key)
            redacted, count = redactor.redact_at_path(filtered, origin_segs)
            if redacted is REDACTED_DROP:
                raise ScopeAccessDeniedError(
                    "Artifact payload dropped by redaction rule",
                    details={"origin_path": pointer.origin_path, "uri": pointer.uri},
                )
            if count == 0 and filtered == parsed:
                return payload, 0
            return canonical_bytes(redacted), count

    if pointer.media_type.startswith("text/") or pointer.media_type == "application/json":
        text = payload.decode("utf-8", errors="replace")
        redactor = PiiRedactor(policy, hmac_key)
        redacted_text, count = redactor.redact_at_path(text, origin_segs)
        if redacted_text is REDACTED_DROP:
            raise ScopeAccessDeniedError(
                "Artifact payload dropped by redaction rule",
                details={"origin_path": pointer.origin_path, "uri": pointer.uri},
            )
        if count > 0:
            return str(redacted_text).encode("utf-8"), count
        return payload, 0

    if _has_applicable_redaction_rule(origin_segs, policy):
        raise ScopeAccessDeniedError(
            f"Binary artifact at {pointer.origin_path!r} cannot be field-redacted",
            details={
                "origin_path": pointer.origin_path,
                "media_type": pointer.media_type,
                "uri": pointer.uri,
            },
        )
    return payload, 0
