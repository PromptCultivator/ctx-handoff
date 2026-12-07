"""Tier-1 claim-check artifact:// offloader replacing oversized values with pointers."""

from __future__ import annotations

import copy
from collections.abc import Mapping, Sequence
from typing import Any

from ctx_handoff.core.canonical import artifact_uri, canonical_bytes, compute_artifact_id
from ctx_handoff.generated import ArtifactPointer, ScopePolicy
from ctx_handoff.store.base import ContextStore


def is_artifact_pointer_dict(value: Any) -> bool:
    """Return True if value already matches an ArtifactPointer envelope."""
    if not isinstance(value, Mapping):
        return False
    uri = value.get("uri")
    sha = value.get("sha256")
    size = value.get("byte_size")
    return (
        isinstance(uri, str)
        and uri.startswith("artifact://sha256/")
        and isinstance(sha, str)
        and isinstance(size, int)
    )


def contains_artifact_pointer(node: Any) -> bool:
    """Return True if node is or recursively contains any ArtifactPointer dict."""
    if is_artifact_pointer_dict(node):
        return True
    if isinstance(node, Mapping):
        return any(contains_artifact_pointer(v) for v in node.values())
    if isinstance(node, list):
        return any(contains_artifact_pointer(item) for item in node)
    return False


def collect_artifact_uris(node: Any) -> set[str]:
    """Collect all artifact:// URIs present anywhere inside node."""
    uris: set[str] = set()

    def walk(cur: Any) -> None:
        if is_artifact_pointer_dict(cur):
            uri = cur.get("uri")
            if isinstance(uri, str):
                uris.add(uri)
            return
        if isinstance(cur, Mapping):
            for v in cur.values():
                walk(v)
        elif isinstance(cur, list):
            for item in cur:
                walk(item)

    walk(node)
    return uris


def effective_tier0_paths(
    policy: ScopePolicy,
    extra_required_paths: Sequence[str] = (),
) -> list[str]:
    """Return deduplicated Tier-0 protected paths across pinned, required, and priority=0."""
    seen: set[str] = set()
    out: list[str] = []
    sources: list[str] = [
        *policy.pinned_paths,
        *policy.required_paths,
        *(path for path, tier in policy.field_priorities.items() if tier == 0),
        *extra_required_paths,
    ]
    for path in sources:
        if path and path not in seen:
            seen.add(path)
            out.append(path)
    return out


def _schema_hint(value: Any) -> str:
    if isinstance(value, Mapping):
        keys = sorted(str(k) for k in value)[:6]
        return f"object(keys={','.join(keys)})"
    if isinstance(value, list):
        return f"array(len={len(value)})"
    if isinstance(value, str):
        return f"string(len={len(value)})"
    return type(value).__name__


def _build_pointer(
    raw_bytes: bytes,
    origin_path: str,
    created_by: str,
    value: Any,
    preview_bytes: int,
) -> ArtifactPointer:
    sha = compute_artifact_id(raw_bytes)
    preview_slice = raw_bytes[:preview_bytes].decode("utf-8", errors="replace")
    return ArtifactPointer(
        uri=artifact_uri(sha),
        sha256=sha,
        byte_size=len(raw_bytes),
        media_type="application/json",
        schema_hint=_schema_hint(value),
        preview=preview_slice,
        origin_path=origin_path,
        created_by=created_by,
    )


def _normalize_pinned(pinned_paths: Sequence[str]) -> set[tuple[str, ...]]:
    out: set[tuple[str, ...]] = set()
    for p in pinned_paths:
        cleaned = p.removeprefix("$.")
        segs = tuple(s for s in cleaned.split(".") if s)
        if segs:
            out.add(segs)
    return out


def _is_pinned(path_segs: tuple[str, ...], pinned: set[tuple[str, ...]]) -> bool:
    return any(
        path_segs == p
        or (len(path_segs) > len(p) and path_segs[: len(p)] == p)
        or (len(path_segs) < len(p) and p[: len(path_segs)] == path_segs)
        for p in pinned
    )


def offload_large_values(
    state: Mapping[str, Any],
    store: ContextStore,
    policy: ScopePolicy,
    *,
    created_by: str = "system",
    threshold_override: int | None = None,
    protected_paths: Sequence[str] | None = None,
) -> tuple[dict[str, Any], list[ArtifactPointer]]:
    """Offload non-pinned values exceeding threshold_bytes into CAS artifacts."""
    threshold = (
        threshold_override if threshold_override is not None else policy.artifact_threshold_bytes
    )
    pinned = _normalize_pinned(
        protected_paths if protected_paths is not None else effective_tier0_paths(policy)
    )
    offloaded: list[ArtifactPointer] = []

    def walk(node: Any, segs: tuple[str, ...]) -> Any:
        if isinstance(node, Mapping):
            if is_artifact_pointer_dict(node):
                return copy.deepcopy(dict(node))
            out: dict[str, Any] = {}
            for k, v in node.items():
                key = str(k)
                child_segs = (*segs, key)
                child_path = "$." + ".".join(child_segs)
                pinned_exact_or_sub = any(
                    child_segs == p or (len(child_segs) > len(p) and child_segs[: len(p)] == p)
                    for p in pinned
                )
                if pinned_exact_or_sub:
                    out[key] = copy.deepcopy(v)
                    continue

                if not is_artifact_pointer_dict(v):
                    # Scalar primitives (<64B) cannot exceed threshold >= 64; skip canonical_bytes.
                    if v is None or isinstance(v, (bool, int, float)):
                        out[key] = v
                        continue
                    if isinstance(v, str) and (len(v) * 4 + 2) <= threshold:
                        out[key] = v
                        continue
                    # Descend into small lists (<= 32 items, e.g. message histories) first so
                    # individual bulky tool outputs offload without hiding list structure.
                    descend_list = isinstance(v, list) and len(v) <= 32
                    compacted_v = walk(v, child_segs) if descend_list else v
                    raw_bytes = canonical_bytes(compacted_v)
                    if (
                        len(raw_bytes) > threshold
                        and not _is_pinned(child_segs, pinned)
                        and not contains_artifact_pointer(compacted_v)
                    ):
                        ptr = _build_pointer(
                            raw_bytes,
                            origin_path=child_path,
                            created_by=created_by,
                            value=compacted_v,
                            preview_bytes=policy.artifact_preview_bytes,
                        )
                        store.put_artifact(ptr, raw_bytes)
                        offloaded.append(ptr)
                        out[key] = ptr.model_dump(mode="json")
                        continue
                    if descend_list:
                        out[key] = compacted_v
                        continue
                out[key] = walk(v, child_segs)
            return out
        if isinstance(node, list):
            return [
                item
                if (
                    item is None
                    or isinstance(item, (bool, int, float))
                    or (isinstance(item, str) and (len(item) * 4 + 2) <= threshold)
                )
                else walk(item, segs)
                for item in node
            ]
        return copy.deepcopy(node)

    compacted = walk(state, ())
    return dict(compacted), offloaded
