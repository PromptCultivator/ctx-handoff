"""Tiered token-budgeted compaction engine (Tier 1 offload, Tier 2 retry prune, Tier 3 hook)."""

from __future__ import annotations

import copy
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from ctx_handoff.compactor.offloader import (
    collect_artifact_uris,
    contains_artifact_pointer,
    effective_tier0_paths,
    is_artifact_pointer_dict,
    offload_large_values,
)
from ctx_handoff.compactor.token_counter import TokenCounter
from ctx_handoff.core.canonical import canonical_bytes
from ctx_handoff.core.errors import BudgetExceededError
from ctx_handoff.generated import ArtifactPointer, ScopePolicy, ScratchEvent
from ctx_handoff.store.base import ContextStore

SummarizerHook = Callable[[dict[str, Any], int], dict[str, Any]]


@dataclass(frozen=True, slots=True)
class CompactionResult:
    """Output of tiered context compaction."""

    state: dict[str, Any]
    scratch: list[ScratchEvent]
    tokens_before: int
    tokens_after: int
    offloaded_artifacts: tuple[ArtifactPointer, ...]


def _extract_pinned_only(
    state: Mapping[str, Any],
    pinned_paths: Sequence[str],
) -> dict[str, Any]:
    """Return subset of state containing only pinned fields for hard ceiling validation."""
    if not pinned_paths:
        return {}
    targets = [tuple(s for s in p.removeprefix("$.").split(".") if s) for p in pinned_paths]
    targets = [t for t in targets if t]
    if not targets:
        return {}

    def walk(node: Any, segs: tuple[str, ...]) -> Any:
        if any(segs == t or (len(segs) > len(t) and segs[: len(t)] == t) for t in targets):
            return copy.deepcopy(node)
        if isinstance(node, Mapping):
            out: dict[str, Any] = {}
            for k, v in node.items():
                child = (*segs, str(k))
                if any(
                    child == t
                    or (len(child) < len(t) and t[: len(child)] == child)
                    or (len(child) > len(t) and child[: len(t)] == t)
                    for t in targets
                ):
                    sub = walk(v, child)
                    if sub is not None:
                        out[str(k)] = sub
            return out if (out or not segs) else None
        return None

    res = walk(state, ())
    return dict(res) if isinstance(res, Mapping) else {}


def _prune_dead_retries(
    events: Sequence[ScratchEvent],
    keep_last_n_turns: int,
) -> list[ScratchEvent]:
    """Evict failed/superseded tool events older than the newest keep_last_n_turns turns."""
    if not events:
        return []
    distinct_turns = sorted({ev.turn_index for ev in events})
    protected_turns = set(distinct_turns[-keep_last_n_turns:]) if keep_last_n_turns > 0 else set()
    kept: list[ScratchEvent] = []
    for ev in events:
        if ev.turn_index in protected_turns or ev.status not in {"failed", "superseded"}:
            kept.append(ev)
    return kept


def _normalize_path_segs(raw_path: str) -> tuple[str, ...]:
    cleaned = raw_path.removeprefix("$.")
    return tuple(s for s in cleaned.split(".") if s)


def _normalize_paths_set(paths: Sequence[str]) -> set[tuple[str, ...]]:
    out: set[tuple[str, ...]] = set()
    for p in paths:
        segs = _normalize_path_segs(p)
        if segs:
            out.add(segs)
    return out


def _normalize_priority_map(field_priorities: Mapping[str, int]) -> dict[tuple[str, ...], int]:
    out: dict[tuple[str, ...], int] = {}
    for raw_path, tier in field_priorities.items():
        if tier < 0:
            raise ValueError(f"Negative field priority {tier} for {raw_path!r}")
        segs = _normalize_path_segs(raw_path)
        if segs:
            out[segs] = tier
    return out


def _is_protected_tier0(segs: tuple[str, ...], tier0_segs: set[tuple[str, ...]]) -> bool:
    return any(segs == t or (len(segs) > len(t) and segs[: len(t)] == t) for t in tier0_segs)


def _has_descendant_in(segs: tuple[str, ...], targets: Iterable[tuple[str, ...]]) -> bool:
    return any(len(t) > len(segs) and t[: len(segs)] == segs for t in targets)


def _effective_priority(
    segs: tuple[str, ...],
    priority_map: Mapping[tuple[str, ...], int],
) -> int:
    for length in range(len(segs), 0, -1):
        prefix = segs[:length]
        if prefix in priority_map:
            return priority_map[prefix]
    return 2


def _collect_evictable_paths(
    state: Mapping[str, Any],
    tier0_segs: set[tuple[str, ...]],
    priority_map: Mapping[tuple[str, ...], int],
) -> list[tuple[int, int, tuple[str, ...]]]:
    """Collect evictable paths sorted by highest tier (lowest priority), then byte size."""
    candidates: list[tuple[int, int, tuple[str, ...]]] = []

    def walk(node: Mapping[str, Any], segs: tuple[str, ...]) -> None:
        for raw_k, v in node.items():
            key = str(raw_k)
            child = (*segs, key)
            if _is_protected_tier0(child, tier0_segs):
                continue
            if is_artifact_pointer_dict(v):
                continue
            if isinstance(v, Mapping) and (
                _has_descendant_in(child, tier0_segs)
                or contains_artifact_pointer(v)
                or _has_descendant_in(child, priority_map.keys())
            ):
                walk(v, child)
                continue
            if isinstance(v, list) and contains_artifact_pointer(v):
                continue
            tier = _effective_priority(child, priority_map)
            if tier == 0:
                continue
            candidates.append((tier, len(canonical_bytes(v)), child))

    walk(state, ())
    candidates.sort(key=lambda item: (-item[0], -item[1], ".".join(item[2])))
    return candidates


def _pop_path(
    root: dict[str, Any],
    segs: tuple[str, ...],
    tier0_segs: set[tuple[str, ...]],
) -> None:
    """Remove segs from root and prune emptied non-Tier-0 parent dicts."""
    if not segs:
        return
    stack: list[tuple[dict[str, Any], str, tuple[str, ...]]] = []
    cur: dict[str, Any] = root
    for idx, seg in enumerate(segs[:-1]):
        nxt = cur.get(seg)
        if not isinstance(nxt, dict):
            return
        stack.append((cur, seg, segs[: idx + 1]))
        cur = nxt
    cur.pop(segs[-1], None)
    for parent_dict, key, ancestor_segs in reversed(stack):
        child = parent_dict.get(key)
        if (
            isinstance(child, dict)
            and not child
            and not _is_protected_tier0(ancestor_segs, tier0_segs)
        ):
            parent_dict.pop(key, None)


def compact_context(
    state: Mapping[str, Any],
    scratch: Sequence[ScratchEvent],
    store: ContextStore,
    policy: ScopePolicy,
    token_counter: TokenCounter,
    *,
    created_by: str = "system",
    summarizer: SummarizerHook | None = None,
    required_paths: Sequence[str] = (),
) -> CompactionResult:
    """Enforce Tier 1 offloading, Tier 2 dead-retry pruning, Tier 3 hook, and INV-4 ceiling."""
    priority_map = _normalize_priority_map(policy.field_priorities)
    tier0_paths = effective_tier0_paths(policy, required_paths)
    tier0_segs = _normalize_paths_set(tier0_paths)

    serialized_before = token_counter.serialize_payload(state, scratch)
    if len(serialized_before) > policy.artifact_threshold_bytes:
        tokens_before = token_counter.estimate_upper_bound(serialized_before)
    else:
        tokens_before = token_counter.count_exact(serialized_before)

    # Tier 1: claim-check offloading for values exceeding artifact_threshold_bytes
    compacted_state, offloaded = offload_large_values(
        state,
        store,
        policy,
        created_by=created_by,
        protected_paths=tier0_paths,
    )

    # Tier 2: dead-retry pruning across scratchpad history
    if policy.prune_superseded_retries:
        compacted_scratch = _prune_dead_retries(scratch, policy.keep_last_n_turns)
    else:
        compacted_scratch = list(scratch)

    max_tokens = policy.max_tokens
    if max_tokens is None:
        tokens_after = token_counter.count_payload(compacted_state, compacted_scratch, exact=True)
        return CompactionResult(
            state=compacted_state,
            scratch=compacted_scratch,
            tokens_before=tokens_before,
            tokens_after=tokens_after,
            offloaded_artifacts=tuple(offloaded),
        )

    # Fail fast if Tier-0 invariants alone exceed max_tokens
    pinned_subset = _extract_pinned_only(compacted_state, tier0_paths)
    if pinned_subset:
        pinned_tokens = token_counter.count_payload(pinned_subset, (), exact=True)
        if pinned_tokens > max_tokens:
            raise BudgetExceededError(
                f"Pinned invariants require {pinned_tokens} tokens "
                f"(exceeds max_tokens={max_tokens})",
                details={"pinned_tokens": pinned_tokens, "max_tokens": max_tokens},
            )

    def current_fits() -> tuple[bool, int]:
        serialized = token_counter.serialize_payload(compacted_state, compacted_scratch)
        return token_counter.fits_budget(serialized, max_tokens)

    fits, cur_tokens = current_fits()
    if fits:
        return CompactionResult(
            state=compacted_state,
            scratch=compacted_scratch,
            tokens_before=tokens_before,
            tokens_after=cur_tokens,
            offloaded_artifacts=tuple(offloaded),
        )

    # Drop remaining scratchpad events oldest-first until budget fits
    while not fits and compacted_scratch:
        compacted_scratch.pop(0)
        fits, cur_tokens = current_fits()

    # Tier 3: optional deterministic summarizer hook (fail-closed if Tier-0 or URIs dropped)
    if not fits and summarizer is not None:
        expected_tier0 = _extract_pinned_only(compacted_state, tier0_paths)
        expected_uris = collect_artifact_uris(compacted_state)
        candidate = dict(summarizer(copy.deepcopy(compacted_state), max_tokens))
        tier0_ok = _extract_pinned_only(candidate, tier0_paths) == expected_tier0
        uris_ok = expected_uris.issubset(collect_artifact_uris(candidate))
        if not tier0_ok or not uris_ok:
            raise BudgetExceededError(
                "Summarizer hook dropped or altered required fields or artifact:// pointers",
                details={"max_tokens": max_tokens},
            )
        compacted_state = candidate
        fits, cur_tokens = current_fits()

    # Aggressive Tier-1 offload down to 256 bytes for non-Tier-0 values
    if not fits:
        compacted_state, extra_offloaded = offload_large_values(
            compacted_state,
            store,
            policy,
            created_by=created_by,
            threshold_override=256,
            protected_paths=tier0_paths,
        )
        offloaded.extend(extra_offloaded)
        fits, cur_tokens = current_fits()

    # Final fallback: evict lowest-priority non-Tier-0 / non-pointer paths recursively
    if not fits:
        evictable = _collect_evictable_paths(compacted_state, tier0_segs, priority_map)
        for _, _, segs in evictable:
            _pop_path(compacted_state, segs, tier0_segs)
            fits, cur_tokens = current_fits()
            if fits:
                break

    if not fits:
        # Even after dropping all evictable fields, ceiling could not be met
        exact_final = token_counter.count_payload(compacted_state, compacted_scratch, exact=True)
        if exact_final > max_tokens:
            raise BudgetExceededError(
                f"Compacted payload requires {exact_final} tokens "
                f"(exceeds max_tokens={max_tokens})",
                details={"tokens": exact_final, "max_tokens": max_tokens},
            )
        cur_tokens = exact_final

    return CompactionResult(
        state=compacted_state,
        scratch=compacted_scratch,
        tokens_before=tokens_before,
        tokens_after=cur_tokens,
        offloaded_artifacts=tuple(offloaded),
    )
