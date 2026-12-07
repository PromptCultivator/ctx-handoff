"""Tiered context compaction, claim-check offloading, and token counting."""

from ctx_handoff.compactor.budgeter import CompactionResult, SummarizerHook, compact_context
from ctx_handoff.compactor.offloader import (
    collect_artifact_uris,
    contains_artifact_pointer,
    effective_tier0_paths,
    is_artifact_pointer_dict,
    offload_large_values,
)
from ctx_handoff.compactor.token_counter import GUARD_RATIO, STAGE1_DIVISOR, TokenCounter

__all__ = [
    "GUARD_RATIO",
    "STAGE1_DIVISOR",
    "CompactionResult",
    "SummarizerHook",
    "TokenCounter",
    "collect_artifact_uris",
    "compact_context",
    "contains_artifact_pointer",
    "effective_tier0_paths",
    "is_artifact_pointer_dict",
    "offload_large_values",
]
