"""Three-way structural merge engine, channel reducers, and contract validator."""

from ctx_handoff.merger.reducers import ReducerKind, apply_reducer
from ctx_handoff.merger.three_way import apply_updates, three_way_merge
from ctx_handoff.merger.validator import (
    extract_contract_required_paths,
    validate_handoff_contract,
    validate_merged_state,
)

__all__ = [
    "ReducerKind",
    "apply_reducer",
    "apply_updates",
    "extract_contract_required_paths",
    "three_way_merge",
    "validate_handoff_contract",
    "validate_merged_state",
]
