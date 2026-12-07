"""Core canonical serialization, hashing, URI parsing, clocks, faults, and error primitives."""

from ctx_handoff.core.canonical import (
    artifact_uri,
    canonical_bytes,
    canonical_dumps,
    canonical_sha256,
    compute_artifact_id,
    compute_commit_id,
    compute_commit_id_and_subtree_hashes,
    compute_subtree_hashes,
    parse_artifact_uri,
)
from ctx_handoff.core.clock import Clock, SystemClock, VirtualClock
from ctx_handoff.core.errors import (
    ArtifactIntegrityError,
    BudgetExceededError,
    HandoffError,
    NonCanonicalPayloadError,
    ScopeAccessDeniedError,
)
from ctx_handoff.core.faults import maybe_crash, reset_fault_counters

__all__ = [
    "ArtifactIntegrityError",
    "BudgetExceededError",
    "Clock",
    "HandoffError",
    "NonCanonicalPayloadError",
    "ScopeAccessDeniedError",
    "SystemClock",
    "VirtualClock",
    "artifact_uri",
    "canonical_bytes",
    "canonical_dumps",
    "canonical_sha256",
    "compute_artifact_id",
    "compute_commit_id",
    "compute_commit_id_and_subtree_hashes",
    "compute_subtree_hashes",
    "maybe_crash",
    "parse_artifact_uri",
    "reset_fault_counters",
]
