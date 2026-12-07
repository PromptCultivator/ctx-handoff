"""Transactional multi-agent context broker."""

from ctx_handoff.broker import CheckoutResult, ContextBroker
from ctx_handoff.core import (
    ArtifactIntegrityError,
    BudgetExceededError,
    Clock,
    HandoffError,
    NonCanonicalPayloadError,
    ScopeAccessDeniedError,
    SystemClock,
    VirtualClock,
)
from ctx_handoff.generated import (
    ArtifactPointer,
    BranchRef,
    Commit,
    ConflictItem,
    HandoffContract,
    HandoffErrorCode,
    MergeProposal,
    MergeReceipt,
    RedactionRule,
    ScopePolicy,
    ScratchEvent,
)
from ctx_handoff.store import ArtifactRecord, ContextStore, InMemoryStore, SQLiteWALStore
from ctx_handoff.telemetry import BrokerMetrics

__version__: str = "0.1.0"

__all__ = [
    "ArtifactIntegrityError",
    "ArtifactPointer",
    "ArtifactRecord",
    "BranchRef",
    "BrokerMetrics",
    "BudgetExceededError",
    "CheckoutResult",
    "Clock",
    "Commit",
    "ConflictItem",
    "ContextBroker",
    "ContextStore",
    "HandoffContract",
    "HandoffError",
    "HandoffErrorCode",
    "InMemoryStore",
    "MergeProposal",
    "MergeReceipt",
    "NonCanonicalPayloadError",
    "RedactionRule",
    "SQLiteWALStore",
    "ScopeAccessDeniedError",
    "ScopePolicy",
    "ScratchEvent",
    "SystemClock",
    "VirtualClock",
    "__version__",
]
