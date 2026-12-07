"""Typed exception taxonomy for ctx-handoff."""

from __future__ import annotations

from typing import Any

from ctx_handoff.generated import HandoffErrorCode


class HandoffError(Exception):
    """Base structured error carrying a normative HandoffErrorCode."""

    def __init__(
        self,
        code: HandoffErrorCode,
        message: str,
        details: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(f"[{code.value}] {message}")
        self.code = code
        self.message = message
        self.details: dict[str, Any] = dict(details) if details is not None else {}


class NonCanonicalPayloadError(HandoffError):
    """Raised when a payload cannot be canonically serialized (e.g., NaN, Infinity, bad keys)."""

    def __init__(self, message: str, details: dict[str, Any] | None = None) -> None:
        super().__init__(HandoffErrorCode.NON_CANONICAL_PAYLOAD, message, details)


class ScopeAccessDeniedError(HandoffError, PermissionError):
    """Raised when a caller attempts to access a state path or artifact outside ScopePolicy."""

    def __init__(self, message: str, details: dict[str, Any] | None = None) -> None:
        super().__init__(HandoffErrorCode.SCOPE_ACCESS_DENIED, message, details)


class BudgetExceededError(HandoffError):
    """Raised when pinned invariants alone exceed policy.max_tokens."""

    def __init__(self, message: str, details: dict[str, Any] | None = None) -> None:
        super().__init__(HandoffErrorCode.BUDGET_EXCEEDED, message, details)


class ArtifactIntegrityError(HandoffError):
    """Raised on malformed artifact:// URIs or SHA-256 content mismatch."""

    def __init__(self, message: str, details: dict[str, Any] | None = None) -> None:
        super().__init__(HandoffErrorCode.ARTIFACT_INTEGRITY_ERROR, message, details)
