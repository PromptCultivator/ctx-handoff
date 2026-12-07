"""Drop-in OpenAI Agents SDK handoff input_filter and guarded merge callback."""

from __future__ import annotations

import copy
import threading
from dataclasses import dataclass, field
from typing import Any

from ctx_handoff import (
    ContextBroker,
    HandoffContract,
    HandoffError,
    HandoffErrorCode,
    MergeProposal,
    MergeReceipt,
    ScopePolicy,
)


@dataclass(frozen=True, slots=True)
class HandoffInputData:
    """Framework-agnostic representation of OpenAI Agents SDK HandoffInputData."""

    input_history: list[dict[str, Any]]
    pre_handoff_items: list[dict[str, Any]] = field(default_factory=list)
    new_items: list[dict[str, Any]] = field(default_factory=list)
    context: dict[str, Any] = field(default_factory=dict)


class ScopedHandoffFilter:
    """OpenAI Agents SDK input_filter backed by ContextBroker MVCC commits and compaction."""

    def __init__(
        self,
        broker: ContextBroker,
        *,
        from_agent: str,
        to_agent: str,
        policy: ScopePolicy,
        parent_branch: str = "main",
        target_branch: str | None = None,
    ) -> None:
        self._broker = broker
        self._from_agent = from_agent
        self._to_agent = to_agent
        self._policy = policy
        self._parent_branch = parent_branch
        self._target_branch = target_branch
        self._seq_lock = threading.Lock()
        self._seq = 0
        self.last_branch: str | None = None
        self.last_base_commit: str | None = None

    def _next_branch_name(self) -> str:
        if self._target_branch is not None:
            return self._target_branch
        with self._seq_lock:
            self._seq += 1
            return f"handoff/{self._to_agent}/{self._seq}"

    def _record_raw_handoff_commit(self, raw_state: dict[str, Any]) -> str:
        try:
            ref = self._broker.store.get_ref(self._parent_branch)
        except HandoffError as exc:
            if exc.code != HandoffErrorCode.BRANCH_NOT_FOUND or self._parent_branch != "main":
                raise
            commit = self._broker.init_main(raw_state, author_agent=self._from_agent)
            return commit.commit_id

        head = self._broker.store.get_commit(ref.commit_id)
        deleted = [k for k in head.state_tree if k not in raw_state]
        commit = self._broker.commit_state(
            self._parent_branch,
            raw_state,
            author_agent=self._from_agent,
            deleted_paths=deleted,
            reason=f"handoff {self._from_agent} -> {self._to_agent}",
        )
        return commit.commit_id

    def __call__(self, data: HandoffInputData) -> HandoffInputData:
        """Persist raw handoff commit, fork target branch, and return compacted/scrubbed items."""
        raw_envelope: dict[str, Any] = {
            "input_history": copy.deepcopy(data.input_history),
            "pre_handoff_items": copy.deepcopy(data.pre_handoff_items),
            "new_items": copy.deepcopy(data.new_items),
            "context": copy.deepcopy(data.context),
        }
        base_commit_id = self._record_raw_handoff_commit(raw_envelope)
        branch = self._next_branch_name()
        self._broker.fork_handoff(
            self._parent_branch,
            branch,
            self._to_agent,
            policy=self._policy,
        )
        checkout = self._broker.checkout(branch, self._policy)
        self.last_branch = branch
        self.last_base_commit = base_commit_id

        state = checkout.state
        return HandoffInputData(
            input_history=list(state.get("input_history", [])),
            pre_handoff_items=list(state.get("pre_handoff_items", [])),
            new_items=list(state.get("new_items", [])),
            context=dict(state.get("context", {})),
        )


class GuardedMergeCallback:
    """Contract-enforced merge callback for OpenAI Agents SDK downstream agent completion."""

    def __init__(
        self,
        broker: ContextBroker,
        *,
        author_agent: str,
        contract: HandoffContract | None = None,
        target_branch: str = "main",
        raise_on_failure: bool = True,
    ) -> None:
        self._broker = broker
        self._author_agent = author_agent
        self._contract = contract
        self._target_branch = target_branch
        self._raise_on_failure = raise_on_failure

    def __call__(
        self,
        source_branch: str,
        base_commit: str,
        updates: dict[str, Any],
        *,
        idempotency_key: str | None = None,
    ) -> MergeReceipt:
        receipt = self._broker.propose_merge(
            MergeProposal(
                source_branch=source_branch,
                target_branch=self._target_branch,
                base_commit=base_commit,
                author_agent=self._author_agent,
                updates=updates,
                contract=self._contract,
                idempotency_key=idempotency_key,
            )
        )
        if self._raise_on_failure and receipt.status != "MERGED":
            raise HandoffError(
                receipt.error_code or HandoffErrorCode.SCHEMA_VALIDATION_FAILED,
                receipt.error_message or "Guarded merge rejected",
                details={
                    "status": receipt.status,
                    "validation_errors": list(receipt.validation_errors),
                },
            )
        return receipt
