"""Drop-in LangGraph node wrapper enforcing ScopePolicy projection and contract-gated merges."""

from __future__ import annotations

import copy
import threading
from collections.abc import Callable
from typing import Any

from ctx_handoff import (
    ContextBroker,
    HandoffContract,
    HandoffError,
    HandoffErrorCode,
    MergeProposal,
    ScopePolicy,
)


class ScopedSubgraphNode:
    """Wrap a LangGraph node/subgraph with isolated MVCC checkout and 3-way merge."""

    def __init__(
        self,
        broker: ContextBroker,
        node_fn: Callable[[dict[str, Any]], dict[str, Any]],
        *,
        node_name: str,
        policy: ScopePolicy,
        contract: HandoffContract | None = None,
        parent_branch: str = "main",
        target_branch: str = "main",
    ) -> None:
        self._broker = broker
        self._node_fn = node_fn
        self._node_name = node_name
        self._policy = policy
        self._contract = contract
        self._parent_branch = parent_branch
        self._target_branch = target_branch
        self._seq_lock = threading.Lock()
        self._seq = 0

    def _next_branch_name(self) -> str:
        with self._seq_lock:
            self._seq += 1
            return f"worker/{self._node_name}/{self._seq}"

    def _sync_parent_state(self, state: dict[str, Any]) -> str:
        try:
            ref = self._broker.store.get_ref(self._parent_branch)
        except HandoffError as exc:
            if exc.code != HandoffErrorCode.BRANCH_NOT_FOUND or self._parent_branch != "main":
                raise
            commit = self._broker.init_main(state, author_agent="langgraph")
            return commit.commit_id

        head = self._broker.store.get_commit(ref.commit_id)
        if head.state_tree == state:
            return head.commit_id
        deleted = [k for k in head.state_tree if k not in state]
        updated = self._broker.commit_state(
            self._parent_branch,
            state,
            author_agent="langgraph",
            deleted_paths=deleted,
            reason=f"sync before {self._node_name}",
        )
        return updated.commit_id

    def __call__(self, state: dict[str, Any]) -> dict[str, Any]:
        """Project incoming LangGraph state, execute node_fn, and merge validated updates."""
        base_commit_id = self._sync_parent_state(state)
        worker_branch = self._next_branch_name()
        self._broker.fork_handoff(
            self._parent_branch,
            worker_branch,
            self._node_name,
            policy=self._policy,
        )

        checkout = self._broker.checkout(worker_branch, self._policy)
        raw_output = self._node_fn(copy.deepcopy(checkout.state))

        receipt = self._broker.propose_merge(
            MergeProposal(
                source_branch=worker_branch,
                target_branch=self._target_branch,
                base_commit=base_commit_id,
                author_agent=self._node_name,
                updates=dict(raw_output),
                contract=self._contract,
                reason=f"langgraph node {self._node_name}",
            )
        )
        if receipt.status != "MERGED" or receipt.merged_commit_id is None:
            raise HandoffError(
                receipt.error_code or HandoffErrorCode.SCHEMA_VALIDATION_FAILED,
                receipt.error_message or f"Node {self._node_name} merge rejected",
                details={
                    "status": receipt.status,
                    "validation_errors": list(receipt.validation_errors),
                    "conflicts": [c.model_dump(mode="json") for c in receipt.conflicts],
                },
            )
        merged_commit = self._broker.store.get_commit(receipt.merged_commit_id)
        return copy.deepcopy(merged_commit.state_tree)
