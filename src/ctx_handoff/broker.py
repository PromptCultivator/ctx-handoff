"""High-level ContextBroker facade coordinating MVCC storage, policy, compaction, and merges."""

from __future__ import annotations

import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Literal

from ctx_handoff.compactor import (
    SummarizerHook,
    TokenCounter,
    compact_context,
    offload_large_values,
)
from ctx_handoff.core.canonical import (
    artifact_uri,
    canonical_bytes,
    compute_artifact_id,
    compute_commit_id_and_subtree_hashes,
    parse_artifact_uri,
)
from ctx_handoff.core.clock import Clock, SystemClock
from ctx_handoff.core.errors import HandoffError
from ctx_handoff.generated import (
    ArtifactPointer,
    BranchRef,
    Commit,
    HandoffContract,
    HandoffErrorCode,
    MergeProposal,
    MergeReceipt,
    ScopePolicy,
    ScratchEvent,
)
from ctx_handoff.merger import (
    apply_updates,
    extract_contract_required_paths,
    three_way_merge,
    validate_handoff_contract,
    validate_merged_state,
)
from ctx_handoff.policy import (
    check_artifact_access,
    project_artifact_payload,
    project_scratch,
    project_state,
)
from ctx_handoff.store import ContextStore, InMemoryStore
from ctx_handoff.telemetry import BrokerMetrics

ScratchKind = Literal["thought", "tool_call", "tool_result", "tool_error", "summary"]
ScratchStatus = Literal["ok", "failed", "superseded"]

_DEFAULT_HMAC_KEY = b"ctx-handoff-default-hmac-key"
_MAX_CAS_RETRIES = 32


@dataclass(frozen=True, slots=True)
class CheckoutResult:
    """Scoped, redacted, and token-budgeted context view returned to an agent."""

    branch: str
    commit_id: str
    state: dict[str, Any]
    scratch: tuple[ScratchEvent, ...]
    tokens_before: int
    tokens_after: int
    pii_redactions: int
    offloaded_artifacts: tuple[ArtifactPointer, ...]


class ContextBroker:
    """Transactional multi-agent context broker enforcing INV-1..INV-4."""

    def __init__(
        self,
        store: ContextStore | None = None,
        *,
        clock: Clock | None = None,
        hmac_key: bytes = _DEFAULT_HMAC_KEY,
        metrics: BrokerMetrics | None = None,
        token_counter: TokenCounter | None = None,
        summarizer: SummarizerHook | None = None,
        require_contract_on_merge: bool = False,
        max_inline_blob_bytes: int | None = None,
    ) -> None:
        if max_inline_blob_bytes is not None and max_inline_blob_bytes < 64:
            raise ValueError(f"max_inline_blob_bytes must be >= 64, got {max_inline_blob_bytes}")
        self._store: ContextStore = store if store is not None else InMemoryStore()
        self._clock: Clock = clock if clock is not None else SystemClock()
        self._hmac_key = hmac_key
        self._metrics = metrics if metrics is not None else BrokerMetrics()
        self._token_counter = token_counter if token_counter is not None else TokenCounter()
        self._summarizer = summarizer
        self._require_contract_on_merge = require_contract_on_merge
        self._max_inline_blob_bytes = max_inline_blob_bytes

    def _offload_inline_blobs(
        self,
        data: Mapping[str, Any],
        *,
        created_by: str,
        protected_paths: Sequence[str] = (),
    ) -> dict[str, Any]:
        if self._max_inline_blob_bytes is None:
            return dict(data)
        compacted, offloaded = offload_large_values(
            data,
            self._store,
            ScopePolicy(artifact_threshold_bytes=self._max_inline_blob_bytes),
            created_by=created_by,
            protected_paths=protected_paths,
        )
        if offloaded:
            self._metrics.record_artifact_offload(len(offloaded))
        return compacted

    @property
    def store(self) -> ContextStore:
        return self._store

    @property
    def metrics(self) -> BrokerMetrics:
        return self._metrics

    def _build_commit(
        self,
        *,
        state_tree: Mapping[str, Any],
        parents: Sequence[str],
        author_agent: str,
        source_branch: str,
        base_commit: str | None = None,
        reason: str = "",
        idempotency_key: str | None = None,
    ) -> Commit:
        sorted_parents = sorted(set(parents))
        clean_tree = dict(state_tree)
        commit_id, subtree_hashes = compute_commit_id_and_subtree_hashes(clean_tree, sorted_parents)
        return Commit(
            commit_id=commit_id,
            parents=sorted_parents,
            state_tree=clean_tree,
            subtree_hashes=subtree_hashes,
            author_agent=author_agent,
            source_branch=source_branch,
            base_commit=base_commit,
            timestamp_ns=self._clock.now_ns(),
            reason=reason,
            idempotency_key=idempotency_key,
        )

    def init_main(
        self,
        initial_state: Mapping[str, Any] | None = None,
        *,
        author_agent: str = "system",
        reason: str = "init",
    ) -> Commit:
        """Initialize the main branch with an immutable genesis commit."""
        tree = dict(initial_state) if initial_state is not None else {}
        tree = self._offload_inline_blobs(tree, created_by=author_agent)
        commit = self._build_commit(
            state_tree=tree,
            parents=[],
            author_agent=author_agent,
            source_branch="main",
            reason=reason,
        )
        self._store.put_commit(commit)
        now = commit.timestamp_ns
        ref = BranchRef(
            name="main",
            commit_id=commit.commit_id,
            parent_branch=None,
            base_commit=None,
            owner_agent=author_agent,
            handoff_depth=0,
            delegation_chain=[author_agent],
            created_at_ns=now,
            updated_at_ns=now,
        )
        self._store.create_branch(ref)
        return commit

    def fork_handoff(
        self,
        parent_branch: str,
        worker_branch: str,
        worker_agent: str,
        *,
        policy: ScopePolicy | None = None,
    ) -> BranchRef:
        """Fork an isolated worker branch while enforcing depth and cycle circuit breakers."""
        parent_ref = self._store.get_ref(parent_branch)
        eff_policy = policy if policy is not None else ScopePolicy()
        new_depth = parent_ref.handoff_depth + 1

        if not eff_policy.allow_cycles and worker_agent in parent_ref.delegation_chain:
            raise HandoffError(
                HandoffErrorCode.DELEGATION_CYCLE_DETECTED,
                f"Delegation cycle detected for agent {worker_agent!r}",
                details={
                    "worker_agent": worker_agent,
                    "delegation_chain": list(parent_ref.delegation_chain),
                },
            )
        if new_depth > eff_policy.max_handoff_depth:
            raise HandoffError(
                HandoffErrorCode.MAX_HANDOFF_DEPTH_EXCEEDED,
                f"Handoff depth {new_depth} exceeds max={eff_policy.max_handoff_depth}",
                details={
                    "depth": new_depth,
                    "max_handoff_depth": eff_policy.max_handoff_depth,
                },
            )

        now = self._clock.now_ns()
        ref = BranchRef(
            name=worker_branch,
            commit_id=parent_ref.commit_id,
            parent_branch=parent_branch,
            base_commit=parent_ref.commit_id,
            owner_agent=worker_agent,
            handoff_depth=new_depth,
            delegation_chain=[*parent_ref.delegation_chain, worker_agent],
            created_at_ns=now,
            updated_at_ns=now,
        )
        return self._store.create_branch(ref)

    def commit_state(
        self,
        branch: str,
        updates: Mapping[str, Any],
        *,
        author_agent: str,
        deleted_paths: Sequence[str] = (),
        reason: str = "",
        contract: HandoffContract | None = None,
    ) -> Commit:
        """Apply updates directly onto a branch via atomic CAS."""
        effective_updates: dict[str, Any] = dict(updates)
        protected: Sequence[str] = ()
        if contract is not None:
            effective_updates, val_errors = validate_handoff_contract(effective_updates, contract)
            if val_errors:
                raise HandoffError(
                    HandoffErrorCode.SCHEMA_VALIDATION_FAILED,
                    "HandoffContract validation failed on commit_state",
                    details={"validation_errors": val_errors},
                )
            protected = extract_contract_required_paths(contract)
        effective_updates = self._offload_inline_blobs(
            effective_updates,
            created_by=author_agent,
            protected_paths=protected,
        )
        for _ in range(_MAX_CAS_RETRIES):
            ref = self._store.get_ref(branch)
            head_commit = self._store.get_commit(ref.commit_id)
            next_state = apply_updates(head_commit.state_tree, effective_updates, deleted_paths)
            commit = self._build_commit(
                state_tree=next_state,
                parents=[head_commit.commit_id],
                author_agent=author_agent,
                source_branch=branch,
                base_commit=head_commit.commit_id,
                reason=reason,
            )
            self._store.put_commit(commit)
            if self._store.cas_ref(
                branch, head_commit.commit_id, commit.commit_id, self._clock.now_ns()
            ):
                return commit
        raise HandoffError(
            HandoffErrorCode.CAS_CONFLICT,
            f"CAS retries exhausted committing on branch {branch!r}",
            details={"branch": branch},
        )

    def _checkout_commit(
        self,
        *,
        branch: str,
        commit: Commit,
        scratch: Sequence[ScratchEvent],
        policy: ScopePolicy,
        contract: HandoffContract | None = None,
    ) -> CheckoutResult:
        t0 = time.perf_counter()
        projected_state, state_redactions = project_state(commit.state_tree, policy, self._hmac_key)
        projected_scratch, scratch_redactions = project_scratch(
            scratch, branch, policy, self._hmac_key
        )
        total_redactions = state_redactions + scratch_redactions
        contract_required: Sequence[str] = (
            extract_contract_required_paths(contract) if contract is not None else ()
        )

        compacted = compact_context(
            projected_state,
            projected_scratch,
            self._store,
            policy,
            self._token_counter,
            created_by=commit.author_agent,
            summarizer=self._summarizer,
            required_paths=contract_required,
        )
        latency_ms = (time.perf_counter() - t0) * 1000.0
        self._metrics.record_checkout(
            tokens_before=compacted.tokens_before,
            tokens_after=compacted.tokens_after,
            pii_redactions=total_redactions,
            artifacts_offloaded=len(compacted.offloaded_artifacts),
            latency_ms=latency_ms,
        )
        return CheckoutResult(
            branch=branch,
            commit_id=commit.commit_id,
            state=compacted.state,
            scratch=tuple(compacted.scratch),
            tokens_before=compacted.tokens_before,
            tokens_after=compacted.tokens_after,
            pii_redactions=total_redactions,
            offloaded_artifacts=compacted.offloaded_artifacts,
        )

    def checkout(
        self,
        branch: str,
        policy: ScopePolicy | None = None,
        *,
        contract: HandoffContract | None = None,
    ) -> CheckoutResult:
        """Project, PII-scrub, offload, and token-budget the head of a branch."""
        ref = self._store.get_ref(branch)
        commit = self._store.get_commit(ref.commit_id)
        scratch = self._store.list_scratch(branch)
        eff_policy = policy if policy is not None else ScopePolicy()
        return self._checkout_commit(
            branch=branch,
            commit=commit,
            scratch=scratch,
            policy=eff_policy,
            contract=contract,
        )

    def reconstruct_checkout(
        self,
        commit_id: str,
        policy: ScopePolicy | None = None,
        *,
        contract: HandoffContract | None = None,
    ) -> CheckoutResult:
        """Time-travel audit replay of a historical commit under a given ScopePolicy."""
        commit = self._store.get_commit(commit_id)
        eff_policy = policy if policy is not None else ScopePolicy()
        return self._checkout_commit(
            branch=commit.source_branch,
            commit=commit,
            scratch=(),
            policy=eff_policy,
            contract=contract,
        )

    def record_scratch(
        self,
        branch: str,
        agent_id: str,
        kind: ScratchKind,
        payload: Mapping[str, Any],
        *,
        turn_index: int = 0,
        status: ScratchStatus = "ok",
        tool_name: str | None = None,
    ) -> ScratchEvent:
        """Append a branch-isolated scratchpad event."""
        _ = self._store.get_ref(branch)
        existing_len = len(self._store.list_scratch(branch))
        now = self._clock.now_ns()
        event = ScratchEvent(
            event_id=f"{branch}:{turn_index}:{existing_len}:{now}",
            branch=branch,
            turn_index=turn_index,
            agent_id=agent_id,
            kind=kind,
            status=status,
            tool_name=tool_name,
            payload=dict(payload),
            timestamp_ns=now,
        )
        return self._store.append_scratch(event)

    def offload_artifact(
        self,
        branch: str,
        payload: bytes | str | Mapping[str, Any] | Sequence[Any],
        *,
        origin_path: str = "$",
        created_by: str = "system",
        media_type: str = "application/json",
        schema_hint: str = "",
        preview_bytes: int = 256,
    ) -> ArtifactPointer:
        """Explicitly store an oversized payload in CAS and return its ArtifactPointer."""
        _ = self._store.get_ref(branch)
        if isinstance(payload, bytes):
            raw = payload
        elif isinstance(payload, str):
            raw = payload.encode("utf-8")
        else:
            raw = canonical_bytes(payload)
        sha = compute_artifact_id(raw)
        preview = raw[:preview_bytes].decode("utf-8", errors="replace")
        pointer = ArtifactPointer(
            uri=artifact_uri(sha),
            sha256=sha,
            byte_size=len(raw),
            media_type=media_type,
            schema_hint=schema_hint,
            preview=preview,
            origin_path=origin_path,
            created_by=created_by,
        )
        stored = self._store.put_artifact(pointer, raw)
        self._metrics.record_artifact_offload(1)
        return stored

    def resolve_artifact(self, uri: str, policy: ScopePolicy) -> bytes:
        """Dereference an artifact:// URI after enforcing ScopePolicy and SHA-256 integrity."""
        sha = parse_artifact_uri(uri)
        record = self._store.get_artifact(sha)
        check_artifact_access(record.pointer, policy)
        projected_payload, _ = project_artifact_payload(
            record.payload, record.pointer, policy, self._hmac_key
        )
        self._metrics.record_artifact_resolved()
        return projected_payload

    def propose_merge(self, proposal: MergeProposal) -> MergeReceipt:
        """Validate contract, run 3-way structural merge from base_commit, and CAS target ref."""
        t0 = time.perf_counter()

        if proposal.idempotency_key is not None:
            cached = self._store.get_receipt(proposal.idempotency_key)
            if cached is not None:
                return cached.model_copy(update={"replayed": True})

        source_ref = self._store.get_ref(proposal.source_branch)
        target_ref = self._store.get_ref(proposal.target_branch)

        if not self._store.has_commit(proposal.base_commit) or not self._store.is_ancestor(
            proposal.base_commit, target_ref.commit_id
        ):
            receipt = MergeReceipt(
                status="REJECTED",
                target_branch=proposal.target_branch,
                source_branch=proposal.source_branch,
                base_commit=proposal.base_commit,
                error_code=HandoffErrorCode.INVALID_BASE_COMMIT,
                error_message=(
                    f"base_commit {proposal.base_commit} is not an ancestor of "
                    f"{proposal.target_branch} ({target_ref.commit_id})"
                ),
                idempotency_key=proposal.idempotency_key,
            )
            self._metrics.record_merge_rejected(
                schema_failure=False,
                latency_ms=(time.perf_counter() - t0) * 1000.0,
            )
            return receipt

        if self._require_contract_on_merge and proposal.contract is None:
            receipt = MergeReceipt(
                status="REJECTED",
                target_branch=proposal.target_branch,
                source_branch=proposal.source_branch,
                base_commit=proposal.base_commit,
                error_code=HandoffErrorCode.SCHEMA_VALIDATION_FAILED,
                error_message="HandoffContract is required on propose_merge",
                validation_errors=["$: HandoffContract is required by broker policy"],
                idempotency_key=proposal.idempotency_key,
            )
            self._metrics.record_merge_rejected(
                schema_failure=True,
                latency_ms=(time.perf_counter() - t0) * 1000.0,
            )
            return receipt

        validated_updates = dict(proposal.updates)
        reducers = {}
        protected: Sequence[str] = ()
        if proposal.contract is not None:
            validated_updates, val_errors = validate_handoff_contract(
                proposal.updates, proposal.contract
            )
            if val_errors:
                receipt = MergeReceipt(
                    status="REJECTED",
                    target_branch=proposal.target_branch,
                    source_branch=proposal.source_branch,
                    base_commit=proposal.base_commit,
                    error_code=HandoffErrorCode.SCHEMA_VALIDATION_FAILED,
                    error_message="HandoffContract validation failed",
                    validation_errors=val_errors,
                    idempotency_key=proposal.idempotency_key,
                )
                self._metrics.record_merge_rejected(
                    schema_failure=True,
                    latency_ms=(time.perf_counter() - t0) * 1000.0,
                )
                return receipt
            reducers = dict(proposal.contract.channel_reducers)
            protected = extract_contract_required_paths(proposal.contract)

        validated_updates = self._offload_inline_blobs(
            validated_updates,
            created_by=proposal.author_agent,
            protected_paths=protected,
        )

        base_commit = self._store.get_commit(proposal.base_commit)
        worker_state = apply_updates(
            base_commit.state_tree, validated_updates, proposal.deleted_paths
        )

        for _ in range(_MAX_CAS_RETRIES):
            cur_target = self._store.get_ref(proposal.target_branch)
            main_commit = self._store.get_commit(cur_target.commit_id)

            merged_state, conflicts = three_way_merge(
                base_commit.state_tree,
                main_commit.state_tree,
                worker_state,
                reducers=reducers,
                base_hashes=base_commit.subtree_hashes,
                main_hashes=main_commit.subtree_hashes,
            )
            if conflicts:
                receipt = MergeReceipt(
                    status="CONFLICT",
                    target_branch=proposal.target_branch,
                    source_branch=proposal.source_branch,
                    base_commit=proposal.base_commit,
                    conflicts=conflicts,
                    error_code=HandoffErrorCode.MERGE_CONFLICT,
                    error_message=f"{len(conflicts)} merge conflict(s) detected",
                    idempotency_key=proposal.idempotency_key,
                )
                self._metrics.record_merge_conflict(
                    len(conflicts),
                    latency_ms=(time.perf_counter() - t0) * 1000.0,
                )
                return receipt

            if proposal.contract is not None and proposal.contract.post_merge_schema is not None:
                post_errors = validate_merged_state(
                    merged_state, proposal.contract.post_merge_schema
                )
                if post_errors:
                    receipt = MergeReceipt(
                        status="REJECTED",
                        target_branch=proposal.target_branch,
                        source_branch=proposal.source_branch,
                        base_commit=proposal.base_commit,
                        error_code=HandoffErrorCode.SCHEMA_VALIDATION_FAILED,
                        error_message="Post-merge HandoffContract validation failed",
                        validation_errors=post_errors,
                        idempotency_key=proposal.idempotency_key,
                    )
                    self._metrics.record_merge_rejected(
                        schema_failure=True,
                        latency_ms=(time.perf_counter() - t0) * 1000.0,
                    )
                    return receipt

            parent_set = {main_commit.commit_id, *proposal.resolution_parents}
            if (
                source_ref.commit_id != proposal.base_commit
                and source_ref.commit_id != main_commit.commit_id
            ):
                parent_set.add(source_ref.commit_id)

            commit = self._build_commit(
                state_tree=merged_state,
                parents=sorted(parent_set),
                author_agent=proposal.author_agent,
                source_branch=proposal.source_branch,
                base_commit=proposal.base_commit,
                reason=proposal.reason,
                idempotency_key=proposal.idempotency_key,
            )
            self._store.put_commit(commit)

            if self._store.cas_ref(
                proposal.target_branch,
                main_commit.commit_id,
                commit.commit_id,
                self._clock.now_ns(),
            ):
                receipt = MergeReceipt(
                    status="MERGED",
                    target_branch=proposal.target_branch,
                    source_branch=proposal.source_branch,
                    base_commit=proposal.base_commit,
                    merged_commit_id=commit.commit_id,
                    parents=commit.parents,
                    idempotency_key=proposal.idempotency_key,
                )
                if proposal.idempotency_key is not None:
                    self._store.put_receipt(proposal.idempotency_key, receipt)
                self._metrics.record_merge_success(latency_ms=(time.perf_counter() - t0) * 1000.0)
                return receipt

        receipt = MergeReceipt(
            status="REJECTED",
            target_branch=proposal.target_branch,
            source_branch=proposal.source_branch,
            base_commit=proposal.base_commit,
            error_code=HandoffErrorCode.CAS_CONFLICT,
            error_message="CAS retry limit exceeded during merge",
            idempotency_key=proposal.idempotency_key,
        )
        self._metrics.record_merge_rejected(
            schema_failure=False,
            latency_ms=(time.perf_counter() - t0) * 1000.0,
        )
        return receipt

    def rollback(
        self,
        branch: str,
        target_commit_id: str,
        *,
        author_agent: str = "operator",
        reason: str = "rollback",
    ) -> Commit:
        """Advance branch via append-only rollback commit matching target_commit_id."""
        target_commit = self._store.get_commit(target_commit_id)
        for _ in range(_MAX_CAS_RETRIES):
            cur_ref = self._store.get_ref(branch)
            rb_commit = self._build_commit(
                state_tree=target_commit.state_tree,
                parents=[cur_ref.commit_id],
                author_agent=author_agent,
                source_branch=branch,
                base_commit=target_commit_id,
                reason=reason,
            )
            self._store.put_commit(rb_commit)
            if self._store.cas_ref(
                branch, cur_ref.commit_id, rb_commit.commit_id, self._clock.now_ns()
            ):
                return rb_commit
        raise HandoffError(
            HandoffErrorCode.CAS_CONFLICT,
            f"CAS retries exhausted rolling back branch {branch!r}",
            details={"branch": branch},
        )
