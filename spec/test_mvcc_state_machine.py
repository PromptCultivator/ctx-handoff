"""Hypothesis stateful MVCC model & anti-vacuity invariant verification (T3.7)."""

from __future__ import annotations

import copy
import json
import os
import sqlite3
import tempfile
import threading
from pathlib import Path
from typing import Any

import pytest
from hypothesis import settings
from hypothesis import strategies as st
from hypothesis.stateful import RuleBasedStateMachine, initialize, invariant, precondition, rule

from ctx_handoff import (
    ArtifactIntegrityError,
    ContextBroker,
    HandoffContract,
    HandoffError,
    HandoffErrorCode,
    MergeProposal,
    ScopeAccessDeniedError,
    ScopePolicy,
    VirtualClock,
)
from ctx_handoff.compactor import TokenCounter
from ctx_handoff.core import compute_commit_id
from ctx_handoff.store import InMemoryStore, SQLiteWALStore

_MAX_EXAMPLES = int(os.environ.get("CTX_SPEC_EXAMPLES", "500"))
_SAMPLE_SSN = "123-45-6789"
_SAMPLE_PAN = "4532-0151-1283-0366"
_SAMPLE_TOKEN = "Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.payload.sig"


class MVCCBrokerStateMachine(RuleBasedStateMachine):
    """Stateful model comparing ContextBroker MVCC operations against a reference oracle."""

    def __init__(self) -> None:
        super().__init__()
        self.clock = VirtualClock(auto_step_ns=100)
        self.store = InMemoryStore()
        self.broker = ContextBroker(
            store=self.store,
            clock=self.clock,
            hmac_key=b"hypothesis-spec-key",
        )
        self.counter = TokenCounter()
        self.oracle_main_state: dict[str, Any] = {}
        self.reachable_commits: set[str] = set()
        self.worker_branches: dict[str, str] = {}  # branch_name -> base_commit_id
        self.branch_counter = 0
        self.step_seq = 0
        self.artifacts: list[str] = []

    @initialize()
    def init_repo(self) -> None:
        initial: dict[str, Any] = {
            "customer": {"id": "c1", "ssn": _SAMPLE_SSN, "card_pan": _SAMPLE_PAN},
            "orders": [{"id": 1, "billing_notes": f"SSN {_SAMPLE_SSN}"}],
            "refund_decision": "PENDING",
            "risk_score": 0,
            "flags": ["init"],
        }
        c1 = self.broker.init_main(initial, author_agent="intake")
        self.oracle_main_state = copy.deepcopy(initial)
        self.reachable_commits.add(c1.commit_id)

    @rule(agent=st.sampled_from(["sql_agent", "fraud_agent", "audit_agent"]))
    def fork_worker(self, agent: str) -> None:
        self.branch_counter += 1
        bname = f"worker/{agent}_{self.branch_counter}"
        ref = self.broker.fork_handoff("main", bname, agent)
        self.worker_branches[bname] = ref.commit_id

    @precondition(lambda self: len(self.worker_branches) > 0)
    @rule(
        branch_idx=st.integers(min_value=0, max_value=1000),
        secret_note=st.sampled_from([_SAMPLE_SSN, _SAMPLE_PAN, _SAMPLE_TOKEN]),
    )
    def write_scratch(self, branch_idx: int, secret_note: str) -> None:
        bnames = sorted(self.worker_branches.keys())
        bname = bnames[branch_idx % len(bnames)]
        self.step_seq += 1
        self.broker.record_scratch(
            bname,
            agent_id="worker",
            kind="thought",
            payload={"raw_secret": secret_note, "seq": self.step_seq},
            turn_index=self.step_seq,
        )

    @precondition(lambda self: len(self.worker_branches) > 0)
    @rule(
        branch_idx=st.integers(min_value=0, max_value=1000),
        decision=st.sampled_from(["APPROVE", "REJECT", "ESCALATE"]),
        mode=st.sampled_from(["disjoint", "scalar_refund", "reducer_score"]),
    )
    def propose_worker_merge(self, branch_idx: int, decision: str, mode: str) -> None:
        bnames = sorted(self.worker_branches.keys())
        bname = bnames[branch_idx % len(bnames)]
        base_id = self.worker_branches[bname]
        base_state = self.store.get_commit(base_id).state_tree

        updates: dict[str, Any]
        contract: HandoffContract | None = None
        if mode == "disjoint":
            updates = {"notes_by_branch": {bname.replace("/", "_"): decision}}
        elif mode == "scalar_refund":
            updates = {"refund_decision": decision}
        else:
            updates = {"risk_score": int(base_state.get("risk_score", 0)) + 5}
            contract = HandoffContract(
                contract_id="risk-v1",
                output_schema={
                    "type": "object",
                    "additionalProperties": False,
                    "required": ["risk_score"],
                    "properties": {"risk_score": {"type": "integer", "minimum": 0}},
                },
                channel_reducers={"$.risk_score": "sum_num"},
            )

        receipt = self.broker.propose_merge(
            MergeProposal(
                source_branch=bname,
                base_commit=base_id,
                author_agent="worker",
                updates=updates,
                contract=contract,
            )
        )
        if receipt.status == "MERGED":
            assert receipt.merged_commit_id is not None
            self.reachable_commits.add(receipt.merged_commit_id)
            if mode == "disjoint":
                notes = dict(self.oracle_main_state.get("notes_by_branch", {}))
                notes[bname.replace("/", "_")] = decision
                self.oracle_main_state["notes_by_branch"] = notes
            elif mode == "scalar_refund":
                base_val = base_state.get("refund_decision")
                if decision != base_val:
                    self.oracle_main_state["refund_decision"] = decision
            else:
                self.oracle_main_state["risk_score"] = (
                    self.oracle_main_state.get("risk_score", 0) + 5
                )
        elif receipt.status == "CONFLICT":
            # INV-3: main state must remain strictly unchanged on conflict
            assert self.store.get_commit(self.store.get_ref("main").commit_id).state_tree == (
                self.oracle_main_state
            )

    @rule(size_kb=st.integers(min_value=1, max_value=12))
    def offload_and_check(self, size_kb: int) -> None:
        payload = {"blob": "y" * (size_kb * 1024)}
        ptr = self.broker.offload_artifact("main", payload, origin_path="$.logs.dump")
        self.artifacts.append(ptr.uri)

    @invariant()
    def verify_mvcc_invariants(self) -> None:
        # INV-1: Every reachable commit has exact canonical SHA-256 commit_id and sorted parents
        for cid in self.reachable_commits:
            c = self.store.get_commit(cid)
            assert list(c.parents) == sorted(c.parents)
            assert compute_commit_id(c.state_tree, c.parents) == c.commit_id

        # INV-3: Main branch matches oracle state exactly
        main_head = self.store.get_commit(self.store.get_ref("main").commit_id)
        assert main_head.state_tree == self.oracle_main_state

        # INV-2 & INV-4: Scoped checkout leaks zero PII/denied paths and <= max_tokens
        policy = ScopePolicy(
            allow_paths=["customer.id", "orders", "refund_decision", "risk_score", "flags"],
            deny_paths=["customer.card_pan"],
            tokenize_pii=["customer.ssn"],
            max_tokens=300,
        )
        co = self.broker.checkout("main", policy)
        dumped = json.dumps(co.state)
        assert _SAMPLE_SSN not in dumped
        assert _SAMPLE_PAN not in dumped
        assert _SAMPLE_TOKEN not in dumped
        assert "card_pan" not in dumped
        assert all(ev.branch == "main" for ev in co.scratch)
        assert co.tokens_after <= 300


TestMVCCStateMachine = MVCCBrokerStateMachine.TestCase
TestMVCCStateMachine.settings = settings(
    max_examples=_MAX_EXAMPLES,
    stateful_step_count=12,
    deadline=None,
)


def test_mutant_01_list_of_dict_pii_redaction() -> None:
    """Mutant 1 guard: PII inside list-of-dicts must be scrubbed."""
    broker = ContextBroker(hmac_key=b"m1")
    broker.init_main({"orders": [{"billing_notes": f"SSN {_SAMPLE_SSN}"}]})
    co = broker.checkout("main", ScopePolicy(enable_regex_pii_scan=True))
    assert _SAMPLE_SSN not in json.dumps(co.state)


def test_mutant_02_three_way_diff_preserves_main_edits() -> None:
    """Mutant 2 guard: 3-way merge keeps main edit when worker left that key at base."""
    broker = ContextBroker()
    c1 = broker.init_main({"a": 1, "b": 1})
    broker.fork_handoff("main", "w1", "agent_1")
    broker.fork_handoff("main", "w2", "agent_2")

    r1 = broker.propose_merge(
        MergeProposal(
            source_branch="w1",
            base_commit=c1.commit_id,
            author_agent="agent_1",
            updates={"a": 2},
        )
    )
    assert r1.status == "MERGED"

    # w2 only changed b -> 2 (a stayed at base=1); a 2-way diff would overwrite or conflict on a
    r2 = broker.propose_merge(
        MergeProposal(
            source_branch="w2",
            base_commit=c1.commit_id,
            author_agent="agent_2",
            updates={"b": 2},
        )
    )
    assert r2.status == "MERGED"
    assert broker.checkout("main").state == {"a": 2, "b": 2}


def test_mutant_03_scratch_isolation_across_branches() -> None:
    """Mutant 3 guard: worker scratchpad events never leak into main checkout or project_scratch."""
    from ctx_handoff.policy import project_scratch

    broker = ContextBroker()
    broker.init_main({"ok": True})
    broker.fork_handoff("main", "worker/x", "wx")
    ev_w = broker.record_scratch("worker/x", "wx", "thought", {"secret": "internal-only"})
    ev_m = broker.record_scratch("main", "intake", "summary", {"note": "public"})
    co_main = broker.checkout("main")
    assert len(co_main.scratch) == 1
    assert co_main.scratch[0].branch == "main"
    assert "internal-only" not in json.dumps(co_main.state)

    projected, _ = project_scratch([ev_w, ev_m], "main", ScopePolicy(), b"k")
    assert [ev.branch for ev in projected] == ["main"]


def test_mutant_04_exact_token_ceiling_boundary() -> None:
    """Mutant 4 guard: payload at exact max_tokens succeeds without eviction (<=, not <)."""
    broker = ContextBroker()
    counter = TokenCounter()
    state = {"keep": "exact-boundary-check"}
    broker.init_main(state)
    exact = counter.count_payload(state, (), exact=True)
    serialized = counter.serialize_payload(state, ())
    assert counter.fits_budget(serialized, exact)[0] is True
    co = broker.checkout("main", ScopePolicy(max_tokens=exact))
    assert co.state == state
    assert co.tokens_after == exact


def test_mutant_05_sorted_parent_commit_hashes() -> None:
    """Mutant 5 guard: parent order never changes commit_id."""
    p1 = "a" * 64
    p2 = "b" * 64
    assert compute_commit_id({"x": 1}, [p1, p2]) == compute_commit_id({"x": 1}, [p2, p1])


def test_mutant_06_atomic_cas_ref_prevents_double_winner() -> None:
    """Mutant 6 guard: racing cas_ref calls from same expected commit allow only 1 winner."""
    store = InMemoryStore()
    clk = VirtualClock()
    c1 = compute_commit_id({"v": 1}, [])
    c2 = compute_commit_id({"v": 2}, [c1])
    c3 = compute_commit_id({"v": 3}, [c1])
    from ctx_handoff.generated import BranchRef, Commit

    for cid, p, st_tree in ((c1, [], {"v": 1}), (c2, [c1], {"v": 2}), (c3, [c1], {"v": 3})):
        store.put_commit(
            Commit(
                commit_id=cid,
                parents=p,
                state_tree=st_tree,
                author_agent="t",
                source_branch="main",
                timestamp_ns=clk.tick(),
            )
        )
    store.create_branch(BranchRef(name="main", commit_id=c1, created_at_ns=1, updated_at_ns=1))

    barrier = threading.Barrier(2)
    outcomes: list[bool] = []
    lock = threading.Lock()

    def race(new_id: str) -> None:
        barrier.wait(timeout=5.0)
        won = store.cas_ref("main", c1, new_id, clk.tick())
        with lock:
            outcomes.append(won)

    t1 = threading.Thread(target=race, args=(c2,))
    t2 = threading.Thread(target=race, args=(c3,))
    t1.start()
    t2.start()
    t1.join()
    t2.join()
    assert sorted(outcomes) == [False, True]


def test_mutant_07_tampered_artifact_bytes_rejected() -> None:
    """Mutant 7 guard: tampered artifact bytes raise ArtifactIntegrityError on resolve_artifact."""
    with tempfile.TemporaryDirectory() as tmp:
        db_path = Path(tmp) / "m7.sqlite"
        store = SQLiteWALStore(db_path)
        broker = ContextBroker(store=store)
        try:
            broker.init_main({"init": True})
            ptr = broker.offload_artifact("main", {"log": "clean"})
            conn = sqlite3.connect(str(db_path))
            try:
                conn.execute(
                    "UPDATE artifacts SET payload = ? WHERE sha256 = ?;",
                    (sqlite3.Binary(b'{"log":"tampered"}'), ptr.sha256),
                )
                conn.commit()
            finally:
                conn.close()
            with pytest.raises(ArtifactIntegrityError):
                broker.resolve_artifact(ptr.uri, ScopePolicy(allow_artifacts=True))
        finally:
            store.close()


def test_mutant_08_contract_required_field_enforced() -> None:
    """Mutant 8 guard: missing required fields fail with SCHEMA_VALIDATION_FAILED."""
    broker = ContextBroker()
    c1 = broker.init_main({"x": 0})
    broker.fork_handoff("main", "w", "worker")
    contract = HandoffContract(
        contract_id="c1",
        output_schema={
            "type": "object",
            "required": ["must_exist"],
            "properties": {"must_exist": {"type": "string"}},
        },
    )
    rec = broker.propose_merge(
        MergeProposal(
            source_branch="w",
            base_commit=c1.commit_id,
            author_agent="worker",
            updates={"other": 1},
            contract=contract,
        )
    )
    assert rec.status == "REJECTED"
    assert rec.error_code == HandoffErrorCode.SCHEMA_VALIDATION_FAILED


def test_mutant_09_max_handoff_depth_enforced() -> None:
    """Mutant 9 guard: exceeding max_handoff_depth raises MAX_HANDOFF_DEPTH_EXCEEDED."""
    broker = ContextBroker()
    broker.init_main({"x": 0})
    broker.fork_handoff("main", "b1", "a1")
    with pytest.raises(HandoffError) as exc:
        broker.fork_handoff("b1", "b2", "a2", policy=ScopePolicy(max_handoff_depth=1))
    assert exc.value.code == HandoffErrorCode.MAX_HANDOFF_DEPTH_EXCEEDED


def test_mutant_10_resolve_artifact_checks_scope_policy() -> None:
    """Mutant 10 guard: resolve_artifact enforces caller ScopePolicy."""
    broker = ContextBroker()
    broker.init_main({"x": 0})
    ptr = broker.offload_artifact("main", {"secret": "ok"}, origin_path="$.logs.raw")
    with pytest.raises(ScopeAccessDeniedError):
        broker.resolve_artifact(ptr.uri, ScopePolicy(allow_artifacts=False))
    with pytest.raises(ScopeAccessDeniedError):
        broker.resolve_artifact(ptr.uri, ScopePolicy(deny_paths=["logs.raw"], allow_artifacts=True))
