"""Comprehensive End-to-End (E2E-01..E2E-12) production workflow conformance suite (T5.3)."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import threading
from collections import deque
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import pytest
from adapters import (
    GuardedMergeCallback,
    HandoffInputData,
    ScopedHandoffFilter,
    ScopedSubgraphNode,
)

from ctx_handoff import (
    ContextBroker,
    ContextStore,
    HandoffContract,
    HandoffError,
    HandoffErrorCode,
    InMemoryStore,
    MergeProposal,
    ScopeAccessDeniedError,
    ScopePolicy,
    SQLiteWALStore,
    VirtualClock,
)
from ctx_handoff.core import compute_commit_id, parse_artifact_uri

REPO_ROOT = Path(__file__).resolve().parent.parent.parent


def _open_fd_count() -> int | None:
    fd_dir = Path("/dev/fd")
    if not fd_dir.exists():
        return None
    try:
        return len(os.listdir(fd_dir))
    except OSError:
        return None


@dataclass
class _ExpectedCounters:
    checkouts_total: int | None = None
    merges_succeeded: int | None = None
    merges_conflicted: int | None = None
    min_tokens_saved: int = 0
    min_pii_redactions: int = 0


@dataclass
class E2EHarness:
    """Tracks every broker/store created in an E2E test for universal post-scenario checks."""

    tmp_path: Path
    backend: str
    records: list[tuple[ContextBroker, ContextStore, _ExpectedCounters]] = field(
        default_factory=list
    )

    def make_broker(
        self,
        *,
        db_name: str = "e2e.sqlite",
        hmac_key: bytes = b"e2e-hmac-key",
        expected: _ExpectedCounters | None = None,
    ) -> tuple[ContextBroker, ContextStore, _ExpectedCounters]:
        store: ContextStore = (
            InMemoryStore() if self.backend == "memory" else SQLiteWALStore(self.tmp_path / db_name)
        )
        broker = ContextBroker(
            store=store,
            clock=VirtualClock(auto_step_ns=1000),
            hmac_key=hmac_key,
        )
        exp = expected if expected is not None else _ExpectedCounters()
        self.records.append((broker, store, exp))
        return broker, store, exp

    def register(
        self,
        broker: ContextBroker,
        store: ContextStore,
        expected: _ExpectedCounters | None = None,
    ) -> _ExpectedCounters:
        exp = expected if expected is not None else _ExpectedCounters()
        self.records.append((broker, store, exp))
        return exp


def _verify_all_reachable_commits_inv1(store: ContextStore) -> None:
    visited: set[str] = set()
    queue: deque[str] = deque(ref.commit_id for ref in store.list_refs())
    while queue:
        cid = queue.popleft()
        if cid in visited:
            continue
        visited.add(cid)
        commit = store.get_commit(cid)
        assert list(commit.parents) == sorted(commit.parents)
        assert compute_commit_id(commit.state_tree, commit.parents) == commit.commit_id
        for parent_id in commit.parents:
            if parent_id not in visited:
                queue.append(parent_id)


@pytest.fixture(autouse=True)
def verify_e2e_health(request: pytest.FixtureRequest, tmp_path: Path) -> Iterator[E2EHarness]:
    """Universal post-scenario health gate asserting integrity, INV-1, telemetry, and 0 FD leaks."""
    backend = "sqlite"
    if "backend" in request.fixturenames:
        backend = str(request.getfixturevalue("backend"))
    baseline_fds = _open_fd_count()
    harness = E2EHarness(tmp_path=tmp_path, backend=backend)

    yield harness

    try:
        for broker, store, exp in harness.records:
            assert store.integrity_check() == "ok"
            _verify_all_reachable_commits_inv1(store)

            snap = broker.metrics.snapshot()
            if exp.checkouts_total is not None:
                assert snap["checkouts_total"] == exp.checkouts_total
            if exp.merges_succeeded is not None:
                assert snap["merges_succeeded"] == exp.merges_succeeded
            if exp.merges_conflicted is not None:
                assert snap["merges_conflicted"] == exp.merges_conflicted
            assert snap["tokens_saved_total"] >= exp.min_tokens_saved
            assert snap["pii_redactions_total"] >= exp.min_pii_redactions
    finally:
        for _, store, _ in harness.records:
            store.close()

    after_fds = _open_fd_count()
    if baseline_fds is not None and after_fds is not None:
        # Allow transient directory-listing fd variance of 0 once stores are closed
        assert after_fds <= baseline_fds, (
            f"Leaked open FDs: before={baseline_fds}, after={after_fds}"
        )


@pytest.fixture(params=["memory", "sqlite"])
def backend(request: pytest.FixtureRequest) -> str:
    return str(request.param)


def test_e2e_01_fintech_triage_pii_boundary(
    backend: str,
    verify_e2e_health: E2EHarness,
) -> None:
    """E2E-01: FinTech Triage-to-SQL-to-Responder PII tokenization & scratchpad isolation."""
    _ = backend
    broker, store, exp = verify_e2e_health.make_broker(
        expected=_ExpectedCounters(
            checkouts_total=1,
            merges_succeeded=1,
            merges_conflicted=0,
            min_pii_redactions=1,
        )
    )
    c1 = broker.init_main(
        {
            "customer": {
                "id": "cust-101",
                "name": "Jane Doe",
                "ssn": "123-45-6789",
                "card_pan": "4532015112830366",
            },
            "issue": "Double charge on Oct 12",
        },
        author_agent="CustomerIntake",
    )

    broker.fork_handoff("main", "worker/sql-analyst", "sql_analyst")
    sql_policy = ScopePolicy(
        allow_paths=["customer.id", "customer.ssn", "issue"],
        deny_paths=["customer.card_pan"],
        tokenize_pii=["customer.ssn"],
    )
    co = broker.checkout("worker/sql-analyst", sql_policy)

    assert co.state["customer"]["ssn"].startswith("<PII:SSN:")
    assert "123-45-6789" not in json.dumps(co.state)
    assert "card_pan" not in co.state["customer"]
    assert "name" not in co.state["customer"]
    assert co.state["issue"] == "Double charge on Oct 12"

    for i in range(3):
        broker.record_scratch(
            "worker/sql-analyst",
            "sql_analyst",
            "thought",
            {"sql": f"SELECT * FROM charges WHERE step={i}"},
            turn_index=i,
        )

    contract = HandoffContract(
        contract_id="BillingFindingContract",
        output_schema={
            "type": "object",
            "additionalProperties": False,
            "required": ["billing_finding"],
            "properties": {
                "billing_finding": {
                    "type": "object",
                    "required": ["duplicate_charge_cents", "recommended_action"],
                    "properties": {
                        "duplicate_charge_cents": {"type": "integer", "minimum": 1},
                        "recommended_action": {"type": "string"},
                    },
                }
            },
        },
    )
    receipt = broker.propose_merge(
        MergeProposal(
            source_branch="worker/sql-analyst",
            base_commit=c1.commit_id,
            author_agent="sql_analyst",
            updates={
                "billing_finding": {
                    "duplicate_charge_cents": 4999,
                    "recommended_action": "REFUND_DUPLICATE",
                }
            },
            contract=contract,
        )
    )
    assert receipt.status == "MERGED"
    assert receipt.merged_commit_id is not None

    main_head = store.get_commit(store.get_ref("main").commit_id)
    assert main_head.state_tree["customer"]["ssn"] == "123-45-6789"
    assert main_head.state_tree["billing_finding"]["duplicate_charge_cents"] == 4999
    assert store.list_scratch("main") == []
    _ = exp


def test_e2e_02_120kb_mcp_log_offload_and_claim_check_rbac(
    backend: str,
    verify_e2e_health: E2EHarness,
) -> None:
    """E2E-02: 120 KB MCP log dump offloads under 2000 tokens and enforces artifact RBAC."""
    _ = backend
    broker, _, _ = verify_e2e_health.make_broker(
        expected=_ExpectedCounters(checkouts_total=1, merges_succeeded=0, min_tokens_saved=30_000)
    )
    log_records = [
        {"seq": i, "level": "ERROR", "msg": f"timeout on shard_{i % 8}_" + ("a" * 64)}
        for i in range(1400)
    ]
    raw_bytes = json.dumps(log_records).encode("utf-8")
    assert len(raw_bytes) >= 120 * 1024

    broker.init_main(
        {"incident": "504 gateway", "mcp_logs": log_records}, author_agent="LogCollector"
    )
    broker.fork_handoff("main", "worker/root_cause", "RootCauseAgent")

    rc_policy = ScopePolicy(
        allow_paths=["incident", "mcp_logs"],
        pinned_paths=["incident"],
        max_tokens=2000,
        artifact_threshold_bytes=4096,
        artifact_preview_bytes=256,
        allow_artifacts=True,
    )
    co = broker.checkout("worker/root_cause", rc_policy)

    assert co.tokens_after <= 2000
    reduction_pct = (co.tokens_before - co.tokens_after) / co.tokens_before
    assert reduction_pct > 0.90

    ptr = co.state["mcp_logs"]
    uri = ptr["uri"]
    assert uri.startswith("artifact://sha256/")
    assert len(ptr["preview"]) <= 256
    assert "array(len=1400)" in ptr["schema_hint"]

    resolved = broker.resolve_artifact(uri, rc_policy)
    assert json.loads(resolved.decode("utf-8")) == log_records

    webhook_policy = ScopePolicy(allow_paths=["incident"], allow_artifacts=False)
    with pytest.raises(ScopeAccessDeniedError) as exc:
        broker.resolve_artifact(uri, webhook_policy)
    assert exc.value.code == HandoffErrorCode.SCOPE_ACCESS_DENIED


def test_e2e_03_parallel_map_reduce_disjoint_and_reducers(
    backend: str,
    verify_e2e_health: E2EHarness,
) -> None:
    """E2E-03: 3 parallel worker threads merge disjoint sections + reducers via CAS."""
    _ = backend
    broker, store, _ = verify_e2e_health.make_broker(
        expected=_ExpectedCounters(merges_succeeded=3, merges_conflicted=0)
    )
    c1 = broker.init_main(
        {"risk_score": 0, "max_severity": 1, "flags": ["initial"], "sections": {}},
        author_agent="Supervisor",
    )

    workers = [
        ("sec_scanner", ["initial", "sec_ok", "shared_tag"], 10, 4),
        ("license_auditor", ["initial", "lic_ok", "shared_tag"], 5, 2),
        ("perf_profiler", ["initial", "perf_ok"], 12, 7),
    ]
    for name, _, _, _ in workers:
        broker.fork_handoff("main", f"worker/{name}", name)

    contract = HandoffContract(
        contract_id="map-reduce-v1",
        output_schema={"type": "object", "additionalProperties": True},
        channel_reducers={
            "$.flags": "append_unique",
            "$.risk_score": "sum_num",
            "$.max_severity": "max_val",
        },
    )

    barrier = threading.Barrier(len(workers))
    receipts: list[str] = []
    rec_lock = threading.Lock()
    errors: list[str] = []

    def run_worker(name: str, flags: list[str], points: int, sev: int) -> None:
        try:
            barrier.wait(timeout=10.0)
            rec = broker.propose_merge(
                MergeProposal(
                    source_branch=f"worker/{name}",
                    base_commit=c1.commit_id,
                    author_agent=name,
                    updates={
                        "sections": {name: {"status": "complete"}},
                        "flags": flags,
                        "risk_score": points,
                        "max_severity": sev,
                    },
                    contract=contract,
                )
            )
            with rec_lock:
                receipts.append(rec.status)
        except Exception as exc:  # pragma: no cover
            with rec_lock:
                errors.append(f"{name}: {exc!r}")

    threads = [threading.Thread(target=run_worker, args=w) for w in workers]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert errors == []
    assert receipts == ["MERGED", "MERGED", "MERGED"]

    head = store.get_commit(store.get_ref("main").commit_id)
    assert set(head.state_tree["sections"].keys()) == {
        "sec_scanner",
        "license_auditor",
        "perf_profiler",
    }
    assert sorted(head.state_tree["flags"]) == [
        "initial",
        "lic_ok",
        "perf_ok",
        "sec_ok",
        "shared_tag",
    ]
    assert head.state_tree["risk_score"] == 27
    assert head.state_tree["max_severity"] == 7


def test_e2e_04_parallel_scalar_conflict_and_arbitrator_resolution(
    backend: str,
    verify_e2e_health: E2EHarness,
) -> None:
    """E2E-04: Scalar conflict leaves main at C2; SupervisorArbitrator merges dual parents."""
    _ = backend
    broker, store, _ = verify_e2e_health.make_broker(
        expected=_ExpectedCounters(merges_succeeded=2, merges_conflicted=1)
    )
    c1 = broker.init_main({"refund_decision": "PENDING"}, author_agent="Supervisor")
    broker.fork_handoff("main", "worker/billing", "BillingAgent")
    broker.fork_handoff("main", "worker/fraud", "FraudAgent")

    r_billing = broker.propose_merge(
        MergeProposal(
            source_branch="worker/billing",
            base_commit=c1.commit_id,
            author_agent="BillingAgent",
            updates={"refund_decision": "APPROVE_FULL"},
        )
    )
    assert r_billing.status == "MERGED"
    c2_id = r_billing.merged_commit_id
    assert c2_id is not None

    # FraudAgent commits its own branch head before proposing merge from C1
    fraud_head = broker.commit_state(
        "worker/fraud",
        {"refund_decision": "REJECT_FRAUD"},
        author_agent="FraudAgent",
    )
    r_fraud = broker.propose_merge(
        MergeProposal(
            source_branch="worker/fraud",
            base_commit=c1.commit_id,
            author_agent="FraudAgent",
            updates={"refund_decision": "REJECT_FRAUD"},
        )
    )
    assert r_fraud.status == "CONFLICT"
    assert r_fraud.error_code == HandoffErrorCode.MERGE_CONFLICT
    assert len(r_fraud.conflicts) == 1
    c_item = r_fraud.conflicts[0]
    assert (c_item.path, c_item.base_val, c_item.main_val, c_item.worker_val) == (
        "$.refund_decision",
        "PENDING",
        "APPROVE_FULL",
        "REJECT_FRAUD",
    )
    assert store.get_ref("main").commit_id == c2_id

    # Arbitrator resolves conflict referencing both C2 and FraudAgent's branch tip
    broker.fork_handoff("main", "worker/arbitrator", "SupervisorArbitrator")
    r_arb = broker.propose_merge(
        MergeProposal(
            source_branch="worker/arbitrator",
            base_commit=c2_id,
            author_agent="SupervisorArbitrator",
            updates={"refund_decision": "ESCALATE_MANUAL_REVIEW"},
            resolution_parents=[c2_id, fraud_head.commit_id],
        )
    )
    assert r_arb.status == "MERGED"
    c3_id = r_arb.merged_commit_id
    assert c3_id is not None
    c3 = store.get_commit(c3_id)
    assert set([c2_id, fraud_head.commit_id]).issubset(set(c3.parents))
    assert c3.state_tree["refund_decision"] == "ESCALATE_MANUAL_REVIEW"


def test_e2e_05_dead_retry_compaction_12_turns(
    backend: str,
    verify_e2e_health: E2EHarness,
) -> None:
    """E2E-05: 10 superseded failed 5 KB pytest retries are evicted while turns 11-12 remain."""
    _ = backend
    broker, _, _ = verify_e2e_health.make_broker(
        expected=_ExpectedCounters(checkouts_total=1, min_tokens_saved=10_000)
    )
    broker.init_main({"task_requirements": "Fix off-by-one bug in parser"})
    broker.fork_handoff("main", "worker/fixer", "CodeFixerAgent")

    for turn in range(1, 11):
        broker.record_scratch(
            "worker/fixer",
            "CodeFixerAgent",
            "tool_error",
            {"pytest_trace": f"FAIL turn {turn}: " + ("AssertionError at line 42\n" * 180)},
            turn_index=turn,
            status="superseded",
            tool_name="run_pytest",
        )
    broker.record_scratch(
        "worker/fixer",
        "CodeFixerAgent",
        "tool_result",
        {"summary": "42 passed in 0.4s"},
        turn_index=11,
        status="ok",
        tool_name="run_pytest",
    )
    broker.record_scratch(
        "worker/fixer",
        "CodeFixerAgent",
        "summary",
        {"patch": "Fixed <= boundary condition"},
        turn_index=12,
        status="ok",
    )

    reviewer_policy = ScopePolicy(
        pinned_paths=["task_requirements"],
        max_tokens=1200,
        prune_superseded_retries=True,
        keep_last_n_turns=2,
    )
    co = broker.checkout("worker/fixer", reviewer_policy)
    assert co.tokens_after <= 1200
    assert co.state["task_requirements"] == "Fix off-by-one bug in parser"
    assert [ev.turn_index for ev in co.scratch] == [11, 12]


def test_e2e_06_adversarial_nested_pii_smuggling(
    backend: str,
    verify_e2e_health: E2EHarness,
) -> None:
    """E2E-06: Nested array SSN, traceback PAN, and Bearer JWT scrubbed; main lossless."""
    _ = backend
    broker, store, _ = verify_e2e_health.make_broker(
        expected=_ExpectedCounters(checkouts_total=1, min_pii_redactions=3)
    )
    original_state = {
        "orders": [
            {"id": "ord-1"},
            {"id": "ord-2"},
            {"id": "ord-3", "billing_notes": "Customer SSN 123-45-6789 requested callback"},
        ],
        "tool_traceback": "ValueError: card 4532-0151-1283-0366 declined",
        "debug_headers": {
            "Authorization": "Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.hdr.sig1234"
        },
    }
    c1 = broker.init_main(original_state, author_agent="System")
    broker.fork_handoff("main", "worker/analytics", "AnalyticsSubAgent")

    co = broker.checkout("worker/analytics", ScopePolicy(enable_regex_pii_scan=True))
    dumped = json.dumps(co.state)
    assert "123-45-6789" not in dumped
    assert "4532-0151-1283-0366" not in dumped
    assert "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9" not in dumped

    assert store.get_commit(c1.commit_id).state_tree == original_state


def test_e2e_07_contract_violation_and_self_correction_loop(
    backend: str,
    verify_e2e_health: E2EHarness,
) -> None:
    """E2E-07: Attempt 1 fails SCHEMA_VALIDATION_FAILED; Attempt 2 fixes payload and merges."""
    _ = backend
    broker, store, _ = verify_e2e_health.make_broker(
        expected=_ExpectedCounters(merges_succeeded=1, merges_conflicted=0)
    )
    c1 = broker.init_main({"jurisdiction": "US-NY", "tax_cents": 0, "citations": ["INIT"]})
    broker.fork_handoff("main", "worker/tax", "TaxSummaryAgent")

    contract = HandoffContract(
        contract_id="TaxSummaryContract",
        output_schema={
            "type": "object",
            "additionalProperties": False,
            "required": ["jurisdiction", "tax_cents", "citations"],
            "properties": {
                "jurisdiction": {"type": "string", "minLength": 2},
                "tax_cents": {"type": "integer", "minimum": 0},
                "citations": {"type": "array", "items": {"type": "string"}, "minItems": 1},
            },
        },
    )

    attempt1 = broker.propose_merge(
        MergeProposal(
            source_branch="worker/tax",
            base_commit=c1.commit_id,
            author_agent="TaxSummaryAgent",
            updates={"tax_cents": "-50", "citations": [], "raw_prompt_dump": "secret"},
            contract=contract,
        )
    )
    assert attempt1.status == "REJECTED"
    assert attempt1.error_code == HandoffErrorCode.SCHEMA_VALIDATION_FAILED
    assert len(attempt1.validation_errors) >= 3
    assert store.get_ref("main").commit_id == c1.commit_id
    assert broker.metrics.snapshot()["schema_rejections_total"] == 1

    attempt2 = broker.propose_merge(
        MergeProposal(
            source_branch="worker/tax",
            base_commit=c1.commit_id,
            author_agent="TaxSummaryAgent",
            updates={"jurisdiction": "US-NY", "tax_cents": 825, "citations": ["NY-TAX-2026"]},
            contract=contract,
        )
    )
    assert attempt2.status == "MERGED"
    head = store.get_commit(store.get_ref("main").commit_id)
    assert head.state_tree["tax_cents"] == 825


def test_e2e_08_cyclic_delegation_circuit_breaker(
    backend: str,
    verify_e2e_health: E2EHarness,
) -> None:
    """E2E-08: Cyclic A->B->C->A and depth > max_handoff_depth=4 halt deterministically."""
    _ = backend
    broker, store, _ = verify_e2e_health.make_broker()
    c1 = broker.init_main({"task": "triage"}, author_agent="AgentA")

    broker.fork_handoff("main", "d1", "AgentB", policy=ScopePolicy(max_handoff_depth=4))
    broker.fork_handoff("d1", "d2", "AgentC", policy=ScopePolicy(max_handoff_depth=4))

    with pytest.raises(HandoffError) as cyc_exc:
        broker.fork_handoff(
            "d2",
            "d3_cyc",
            "AgentA",
            policy=ScopePolicy(max_handoff_depth=4, allow_cycles=False),
        )
    assert cyc_exc.value.code == HandoffErrorCode.DELEGATION_CYCLE_DETECTED

    broker.fork_handoff(
        "d2",
        "d3",
        "AgentD",
        policy=ScopePolicy(max_handoff_depth=4, allow_cycles=True),
    )
    broker.fork_handoff(
        "d3",
        "d4",
        "AgentE",
        policy=ScopePolicy(max_handoff_depth=4, allow_cycles=True),
    )
    with pytest.raises(HandoffError) as depth_exc:
        broker.fork_handoff(
            "d4",
            "d5",
            "AgentF",
            policy=ScopePolicy(max_handoff_depth=4, allow_cycles=True),
        )
    assert depth_exc.value.code == HandoffErrorCode.MAX_HANDOFF_DEPTH_EXCEEDED
    assert store.get_ref("main").commit_id == c1.commit_id
    assert store.get_ref("d4").handoff_depth == 4


def test_e2e_09_poisoning_rollback_and_time_travel_audit(
    backend: str,
    verify_e2e_health: E2EHarness,
) -> None:
    """E2E-09: Rollback creates append-only C5 matching C2; reconstruct_checkout replays C3."""
    _ = backend
    broker, store, _ = verify_e2e_health.make_broker(expected=_ExpectedCounters(checkouts_total=1))
    c1 = broker.init_main({"stage": "intake", "discount_pct": 0})
    c2 = broker.commit_state("main", {"stage": "research", "discount_pct": 5}, author_agent="res")
    c3 = broker.commit_state(
        "main",
        {"stage": "poisoned_pricing", "discount_pct": 99},
        author_agent="hallucinator",
    )
    c4 = broker.commit_state("main", {"stage": "draft_email"}, author_agent="writer")

    c5 = broker.rollback(
        "main",
        c2.commit_id,
        author_agent="compliance_op",
        reason="Hallucinated discount tier in C3",
    )
    assert c5.parents == [c4.commit_id]
    assert c5.state_tree == c2.state_tree
    assert store.is_ancestor(c1.commit_id, c5.commit_id)
    assert store.is_ancestor(c3.commit_id, c5.commit_id)

    audit_c3 = broker.reconstruct_checkout(c3.commit_id, ScopePolicy())
    assert audit_c3.state["discount_pct"] == 99
    assert audit_c3.state["stage"] == "poisoned_pricing"


def test_e2e_10_mid_merge_sigkill_crash_recovery_and_idempotent_replay(
    tmp_path: Path,
    verify_e2e_health: E2EHarness,
) -> None:
    """E2E-10: Mid-merge os._exit(137) at before_ref_cas:1 recovers cleanly with req-991 replay."""
    db_path = tmp_path / "e2e10.sqlite"
    store = SQLiteWALStore(db_path)
    broker = ContextBroker(store=store, clock=VirtualClock(auto_step_ns=1000))
    c1 = broker.init_main({"status": "pending"}, author_agent="intake")
    broker.fork_handoff("main", "worker/analyst", "analyst")
    store.close()

    artifact_payload = {"rows": [{"idx": i, "blob": "k" * 80} for i in range(700)]}
    assert len(json.dumps(artifact_payload).encode("utf-8")) >= 64 * 1024

    child_code = f"""
from ctx_handoff import ContextBroker, MergeProposal
from ctx_handoff.store import SQLiteWALStore

s = SQLiteWALStore({str(db_path)!r})
b = ContextBroker(store=s)
ptr = b.offload_artifact("worker/analyst", {artifact_payload!r}, origin_path="$.report")
b.propose_merge(MergeProposal(
    source_branch="worker/analyst",
    base_commit={c1.commit_id!r},
    author_agent="analyst",
    updates={{"status": "complete", "report": ptr.model_dump(mode="json")}},
    idempotency_key="req-991",
))
"""
    env = dict(os.environ)
    env["CTX_CRASH_AT"] = "before_ref_cas:1"
    proc = subprocess.run(
        [sys.executable, "-c", child_code],
        cwd=str(REPO_ROOT),
        env=env,
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 137

    rec_store = SQLiteWALStore(db_path)
    rec_broker = ContextBroker(store=rec_store, clock=VirtualClock(start_ns=5_000_000_000))
    verify_e2e_health.register(
        rec_broker,
        rec_store,
        _ExpectedCounters(merges_succeeded=1, merges_conflicted=0),
    )

    assert rec_store.integrity_check() == "ok"
    assert rec_store.get_ref("main").commit_id == c1.commit_id

    ptr = rec_broker.offload_artifact("worker/analyst", artifact_payload, origin_path="$.report")
    prop = MergeProposal(
        source_branch="worker/analyst",
        base_commit=c1.commit_id,
        author_agent="analyst",
        updates={"status": "complete", "report": ptr.model_dump(mode="json")},
        idempotency_key="req-991",
    )
    r_c2 = rec_broker.propose_merge(prop)
    assert r_c2.status == "MERGED"
    assert r_c2.replayed is False
    c2_id = r_c2.merged_commit_id
    assert c2_id is not None

    r_third = rec_broker.propose_merge(prop)
    assert r_third.status == "MERGED"
    assert r_third.replayed is True
    assert r_third.merged_commit_id == c2_id
    assert rec_store.get_ref("main").commit_id == c2_id


def test_e2e_11_langgraph_multi_node_pipeline(
    backend: str,
    verify_e2e_health: E2EHarness,
) -> None:
    """E2E-11: 3-node LangGraph pipeline via ScopedSubgraphNode isolates secrets and strips keys."""
    _ = backend
    broker, _, _ = verify_e2e_health.make_broker(
        expected=_ExpectedCounters(checkouts_total=3, merges_succeeded=3)
    )

    observed_research_input: dict[str, Any] = {}

    def triage_fn(st: dict[str, Any]) -> dict[str, Any]:
        return {"triage_category": "billing_dispute", "priority": "high"}

    def research_fn(st: dict[str, Any]) -> dict[str, Any]:
        observed_research_input.update(st)
        return {
            "finding": "Overcharged $49.99 on Oct 12",
            "undeclared_scratch": "do-not-merge-me",
        }

    def responder_fn(st: dict[str, Any]) -> dict[str, Any]:
        return {"customer_reply": f"Approved fix: {st['finding']}"}

    triage_node = ScopedSubgraphNode(
        broker,
        triage_fn,
        node_name="triage_node",
        policy=ScopePolicy(allow_paths=["ticket_id", "summary"]),
    )
    research_node = ScopedSubgraphNode(
        broker,
        research_fn,
        node_name="research_subgraph_node",
        policy=ScopePolicy(
            allow_paths=["ticket_id", "summary", "triage_category"],
            deny_paths=["api_secret", "user_ssn"],
            max_tokens=1000,
        ),
        contract=HandoffContract(
            contract_id="ResearchFinding",
            strip_undeclared_keys=True,
            output_schema={
                "type": "object",
                "additionalProperties": False,
                "required": ["finding"],
                "properties": {"finding": {"type": "string"}},
            },
        ),
    )
    responder_node = ScopedSubgraphNode(
        broker,
        responder_fn,
        node_name="responder_node",
        policy=ScopePolicy(allow_paths=["finding", "triage_category"]),
    )

    state0: dict[str, Any] = {
        "ticket_id": "T-500",
        "summary": "Duplicate invoice",
        "api_secret": "sk-top-secret-key",
        "user_ssn": "123-45-6789",
        "bulky_dump": "x" * 6000,
    }
    state1 = triage_node(state0)
    state2 = research_node(state1)
    state3 = responder_node(state2)

    assert "api_secret" not in observed_research_input
    assert "user_ssn" not in observed_research_input
    assert "undeclared_scratch" not in state2
    assert state3["customer_reply"] == "Approved fix: Overcharged $49.99 on Oct 12"
    assert state3["api_secret"] == "sk-top-secret-key"


def test_e2e_12_openai_agents_sdk_handoff_pipeline(
    backend: str,
    verify_e2e_health: E2EHarness,
) -> None:
    """E2E-12: 3-agent OpenAI SDK handoff compacts history, masks PII, and records commits."""
    _ = backend
    broker, store, _ = verify_e2e_health.make_broker(
        expected=_ExpectedCounters(
            checkouts_total=2,
            merges_succeeded=2,
            min_tokens_saved=5000,
            min_pii_redactions=2,
        )
    )

    tool_dump = json.dumps(
        {"ledger_rows": [{"id": i, "val": "v_" + ("a" * 60)} for i in range(340)]}
    )
    assert len(tool_dump.encode("utf-8")) > 25 * 1024

    raw_data = HandoffInputData(
        input_history=[
            {"role": "user", "content": "Refund card 4532-0151-1283-0366 for SSN 123-45-6789"}
        ],
        new_items=[{"role": "tool", "name": "fetch_ledger", "content": tool_dump}],
        context={"ticket_id": "T-900", "raw_card": "4532015112830366"},
    )

    billing_policy = ScopePolicy(
        allow_paths=["input_history", "new_items", "context.ticket_id"],
        deny_paths=["context.raw_card"],
        max_tokens=1500,
        artifact_threshold_bytes=1024,
        enable_regex_pii_scan=True,
    )
    to_billing = ScopedHandoffFilter(
        broker,
        from_agent="FrontDeskAgent",
        to_agent="BillingSpecialist",
        policy=billing_policy,
    )
    billing_input = to_billing(raw_data)
    billing_dumped = json.dumps(
        {
            "history": billing_input.input_history,
            "items": billing_input.new_items,
            "context": billing_input.context,
        }
    )
    assert "4532-0151-1283-0366" not in billing_dumped
    assert "123-45-6789" not in billing_dumped
    assert "4532015112830366" not in billing_dumped
    assert billing_input.new_items[0]["content"]["uri"].startswith("artifact://sha256/")
    # Verify claim-check URI resolves cleanly
    sha = parse_artifact_uri(billing_input.new_items[0]["content"]["uri"])
    assert store.get_artifact(sha).pointer.byte_size > 25 * 1024

    billing_merge = GuardedMergeCallback(
        broker,
        author_agent="BillingSpecialist",
        contract=HandoffContract(
            contract_id="BillingSpecialistResult",
            output_schema={
                "type": "object",
                "required": ["billing_decision"],
                "properties": {"billing_decision": {"type": "string"}},
            },
        ),
    )
    assert to_billing.last_branch is not None and to_billing.last_base_commit is not None
    r1 = billing_merge(
        to_billing.last_branch,
        to_billing.last_base_commit,
        {"billing_decision": "REFUND_VALIDATED"},
    )
    assert r1.status == "MERGED"

    to_compliance = ScopedHandoffFilter(
        broker,
        from_agent="BillingSpecialist",
        to_agent="ComplianceAuditor",
        policy=billing_policy,
    )
    compliance_input = to_compliance(
        HandoffInputData(
            input_history=billing_input.input_history,
            new_items=billing_input.new_items,
            context={"ticket_id": "T-900", "billing_decision": "REFUND_VALIDATED"},
        )
    )
    assert to_compliance.last_branch is not None and to_compliance.last_base_commit is not None
    compliance_merge = GuardedMergeCallback(broker, author_agent="ComplianceAuditor")
    r2 = compliance_merge(
        to_compliance.last_branch,
        to_compliance.last_base_commit,
        {"compliance_cleared": True},
    )
    assert r2.status == "MERGED"
    assert compliance_input.input_history[0]["role"] == "user"
