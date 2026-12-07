"""Exhaustive FMEA-01..FMEA-10 and HandoffErrorCode (12/12) conformance suite (T4.1)."""

from __future__ import annotations

import json
import os
import sqlite3
import subprocess
import sys
from pathlib import Path

import pytest

from conformance.markers import error_code, fmea, parse_declared_fmea_ids, validate_coverage
from ctx_handoff import (
    ArtifactIntegrityError,
    BudgetExceededError,
    ContextBroker,
    HandoffContract,
    HandoffError,
    HandoffErrorCode,
    MergeProposal,
    NonCanonicalPayloadError,
    ScopeAccessDeniedError,
    ScopePolicy,
    VirtualClock,
)
from ctx_handoff.core import canonical_dumps
from ctx_handoff.store import SQLiteWALStore

REPO_ROOT = Path(__file__).resolve().parent.parent


@fmea("FMEA-01", codes=[HandoffErrorCode.SCHEMA_VALIDATION_FAILED])
def test_fmea_01_contract_schema_violation() -> None:
    """Worker payload violating HandoffContract is rejected without mutating main."""
    broker = ContextBroker(clock=VirtualClock())
    c1 = broker.init_main({"tax_cents": 0, "jurisdiction": "US-CA"})
    broker.fork_handoff("main", "worker/tax", "tax_agent")

    contract = HandoffContract(
        contract_id="tax-v1",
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
    receipt = broker.propose_merge(
        MergeProposal(
            source_branch="worker/tax",
            base_commit=c1.commit_id,
            author_agent="tax_agent",
            updates={"tax_cents": -50, "citations": [], "raw_prompt": "leak"},
            contract=contract,
        )
    )
    assert receipt.status == "REJECTED"
    assert receipt.error_code == HandoffErrorCode.SCHEMA_VALIDATION_FAILED
    assert len(receipt.validation_errors) >= 3
    assert broker.store.get_ref("main").commit_id == c1.commit_id
    assert broker.metrics.snapshot()["schema_rejections_total"] == 1

    # Post-merge schema violation after reducer accumulation is also rejected cleanly
    post_contract = HandoffContract(
        contract_id="tax-post-v1",
        output_schema={
            "type": "object",
            "required": ["tax_cents"],
            "properties": {"tax_cents": {"type": "integer", "minimum": 0}},
        },
        channel_reducers={"$.tax_cents": "sum_num"},
        post_merge_schema={
            "type": "object",
            "required": ["tax_cents"],
            "properties": {"tax_cents": {"type": "integer", "maximum": 1000}},
        },
    )
    post_receipt = broker.propose_merge(
        MergeProposal(
            source_branch="worker/tax",
            base_commit=c1.commit_id,
            author_agent="tax_agent",
            updates={"tax_cents": 1500},
            contract=post_contract,
        )
    )
    assert post_receipt.status == "REJECTED"
    assert post_receipt.error_code == HandoffErrorCode.SCHEMA_VALIDATION_FAILED
    assert broker.store.get_ref("main").commit_id == c1.commit_id


@fmea("FMEA-02", codes=[HandoffErrorCode.SCOPE_ACCESS_DENIED])
def test_fmea_02_nested_pii_and_scope_bypass() -> None:
    """Nested PII smuggling is neutralized and confused-deputy artifact access is denied."""
    broker = ContextBroker(clock=VirtualClock(), hmac_key=b"fmea-02-key")
    broker.init_main(
        {
            "orders": [
                {"billing_notes": "Customer SSN 123-45-6789"},
                {"tool_json": json.dumps({"card_pan": "4532015112830366"})},
            ],
            "traceback": "ValueError: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.aaa.bbb",
            "secret_blob": {"secret": "internal-only"},
        }
    )
    co = broker.checkout(
        "main",
        ScopePolicy(
            allow_paths=["orders", "traceback"],
            deny_paths=["secret_blob"],
            enable_regex_pii_scan=True,
        ),
    )
    dumped = json.dumps(co.state)
    assert "123-45-6789" not in dumped
    assert "4532015112830366" not in dumped
    assert "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9" not in dumped
    assert "secret_blob" not in co.state

    ptr = broker.offload_artifact("main", {"rows": [1, 2]}, origin_path="$.secret_blob")
    with pytest.raises(ScopeAccessDeniedError) as exc:
        broker.resolve_artifact(
            ptr.uri, ScopePolicy(deny_paths=["secret_blob"], allow_artifacts=True)
        )
    assert exc.value.code == HandoffErrorCode.SCOPE_ACCESS_DENIED

    # Descendant PII inside a permitted parent artifact must be scrubbed on resolve_artifact
    orders_ptr = broker.offload_artifact(
        "main",
        {"id": "ord-1", "ssn": "123-45-6789", "internal_key": "do-not-expose"},
        origin_path="$.orders",
    )
    resolved_orders = broker.resolve_artifact(
        orders_ptr.uri,
        ScopePolicy(
            allow_paths=["orders"],
            deny_paths=["orders.internal_key"],
            tokenize_pii=["orders.ssn"],
            allow_artifacts=True,
        ),
    )
    resolved_text = resolved_orders.decode("utf-8")
    assert "123-45-6789" not in resolved_text
    assert "internal_key" not in resolved_text
    assert "<PII:SSN:" in resolved_text


@fmea("FMEA-03")
def test_fmea_03_large_tool_payload_auto_offload() -> None:
    """100 KB tool payload exceeding max_tokens auto-offloads to artifact:// under ceiling."""
    broker = ContextBroker(clock=VirtualClock())
    large_logs = [{"idx": i, "line": "debug_payload_" + ("x" * 70)} for i in range(1100)]
    broker.init_main({"task": "investigate", "server_logs": large_logs})

    policy = ScopePolicy(pinned_paths=["task"], max_tokens=1500, artifact_threshold_bytes=4096)
    co = broker.checkout("main", policy)
    assert co.tokens_after <= 1500
    assert co.tokens_before > 15_000
    assert len(co.offloaded_artifacts) == 1

    uri = co.state["server_logs"]["uri"]
    assert uri.startswith("artifact://sha256/")
    raw = broker.resolve_artifact(uri, policy)
    assert json.loads(raw.decode("utf-8")) == large_logs


@fmea("FMEA-04", codes=[HandoffErrorCode.MERGE_CONFLICT])
def test_fmea_04_parallel_scalar_merge_conflict() -> None:
    """Contradictory scalar mutations from shared base_commit emit structured MergeConflict."""
    broker = ContextBroker(clock=VirtualClock())
    c1 = broker.init_main({"refund_decision": "PENDING"})
    broker.fork_handoff("main", "worker/billing", "billing")
    broker.fork_handoff("main", "worker/fraud", "fraud")

    r1 = broker.propose_merge(
        MergeProposal(
            source_branch="worker/billing",
            base_commit=c1.commit_id,
            author_agent="billing",
            updates={"refund_decision": "APPROVE_FULL"},
        )
    )
    assert r1.status == "MERGED"
    c2_id = r1.merged_commit_id
    assert c2_id is not None

    r2 = broker.propose_merge(
        MergeProposal(
            source_branch="worker/fraud",
            base_commit=c1.commit_id,
            author_agent="fraud",
            updates={"refund_decision": "REJECT_FRAUD"},
        )
    )
    assert r2.status == "CONFLICT"
    assert r2.error_code == HandoffErrorCode.MERGE_CONFLICT
    assert len(r2.conflicts) == 1
    assert r2.conflicts[0].path == "$.refund_decision"
    assert broker.store.get_ref("main").commit_id == c2_id


@fmea("FMEA-05")
def test_fmea_05_mid_merge_crash_recovery(tmp_path: Path) -> None:
    """Process killed via os._exit(137) before ref CAS recovers cleanly with idempotent replay."""
    db_path = tmp_path / "fmea05.sqlite"
    store = SQLiteWALStore(db_path)
    broker = ContextBroker(store=store, clock=VirtualClock())
    c1 = broker.init_main({"status": "open"})
    broker.fork_handoff("main", "worker/analyst", "analyst")
    store.close()

    child_script = f"""
from ctx_handoff import ContextBroker, MergeProposal
from ctx_handoff.store import SQLiteWALStore
s = SQLiteWALStore({str(db_path)!r})
b = ContextBroker(store=s)
b.propose_merge(MergeProposal(
    source_branch="worker/analyst",
    base_commit={c1.commit_id!r},
    author_agent="analyst",
    updates={{"status": "resolved"}},
    idempotency_key="fmea05-req",
))
"""
    env = dict(os.environ)
    env["CTX_CRASH_AT"] = "before_ref_cas:1"
    proc = subprocess.run(
        [sys.executable, "-c", child_script],
        cwd=str(REPO_ROOT),
        env=env,
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 137

    recovered_store = SQLiteWALStore(db_path)
    try:
        assert recovered_store.integrity_check() == "ok"
        assert recovered_store.get_ref("main").commit_id == c1.commit_id

        recovered_broker = ContextBroker(store=recovered_store, clock=VirtualClock())
        prop = MergeProposal(
            source_branch="worker/analyst",
            base_commit=c1.commit_id,
            author_agent="analyst",
            updates={"status": "resolved"},
            idempotency_key="fmea05-req",
        )
        r1 = recovered_broker.propose_merge(prop)
        assert r1.status == "MERGED"
        assert r1.replayed is False

        r2 = recovered_broker.propose_merge(prop)
        assert r2.replayed is True
        assert r2.merged_commit_id == r1.merged_commit_id
    finally:
        recovered_store.close()


@fmea("FMEA-06", codes=[HandoffErrorCode.BUDGET_EXCEEDED])
def test_fmea_06_pinned_invariants_exceed_budget() -> None:
    """Checkout fails fast with BUDGET_EXCEEDED when Tier-0 invariants exceed max_tokens."""
    broker = ContextBroker(clock=VirtualClock())
    broker.init_main({"system_rules": "Mandatory compliance rule text. " * 30})
    with pytest.raises(BudgetExceededError) as exc:
        broker.checkout("main", ScopePolicy(pinned_paths=["system_rules"], max_tokens=10))
    assert exc.value.code == HandoffErrorCode.BUDGET_EXCEEDED

    # Contract-required fields and nested artifact:// pointers must also fail closed, never truncate
    ptr = broker.offload_artifact("main", {"rows": ["z" * 100]}, origin_path="$.nested.logs")
    broker.commit_state(
        "main",
        {
            "required_field": "Required compliance key " * 10,
            "nested": {"logs": ptr.model_dump(mode="json")},
        },
        author_agent="ops",
    )
    with pytest.raises(BudgetExceededError) as req_exc:
        broker.checkout(
            "main",
            ScopePolicy(required_paths=["required_field"], max_tokens=15),
        )
    assert req_exc.value.code == HandoffErrorCode.BUDGET_EXCEEDED


@fmea("FMEA-07", codes=[HandoffErrorCode.INVALID_BASE_COMMIT])
def test_fmea_07_non_ancestor_base_commit_rejected() -> None:
    """Merge referencing missing or non-ancestor base_commit fails with INVALID_BASE_COMMIT."""
    broker = ContextBroker(clock=VirtualClock())
    broker.init_main({"v": 1})
    broker.fork_handoff("main", "worker/forged", "forger")

    forged_base = "f" * 64
    receipt = broker.propose_merge(
        MergeProposal(
            source_branch="worker/forged",
            base_commit=forged_base,
            author_agent="forger",
            updates={"v": 2},
        )
    )
    assert receipt.status == "REJECTED"
    assert receipt.error_code == HandoffErrorCode.INVALID_BASE_COMMIT


@fmea("FMEA-08", codes=[HandoffErrorCode.ARTIFACT_INTEGRITY_ERROR])
def test_fmea_08_dangling_and_corrupt_artifact_rejected(tmp_path: Path) -> None:
    """Missing, malformed, or bit-flipped artifact:// reads raise ARTIFACT_INTEGRITY_ERROR."""
    db_path = tmp_path / "fmea08.sqlite"
    store = SQLiteWALStore(db_path)
    broker = ContextBroker(store=store, clock=VirtualClock())
    try:
        broker.init_main({"init": True})
        policy = ScopePolicy(allow_artifacts=True)

        with pytest.raises(ArtifactIntegrityError) as bad_uri_exc:
            broker.resolve_artifact("artifact://sha256/not-hex", policy)
        assert bad_uri_exc.value.code == HandoffErrorCode.ARTIFACT_INTEGRITY_ERROR

        with pytest.raises(ArtifactIntegrityError) as missing_exc:
            broker.resolve_artifact("artifact://sha256/" + ("a" * 64), policy)
        assert missing_exc.value.code == HandoffErrorCode.ARTIFACT_INTEGRITY_ERROR

        ptr = broker.offload_artifact("main", {"rows": [1, 2, 3]})
        conn = sqlite3.connect(str(db_path))
        try:
            conn.execute(
                "UPDATE artifacts SET payload = ? WHERE sha256 = ?;",
                (sqlite3.Binary(b'{"rows":[9,9,9]}'), ptr.sha256),
            )
            conn.commit()
        finally:
            conn.close()

        with pytest.raises(ArtifactIntegrityError) as corrupt_exc:
            broker.resolve_artifact(ptr.uri, policy)
        assert corrupt_exc.value.code == HandoffErrorCode.ARTIFACT_INTEGRITY_ERROR
    finally:
        store.close()


@fmea(
    "FMEA-09",
    codes=[HandoffErrorCode.MAX_HANDOFF_DEPTH_EXCEEDED, HandoffErrorCode.DELEGATION_CYCLE_DETECTED],
)
def test_fmea_09_cyclic_and_deep_delegation_halted() -> None:
    """Cyclic A->B->A handoffs and depth > max_handoff_depth are halted deterministically."""
    broker = ContextBroker(clock=VirtualClock())
    broker.init_main({"task": "loop"}, author_agent="agent_a")
    broker.fork_handoff("main", "b1", "agent_b")
    broker.fork_handoff("b1", "b2", "agent_c")

    with pytest.raises(HandoffError) as cyc_exc:
        broker.fork_handoff("b2", "b3", "agent_a", policy=ScopePolicy(allow_cycles=False))
    assert cyc_exc.value.code == HandoffErrorCode.DELEGATION_CYCLE_DETECTED

    with pytest.raises(HandoffError) as depth_exc:
        broker.fork_handoff(
            "b2",
            "b3",
            "agent_d",
            policy=ScopePolicy(allow_cycles=True, max_handoff_depth=2),
        )
    assert depth_exc.value.code == HandoffErrorCode.MAX_HANDOFF_DEPTH_EXCEEDED


@fmea("FMEA-10", codes=[HandoffErrorCode.NON_CANONICAL_PAYLOAD])
def test_fmea_10_non_canonical_floats_rejected() -> None:
    """NaN and +/-Infinity payloads are rejected with NON_CANONICAL_PAYLOAD before storage."""
    broker = ContextBroker(clock=VirtualClock())
    c1 = broker.init_main({"ok": 1})

    for bad in (float("nan"), float("inf"), float("-inf")):
        with pytest.raises(NonCanonicalPayloadError) as exc:
            canonical_dumps({"bad": bad})
        assert exc.value.code == HandoffErrorCode.NON_CANONICAL_PAYLOAD

        with pytest.raises(NonCanonicalPayloadError):
            broker.commit_state("main", {"bad": bad}, author_agent="bad_agent")

    assert broker.store.get_ref("main").commit_id == c1.commit_id


@error_code(
    HandoffErrorCode.BRANCH_NOT_FOUND,
    HandoffErrorCode.COMMIT_NOT_FOUND,
    HandoffErrorCode.CAS_CONFLICT,
)
def test_store_lookup_and_cas_error_codes() -> None:
    """Verify BRANCH_NOT_FOUND, COMMIT_NOT_FOUND, and CAS_CONFLICT error codes."""
    broker = ContextBroker(clock=VirtualClock())
    broker.init_main({"step": 0})

    with pytest.raises(HandoffError) as br_exc:
        broker.checkout("missing/branch")
    assert br_exc.value.code == HandoffErrorCode.BRANCH_NOT_FOUND

    with pytest.raises(HandoffError) as cm_exc:
        broker.reconstruct_checkout("0" * 64)
    assert cm_exc.value.code == HandoffErrorCode.COMMIT_NOT_FOUND

    with pytest.raises(HandoffError) as cas_exc:
        broker.fork_handoff("main", "main", "duplicate")
    assert cas_exc.value.code == HandoffErrorCode.CAS_CONFLICT


def test_mechanical_enforcer_rejects_uncovered_items() -> None:
    """Verify validate_coverage fails whenever any FMEA row or HandoffErrorCode is omitted."""
    declared = parse_declared_fmea_ids(REPO_ROOT / "docs" / "failure-modes.md")
    assert len(declared) == 10
    all_codes = set(HandoffErrorCode)

    assert validate_coverage(declared, declared, all_codes) == []
    assert validate_coverage(declared, declared - {"FMEA-05"}, all_codes)
    assert validate_coverage(declared, declared | {"FMEA-99"}, all_codes)
    assert validate_coverage(declared, declared, all_codes - {HandoffErrorCode.CAS_CONFLICT})
