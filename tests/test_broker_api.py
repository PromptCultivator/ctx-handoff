"""Full lifecycle ContextBroker API and telemetry parity tests (T3.6)."""

from __future__ import annotations

import json

import pytest

from ctx_handoff import (
    BudgetExceededError,
    ContextBroker,
    HandoffContract,
    HandoffError,
    HandoffErrorCode,
    MergeProposal,
    ScopeAccessDeniedError,
    ScopePolicy,
    VirtualClock,
)
from ctx_handoff.store import SQLiteWALStore


def test_broker_full_lifecycle_and_metrics_parity(tmp_path: pytest.TempPathFactory) -> None:
    """Test init, fork, checkout, scratch, artifact offload/resolve, merge, conflict, rollback."""
    db_path = tmp_path / "broker.sqlite"  # type: ignore[operator]
    store = SQLiteWALStore(db_path)
    clock = VirtualClock(auto_step_ns=1000)
    broker = ContextBroker(store=store, clock=clock, hmac_key=b"broker-test-key")

    try:
        c1 = broker.init_main(
            {
                "customer": {"id": "c-42", "ssn": "123-45-6789", "card_pan": "4532015112830366"},
                "issue": "Double charge",
                "refund_decision": "PENDING",
                "big_log": {"entries": [{"idx": i, "line": "x" * 60} for i in range(150)]},
            },
            author_agent="intake",
        )

        # Fork worker/sql
        broker.fork_handoff("main", "worker/sql", "sql_analyst")
        sql_policy = ScopePolicy(
            allow_paths=["customer.id", "customer.ssn", "issue", "big_log"],
            deny_paths=["customer.card_pan"],
            tokenize_pii=["customer.ssn"],
            max_tokens=1500,
            artifact_threshold_bytes=2048,
        )
        co = broker.checkout("worker/sql", sql_policy)
        assert co.tokens_after <= 1500
        assert co.pii_redactions == 1
        assert co.state["customer"]["ssn"].startswith("<PII:SSN:")
        assert "card_pan" not in co.state["customer"]
        assert len(co.offloaded_artifacts) == 1

        # Scratch event stays isolated on worker/sql
        broker.record_scratch(
            "worker/sql",
            "sql_analyst",
            "thought",
            {"sql": "SELECT * FROM invoices"},
            turn_index=1,
        )

        # Authorized resolve succeeds; unauthorized resolve fails
        uri = co.state["big_log"]["uri"]
        resolved = broker.resolve_artifact(uri, sql_policy)
        assert len(json.loads(resolved.decode("utf-8"))["entries"]) == 150

        with pytest.raises(ScopeAccessDeniedError):
            broker.resolve_artifact(uri, ScopePolicy(allow_artifacts=False))

        # Merge validated output with idempotency key
        contract = HandoffContract(
            contract_id="billing-v1",
            output_schema={
                "type": "object",
                "additionalProperties": False,
                "required": ["refund_decision"],
                "properties": {"refund_decision": {"type": "string"}},
            },
        )
        # First submit invalid contract
        bad_receipt = broker.propose_merge(
            MergeProposal(
                source_branch="worker/sql",
                base_commit=c1.commit_id,
                author_agent="sql_analyst",
                updates={"refund_decision": 123},
                contract=contract,
            )
        )
        assert bad_receipt.status == "REJECTED"
        assert bad_receipt.error_code == HandoffErrorCode.SCHEMA_VALIDATION_FAILED

        # Now submit valid merge with idempotency_key
        prop = MergeProposal(
            source_branch="worker/sql",
            base_commit=c1.commit_id,
            author_agent="sql_analyst",
            updates={"refund_decision": "APPROVE_FULL"},
            contract=contract,
            idempotency_key="merge-1",
        )
        r1 = broker.propose_merge(prop)
        assert r1.status == "MERGED"
        assert r1.replayed is False
        c2_id = r1.merged_commit_id
        assert c2_id is not None

        # Replay returns cached receipt without advancing main
        r_replay = broker.propose_merge(prop)
        assert r_replay.replayed is True
        assert r_replay.merged_commit_id == c2_id

        # Concurrent stale worker creates structured CONFLICT
        broker.fork_handoff("main", "worker/fraud", "fraud_checker")
        stale_conflict = broker.propose_merge(
            MergeProposal(
                source_branch="worker/fraud",
                base_commit=c1.commit_id,
                author_agent="fraud_checker",
                updates={"refund_decision": "REJECT_FRAUD"},
            )
        )
        assert stale_conflict.status == "CONFLICT"
        assert stale_conflict.error_code == HandoffErrorCode.MERGE_CONFLICT
        assert len(stale_conflict.conflicts) == 1
        assert store.get_ref("main").commit_id == c2_id

        # Rollback back to C1 state via append-only commit + time-travel reconstruct
        rb = broker.rollback("main", c1.commit_id, reason="revert test")
        assert rb.parents == [c2_id]
        assert rb.state_tree == c1.state_tree

        replayed_c2 = broker.reconstruct_checkout(c2_id)
        assert replayed_c2.state["refund_decision"] == "APPROVE_FULL"

        # Metrics parity
        snap = broker.metrics.snapshot()
        assert snap["checkouts_total"] == 2
        assert snap["merges_succeeded"] == 1
        assert snap["merges_conflicted"] == 1
        assert snap["merges_rejected"] == 1
        assert snap["schema_rejections_total"] == 1
        assert snap["conflicts_detected"] == 1
        assert snap["pii_redactions_total"] == 3  # 1 on worker/sql + 2 on reconstruct(c2)
        assert snap["artifacts_resolved"] == 1
        assert snap["tokens_saved_total"] > 0
    finally:
        store.close()


def test_delegation_depth_and_cycle_circuit_breakers() -> None:
    """fork_handoff halts delegation cycles and excessive handoff depth."""
    broker = ContextBroker()
    broker.init_main({"task": "triage"}, author_agent="intake")
    broker.fork_handoff("main", "b1", "agent_a")
    broker.fork_handoff("b1", "b2", "agent_b")

    with pytest.raises(HandoffError) as cyc_exc:
        broker.fork_handoff("b2", "b3", "agent_a", policy=ScopePolicy(allow_cycles=False))
    assert cyc_exc.value.code == HandoffErrorCode.DELEGATION_CYCLE_DETECTED

    with pytest.raises(HandoffError) as depth_exc:
        broker.fork_handoff(
            "b2",
            "b3",
            "agent_c",
            policy=ScopePolicy(allow_cycles=True, max_handoff_depth=2),
        )
    assert depth_exc.value.code == HandoffErrorCode.MAX_HANDOFF_DEPTH_EXCEEDED


def test_broker_hardening_controls_contract_inline_offload_and_resolve_redaction() -> None:
    """Verify strict contract enforcement, write-side offload, post-merge schema, and resolve."""
    broker = ContextBroker(
        clock=VirtualClock(),
        hmac_key=b"hardening-key",
        require_contract_on_merge=True,
        max_inline_blob_bytes=128,
    )
    c1 = broker.init_main(
        {
            "ticket_id": "T-10",
            "prose": "Long reasoning dump " * 20,
            "risk_score": 40,
        },
        author_agent="intake",
    )
    # Write-side max_inline_blob_bytes offloaded oversized prose on init_main into artifact://
    assert c1.state_tree["ticket_id"] == "T-10"
    assert c1.state_tree["prose"]["uri"].startswith("artifact://sha256/")

    # Resolving a broad artifact under a restricted policy scrubs descendant PII / denied paths
    ticket_ptr = broker.offload_artifact(
        "main",
        {"id": "T-10", "ssn": "123-45-6789", "secret": "vault-key"},
        origin_path="$.ticket",
    )
    restricted = broker.resolve_artifact(
        ticket_ptr.uri,
        ScopePolicy(
            allow_paths=["ticket"],
            deny_paths=["ticket.secret"],
            tokenize_pii=["ticket.ssn"],
            allow_artifacts=True,
        ),
    )
    resolved_obj = json.loads(restricted.decode("utf-8"))
    assert "secret" not in resolved_obj
    assert resolved_obj["ssn"].startswith("<PII:SSN:")
    assert "123-45-6789" not in restricted.decode("utf-8")

    # commit_state enforces optional contract and offloads oversized non-required fields
    write_contract = HandoffContract(
        contract_id="write-v1",
        output_schema={
            "type": "object",
            "required": ["status"],
            "properties": {"status": {"type": "string"}, "notes": {"type": "string"}},
        },
    )
    with pytest.raises(HandoffError) as cs_exc:
        broker.commit_state(
            "main", {"notes": "no status"}, author_agent="ops", contract=write_contract
        )
    assert cs_exc.value.code == HandoffErrorCode.SCHEMA_VALIDATION_FAILED

    c2 = broker.commit_state(
        "main",
        {"status": "triage", "notes": "verbose diagnostic " * 20},
        author_agent="ops",
        contract=write_contract,
    )
    assert c2.state_tree["status"] == "triage"
    assert c2.state_tree["notes"]["uri"].startswith("artifact://sha256/")

    # require_contract_on_merge=True rejects uncontracted propose_merge
    broker.fork_handoff("main", "worker/a", "agent_a")
    uncontracted = broker.propose_merge(
        MergeProposal(
            source_branch="worker/a",
            base_commit=c2.commit_id,
            author_agent="agent_a",
            updates={"risk_score": 50},
        )
    )
    assert uncontracted.status == "REJECTED"
    assert uncontracted.error_code == HandoffErrorCode.SCHEMA_VALIDATION_FAILED

    # post_merge_schema catches post-reducer violations without mutating main
    merge_contract = HandoffContract(
        contract_id="risk-post-v1",
        output_schema={
            "type": "object",
            "required": ["risk_score"],
            "properties": {"risk_score": {"type": "integer", "minimum": 0, "maximum": 100}},
        },
        channel_reducers={"$.risk_score": "sum_num"},
        post_merge_schema={
            "type": "object",
            "required": ["risk_score"],
            "properties": {"risk_score": {"type": "integer", "maximum": 100}},
        },
    )
    bad_post = broker.propose_merge(
        MergeProposal(
            source_branch="worker/a",
            base_commit=c2.commit_id,
            author_agent="agent_a",
            updates={"risk_score": 110},  # base=40, delta=+70 -> post_merge=110 > 100
            contract=merge_contract,
        )
    )
    assert bad_post.status == "REJECTED"
    assert bad_post.error_code == HandoffErrorCode.SCHEMA_VALIDATION_FAILED
    assert broker.store.get_ref("main").commit_id == c2.commit_id

    # checkout(..., contract=...) protects contract-required keys and fails closed on tight budget
    tight_contract = HandoffContract(
        contract_id="req-v1",
        output_schema={
            "type": "object",
            "required": ["status"],
            "properties": {"status": {"type": "string"}},
        },
    )
    with pytest.raises(BudgetExceededError):
        broker.checkout("main", ScopePolicy(max_tokens=2), contract=tight_contract)
