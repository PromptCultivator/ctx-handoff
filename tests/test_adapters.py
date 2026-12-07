"""Unit tests for LangGraph and OpenAI Agents SDK bridges (T5.2)."""

from __future__ import annotations

import json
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
    HandoffContract,
    HandoffError,
    HandoffErrorCode,
    ScopePolicy,
    VirtualClock,
)


def test_langgraph_scoped_subgraph_node_isolates_and_strips_undeclared() -> None:
    """ScopedSubgraphNode blocks restricted keys, strips undeclared keys, and validates output."""
    broker = ContextBroker(clock=VirtualClock(auto_step_ns=100))
    seen_inputs: list[dict[str, Any]] = []

    def research_subgraph(scoped_state: dict[str, Any]) -> dict[str, Any]:
        seen_inputs.append(scoped_state)
        return {
            "research_summary": "Verified invoice mismatch",
            "undeclared_scratch": "should_be_stripped",
        }

    contract = HandoffContract(
        contract_id="research-v1",
        strip_undeclared_keys=True,
        output_schema={
            "type": "object",
            "additionalProperties": False,
            "required": ["research_summary"],
            "properties": {"research_summary": {"type": "string", "minLength": 1}},
        },
    )
    node = ScopedSubgraphNode(
        broker,
        research_subgraph,
        node_name="research_subgraph",
        policy=ScopePolicy(
            allow_paths=["ticket_id", "issue"],
            deny_paths=["api_secret", "user_ssn"],
            max_tokens=1000,
        ),
        contract=contract,
    )

    initial = {
        "ticket_id": "T-101",
        "issue": "Duplicate billing",
        "api_secret": "sk-live-secret",
        "user_ssn": "123-45-6789",
    }
    out_state = node(initial)

    assert seen_inputs[0] == {"ticket_id": "T-101", "issue": "Duplicate billing"}
    assert out_state["research_summary"] == "Verified invoice mismatch"
    assert "undeclared_scratch" not in out_state
    assert out_state["api_secret"] == "sk-live-secret"

    # Invalid node output must fail with SCHEMA_VALIDATION_FAILED
    bad_node = ScopedSubgraphNode(
        broker,
        lambda _st: {"research_summary": ""},
        node_name="bad_research",
        policy=ScopePolicy(allow_paths=["ticket_id"]),
        contract=contract,
    )
    with pytest.raises(HandoffError) as exc:
        bad_node(out_state)
    assert exc.value.code == HandoffErrorCode.SCHEMA_VALIDATION_FAILED


def test_openai_agents_scoped_handoff_filter_and_guarded_merge() -> None:
    """ScopedHandoffFilter compacts, offloads artifacts, scrubs PII, and GuardedMerge validates."""
    broker = ContextBroker(clock=VirtualClock(auto_step_ns=100), hmac_key=b"oai-adapter-key")
    policy = ScopePolicy(
        allow_paths=["input_history", "new_items", "context.ticket_id"],
        deny_paths=["context.raw_card"],
        max_tokens=1500,
        artifact_threshold_bytes=1024,
        enable_regex_pii_scan=True,
    )
    handoff_filter = ScopedHandoffFilter(
        broker,
        from_agent="FrontDeskAgent",
        to_agent="BillingSpecialist",
        policy=policy,
    )

    bulky_tool = json.dumps({"rows": [{"id": i, "msg": "row_" + ("x" * 60)} for i in range(350)]})
    assert len(bulky_tool.encode("utf-8")) > 24 * 1024

    filtered = handoff_filter(
        HandoffInputData(
            input_history=[{"role": "user", "content": "Card 4532-0151-1283-0366 charged twice"}],
            new_items=[{"role": "tool", "name": "sql_dump", "content": bulky_tool}],
            context={"ticket_id": "T-9", "raw_card": "4532015112830366"},
        )
    )

    dumped = json.dumps(
        {
            "history": filtered.input_history,
            "new_items": filtered.new_items,
            "context": filtered.context,
        }
    )
    assert "4532-0151-1283-0366" not in dumped
    assert "4532015112830366" not in dumped
    assert "raw_card" not in filtered.context
    assert filtered.new_items[0]["content"]["uri"].startswith("artifact://sha256/")

    contract = HandoffContract(
        contract_id="billing-result",
        output_schema={
            "type": "object",
            "required": ["resolution"],
            "properties": {"resolution": {"type": "string"}},
        },
    )
    merge_cb = GuardedMergeCallback(
        broker,
        author_agent="BillingSpecialist",
        contract=contract,
    )
    assert handoff_filter.last_branch is not None
    assert handoff_filter.last_base_commit is not None

    with pytest.raises(HandoffError) as bad_exc:
        merge_cb(handoff_filter.last_branch, handoff_filter.last_base_commit, {"wrong": 1})
    assert bad_exc.value.code == HandoffErrorCode.SCHEMA_VALIDATION_FAILED

    receipt = merge_cb(
        handoff_filter.last_branch,
        handoff_filter.last_base_commit,
        {"resolution": "REFUND_APPROVED"},
    )
    assert receipt.status == "MERGED"
