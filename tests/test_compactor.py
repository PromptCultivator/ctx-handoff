"""Compactor unit tests covering claim-check offloading, retry pruning, and INV-4 ceiling."""

from __future__ import annotations

import json

import pytest

from ctx_handoff.compactor import TokenCounter, compact_context
from ctx_handoff.core import BudgetExceededError, parse_artifact_uri
from ctx_handoff.generated import ScopePolicy, ScratchEvent
from ctx_handoff.store import InMemoryStore


def test_100kb_payload_offloads_under_1500_tokens() -> None:
    """100 KB tool payload compacts deterministically <= 1500 tokens with valid artifact://."""
    store = InMemoryStore()
    counter = TokenCounter()
    large_rows = [{"row": i, "msg": f"entry_{i}_" + ("x" * 60)} for i in range(1100)]
    state = {
        "task": "Root cause analysis",
        "server_logs": large_rows,
    }
    policy = ScopePolicy(
        pinned_paths=["task"],
        max_tokens=1500,
        artifact_threshold_bytes=4096,
        artifact_preview_bytes=128,
    )

    res = compact_context(state, [], store, policy, counter, created_by="log_collector")
    assert res.tokens_before > 15_000
    assert res.tokens_after <= 1500
    assert res.state["task"] == "Root cause analysis"
    assert len(res.offloaded_artifacts) == 1

    ptr_dict = res.state["server_logs"]
    sha = parse_artifact_uri(ptr_dict["uri"])
    stored = store.get_artifact(sha)
    assert json.loads(stored.payload.decode("utf-8")) == large_rows


def test_dead_retry_pruning_across_12_turns() -> None:
    """Superseded/failed tool calls older than keep_last_n_turns=2 are evicted deterministically."""
    store = InMemoryStore()
    counter = TokenCounter()
    events: list[ScratchEvent] = []
    for turn in range(1, 11):
        events.append(
            ScratchEvent(
                event_id=f"ev-{turn}",
                branch="worker/fix",
                turn_index=turn,
                agent_id="fixer",
                kind="tool_error",
                status="superseded",
                tool_name="run_pytest",
                payload={"trace": "AssertionError\n" + ("stack\n" * 400)},
                timestamp_ns=turn,
            )
        )
    events.append(
        ScratchEvent(
            event_id="ev-11",
            branch="worker/fix",
            turn_index=11,
            agent_id="fixer",
            kind="tool_result",
            status="ok",
            tool_name="run_pytest",
            payload={"summary": "All 42 tests passed"},
            timestamp_ns=11,
        )
    )
    events.append(
        ScratchEvent(
            event_id="ev-12",
            branch="worker/fix",
            turn_index=12,
            agent_id="fixer",
            kind="summary",
            status="ok",
            payload={"patch": "Fixed off-by-one"},
            timestamp_ns=12,
        )
    )

    policy = ScopePolicy(
        pinned_paths=["task"],
        max_tokens=1200,
        prune_superseded_retries=True,
        keep_last_n_turns=2,
    )
    res = compact_context({"task": "Fix bug"}, events, store, policy, counter)
    assert [e.turn_index for e in res.scratch] == [11, 12]
    assert res.tokens_after <= 1200


def test_exact_token_ceiling_and_pinned_budget_exceeded() -> None:
    """INV-4 enforces <= max_tokens strictly and fails fast when pinned fields exceed budget."""
    store = InMemoryStore()
    counter = TokenCounter()
    state = {"pinned_rule": "Never leak SSN or card numbers. " * 20}
    exact = counter.count_payload(state, (), exact=True)

    # Exactly at max_tokens must succeed (<=, not <)
    ok_policy = ScopePolicy(pinned_paths=["pinned_rule"], max_tokens=exact)
    res = compact_context(state, [], store, ok_policy, counter)
    assert res.tokens_after == exact

    # max_tokens = exact - 1 must raise BudgetExceededError
    fail_policy = ScopePolicy(pinned_paths=["pinned_rule"], max_tokens=exact - 1)
    with pytest.raises(BudgetExceededError):
        compact_context(state, [], store, fail_policy, counter)


def test_priority_tier_eviction_and_required_path_protection() -> None:
    """Eviction drops highest tier numbers first and fails closed on Tier-0/required fields."""
    store = InMemoryStore()
    counter = TokenCounter()
    state = {
        "req_code": "REQ-1",
        "tier1_summary": "Important summary " + ("a" * 80),
        "tier2_default": "Default priority " + ("b" * 80),
        "tier3_noise": "Low priority scratch " + ("c" * 80),
    }
    base_policy = ScopePolicy(
        required_paths=["req_code"],
        field_priorities={"tier1_summary": 1, "tier3_noise": 3},
        artifact_threshold_bytes=4096,
    )
    budget = counter.count_payload(
        {"req_code": "REQ-1", "tier1_summary": state["tier1_summary"]}, (), exact=True
    )
    policy = base_policy.model_copy(update={"max_tokens": budget})
    res = compact_context(state, [], store, policy, counter, required_paths=["$.req_code"])
    assert res.tokens_after <= budget
    assert res.state["req_code"] == "REQ-1"
    assert res.state["tier1_summary"] == state["tier1_summary"]
    assert "tier3_noise" not in res.state
    assert "tier2_default" not in res.state

    # Required/Tier-0 field must never be aggressively offloaded or dropped; fail closed instead.
    big_req_state = {
        "required_summary": "Must remain inline " * 40,
        "optional_note": "drop me",
    }
    tight_policy = ScopePolicy(max_tokens=20, artifact_threshold_bytes=4096)
    with pytest.raises(BudgetExceededError):
        compact_context(
            big_req_state,
            [],
            store,
            tight_policy,
            counter,
            required_paths=["$.required_summary"],
        )


def test_nested_artifact_pointer_never_orphaned_by_fallback_eviction() -> None:
    """Fallback eviction removes non-pointer siblings without dropping nested artifact:// URIs."""
    store = InMemoryStore()
    counter = TokenCounter()
    big_blob = {"rows": [{"idx": i, "txt": "z" * 40} for i in range(60)]}
    pre_offloaded = compact_context(
        {"logs": big_blob},
        [],
        store,
        ScopePolicy(artifact_threshold_bytes=256),
        counter,
    ).state["logs"]
    nested_state = {
        "ticket": {
            "id": "T-99",
            "raw_logs": pre_offloaded,
            "disposable_notes": "note " * 45,  # <= 256 bytes so fallback eviction drops it
        }
    }
    target_budget = counter.count_payload(
        {"ticket": {"id": "T-99", "raw_logs": pre_offloaded}}, (), exact=True
    )
    res = compact_context(
        nested_state,
        [],
        store,
        ScopePolicy(
            required_paths=["ticket.id"],
            max_tokens=target_budget,
            artifact_threshold_bytes=4096,
        ),
        counter,
    )
    assert res.tokens_after <= target_budget
    assert res.state["ticket"]["id"] == "T-99"
    assert res.state["ticket"]["raw_logs"]["uri"] == pre_offloaded["uri"]
    assert "disposable_notes" not in res.state["ticket"]

    # If nested pointer itself exceeds tight ceiling, fail closed instead of orphaning it.
    with pytest.raises(BudgetExceededError):
        compact_context(
            {"ticket": {"raw_logs": pre_offloaded}},
            [],
            store,
            ScopePolicy(max_tokens=15, artifact_threshold_bytes=4096),
            counter,
        )


def test_summarizer_hook_cannot_drop_tier0_or_artifact_pointers() -> None:
    """SummarizerHook that drops required fields or artifact:// URIs fails closed."""
    store = InMemoryStore()
    counter = TokenCounter()
    pre = compact_context(
        {"logs": {"rows": ["x" * 100 for _ in range(20)]}},
        [],
        store,
        ScopePolicy(artifact_threshold_bytes=256),
        counter,
    )
    ptr = pre.state["logs"]
    state = {
        "req": "keep-me",
        "logs": ptr,
        "prose": "verbose " * 60,
    }
    budget = counter.count_payload(
        {"req": "keep-me", "logs": ptr, "prose": "short"}, (), exact=True
    )
    policy = ScopePolicy(required_paths=["req"], max_tokens=budget, artifact_threshold_bytes=4096)

    def bad_drop_req(s: dict[str, object], _max_tok: int) -> dict[str, object]:
        return {"logs": s["logs"]}

    with pytest.raises(BudgetExceededError):
        compact_context(state, [], store, policy, counter, summarizer=bad_drop_req)

    def bad_drop_uri(s: dict[str, object], _max_tok: int) -> dict[str, object]:
        return {"req": s["req"]}

    with pytest.raises(BudgetExceededError):
        compact_context(state, [], store, policy, counter, summarizer=bad_drop_uri)

    def valid_summarizer(s: dict[str, object], _max_tok: int) -> dict[str, object]:
        return {"req": s["req"], "logs": s["logs"], "prose": "short"}

    ok = compact_context(state, [], store, policy, counter, summarizer=valid_summarizer)
    assert ok.state["req"] == "keep-me"
    assert ok.state["logs"] == ptr
    assert ok.tokens_after <= budget
