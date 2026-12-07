"""Policy engine tests covering INV-2 scope projection, PII smuggling, and artifact RBAC."""

from __future__ import annotations

import json
from typing import Any

import pytest

from ctx_handoff.core import ScopeAccessDeniedError
from ctx_handoff.core.canonical import canonical_bytes
from ctx_handoff.generated import ArtifactPointer, RedactionRule, ScopePolicy, ScratchEvent
from ctx_handoff.policy import (
    check_artifact_access,
    project_artifact_payload,
    project_scratch,
    project_state,
)

HMAC_KEY = b"test-policy-hmac-key"


def test_allow_and_deny_paths_precedence() -> None:
    """deny_paths overrides allow_paths and strips nested secrets without mutating input."""
    state: dict[str, Any] = {
        "customer": {
            "id": "cust-1",
            "ssn": "123-45-6789",
            "card_pan": "4532015112830366",
            "name": "Alice",
        },
        "issue": "Double charge",
        "internal_secret": "do-not-leak",
    }
    policy = ScopePolicy(
        allow_paths=["customer.id", "customer.ssn", "customer.card_pan", "issue"],
        deny_paths=["customer.card_pan"],
        tokenize_pii=["customer.ssn"],
    )
    projected, count = project_state(state, policy, HMAC_KEY)

    assert "internal_secret" not in projected
    assert "name" not in projected["customer"]
    assert "card_pan" not in projected["customer"]
    assert projected["customer"]["id"] == "cust-1"
    assert projected["customer"]["ssn"].startswith("<PII:SSN:")
    assert projected["issue"] == "Double charge"
    assert count == 1
    assert state["customer"]["ssn"] == "123-45-6789"


def test_nested_smuggling_arrays_json_strings_and_tracebacks() -> None:
    """Scrub PII inside lists of dicts, JSON-encoded strings, and tool error tracebacks."""
    embedded_json = json.dumps(
        {
            "payload": {
                "credit_card": "4532015112830366",
                "note": "contact bob@example.com",
            }
        }
    )
    state = {
        "orders": [
            {"order_id": "1000000000000001", "status": "ok"},
            {"billing_notes": "Customer SSN 123-45-6789 requested refund"},
        ],
        "tool_stdout": embedded_json,
        "tool_error": "ValueError: card 4532-0151-1283-0366 declined",
        "debug_headers": {"Authorization": "Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.abc.def"},
    }
    policy = ScopePolicy(
        redaction_rules=[
            RedactionRule(path="$..credit_card", action="mask"),
            RedactionRule(path="$..secret", action="drop"),
        ],
        enable_regex_pii_scan=True,
    )
    projected, count = project_state(state, policy, HMAC_KEY)
    dumped = json.dumps(projected)

    for raw_secret in (
        "123-45-6789",
        "4532015112830366",
        "4532-0151-1283-0366",
        "bob@example.com",
        "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9",
    ):
        assert raw_secret not in dumped

    assert projected["orders"][0]["order_id"] == "1000000000000001"
    assert "<PII:SSN:" in projected["orders"][1]["billing_notes"]
    assert "***REDACTED***" in projected["tool_stdout"]
    assert "<PII:EMAIL:" in projected["tool_stdout"]
    assert "<PII:PAN:" in projected["tool_error"]
    assert "<PII:TOKEN:" in projected["debug_headers"]["Authorization"]
    assert count >= 5


def test_cross_turn_hmac_joinability_and_scratch_isolation() -> None:
    """Identical PII across paths/turns maps to the same HMAC token; foreign scratch is dropped."""
    policy = ScopePolicy(tokenize_pii=["customer.ssn"], deny_paths=["hidden"])
    p1, _ = project_state({"customer": {"ssn": "123-45-6789"}}, policy, HMAC_KEY)
    p2, _ = project_state({"note": "ref 123-45-6789"}, policy, HMAC_KEY)
    assert p1["customer"]["ssn"] == p2["note"].split()[-1]

    events = [
        ScratchEvent(
            event_id="s1",
            branch="worker/a",
            turn_index=0,
            agent_id="a",
            kind="thought",
            payload={"hidden": "secret", "msg": "check 123-45-6789"},
            timestamp_ns=1,
        ),
        ScratchEvent(
            event_id="s2",
            branch="worker/b",
            turn_index=0,
            agent_id="b",
            kind="thought",
            payload={"msg": "foreign-branch-thought"},
            timestamp_ns=2,
        ),
    ]
    scoped_events, _ = project_scratch(events, "worker/a", policy, HMAC_KEY)
    assert len(scoped_events) == 1
    assert scoped_events[0].event_id == "s1"
    assert "hidden" not in scoped_events[0].payload
    assert "123-45-6789" not in scoped_events[0].payload["msg"]


def test_artifact_access_prevents_confused_deputy() -> None:
    """Unauthorized agents cannot dereference an artifact:// pointer outside their ScopePolicy."""
    sha = "a" * 64
    ptr = ArtifactPointer(
        uri=f"artifact://sha256/{sha}",
        sha256=sha,
        byte_size=120_000,
        origin_path="$.logs.server_dump",
    )

    allowed_policy = ScopePolicy(allow_paths=["logs"], allow_artifacts=True)
    check_artifact_access(ptr, allowed_policy)

    disabled_policy = ScopePolicy(allow_artifacts=False)
    with pytest.raises(ScopeAccessDeniedError):
        check_artifact_access(ptr, disabled_policy)

    denied_path_policy = ScopePolicy(deny_paths=["logs.server_dump"], allow_artifacts=True)
    with pytest.raises(ScopeAccessDeniedError):
        check_artifact_access(ptr, denied_path_policy)

    narrow_allow_policy = ScopePolicy(allow_paths=["customer.id"], allow_artifacts=True)
    with pytest.raises(ScopeAccessDeniedError):
        check_artifact_access(ptr, narrow_allow_policy)


def test_project_artifact_payload_enforces_descendant_rbac_and_pii_redaction() -> None:
    """Artifact dereferencing filters descendant deny_paths, allow_paths, and PII."""
    sha = "b" * 64
    json_ptr = ArtifactPointer(
        uri=f"artifact://sha256/{sha}",
        sha256=sha,
        byte_size=256,
        media_type="application/json",
        origin_path="$.ticket",
    )
    raw_json = canonical_bytes(
        {
            "id": "T-1",
            "ssn": "123-45-6789",
            "notes": "Contact alice@example.com for card 4532015112830366",
            "secret": "drop-me",
        }
    )

    # Descendant deny_paths + regex/HMAC redaction
    deny_policy = ScopePolicy(
        allow_paths=["ticket"],
        deny_paths=["ticket.secret"],
        tokenize_pii=["ticket.ssn"],
        enable_regex_pii_scan=True,
    )
    projected_bytes, count = project_artifact_payload(raw_json, json_ptr, deny_policy, HMAC_KEY)
    projected = json.loads(projected_bytes.decode("utf-8"))
    assert "secret" not in projected
    assert projected["id"] == "T-1"
    assert projected["ssn"].startswith("<PII:SSN:")
    assert "<PII:EMAIL:" in projected["notes"]
    assert "<PII:PAN:" in projected["notes"]
    assert "123-45-6789" not in projected_bytes.decode("utf-8")
    assert count >= 3

    # Narrow allow_paths projects only permitted descendant keys
    narrow_policy = ScopePolicy(allow_paths=["ticket.id"], enable_regex_pii_scan=True)
    narrow_bytes, _ = project_artifact_payload(raw_json, json_ptr, narrow_policy, HMAC_KEY)
    assert json.loads(narrow_bytes.decode("utf-8")) == {"id": "T-1"}

    # Text artifact scrubs regex PII; opaque descendant deny/allow fails closed
    text_ptr = ArtifactPointer(
        uri=f"artifact://sha256/{sha}",
        sha256=sha,
        byte_size=64,
        media_type="text/plain",
        origin_path="$.logs.traceback",
    )
    redacted_txt, txt_count = project_artifact_payload(
        b"Error for SSN 123-45-6789",
        text_ptr,
        ScopePolicy(enable_regex_pii_scan=True),
        HMAC_KEY,
    )
    assert b"123-45-6789" not in redacted_txt
    assert b"<PII:SSN:" in redacted_txt
    assert txt_count == 1

    with pytest.raises(ScopeAccessDeniedError):
        check_artifact_access(
            text_ptr, ScopePolicy(deny_paths=["logs.traceback.secret"], allow_artifacts=True)
        )

    bin_ptr = ArtifactPointer(
        uri=f"artifact://sha256/{sha}",
        sha256=sha,
        byte_size=16,
        media_type="application/octet-stream",
        origin_path="$.ticket",
    )
    with pytest.raises(ScopeAccessDeniedError):
        project_artifact_payload(b"\x00\x01\x02", bin_ptr, deny_policy, HMAC_KEY)
