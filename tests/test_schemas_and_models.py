"""Schema Draft 2020-12 and generated Pydantic v2 contract tests."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from jsonschema import Draft202012Validator
from pydantic import ValidationError
from referencing import Registry, Resource

from ctx_handoff.generated import (
    ArtifactPointer,
    BranchRef,
    Commit,
    ConflictItem,
    HandoffContract,
    HandoffErrorCode,
    MergeProposal,
    MergeReceipt,
    RedactionRule,
    ScopePolicy,
    ScratchEvent,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
SCHEMA_DIR = REPO_ROOT / "schema"

SHA_A = "a" * 64
SHA_B = "b" * 64


def _build_schema_registry() -> tuple[dict[str, dict[str, Any]], Registry[Any]]:
    schemas: dict[str, dict[str, Any]] = {}
    registry: Registry[Any] = Registry()
    for path in sorted(SCHEMA_DIR.glob("*.schema.json")):
        data = json.loads(path.read_text(encoding="utf-8"))
        Draft202012Validator.check_schema(data)
        schemas[path.name] = data
        resource = Resource.from_contents(data)
        registry = registry.with_resource(path.name, resource)
    return schemas, registry


def test_all_schemas_valid_draft_2020_12() -> None:
    """Every normative schema file validates cleanly against JSON Schema Draft 2020-12."""
    schemas, _ = _build_schema_registry()
    assert len(schemas) == 11
    for name, schema in schemas.items():
        if schema.get("type") == "object":
            assert schema.get("additionalProperties") is False, name


def test_generated_models_are_frozen_and_forbid_extra() -> None:
    """Generated Pydantic models reject mutation and undeclared fields."""
    policy = ScopePolicy(policy_id="analyst", allow_paths=["customer.id"], max_tokens=1500)
    with pytest.raises(ValidationError):
        policy.max_tokens = 2000  # type: ignore[misc]

    with pytest.raises(ValidationError):
        ScopePolicy.model_validate({"unknown_key": 1})

    rule = RedactionRule(path="$.customer.ssn", action="tokenize_hmac", pii_type="SSN")
    assert rule.action == "tokenize_hmac"

    with pytest.raises(ValidationError):
        ArtifactPointer(
            uri="artifact://md5/" + SHA_A,
            sha256=SHA_A,
            byte_size=10,
        )


def test_models_round_trip_against_json_schemas() -> None:
    """Every generated model instance validates cleanly against its source JSON Schema."""
    schemas, registry = _build_schema_registry()

    samples: list[tuple[str, Any]] = [
        ("handoff_error_code.schema.json", HandoffErrorCode.MERGE_CONFLICT),
        ("redaction_rule.schema.json", RedactionRule(path="$.ssn", action="mask")),
        (
            "scope_policy.schema.json",
            ScopePolicy(
                policy_id="p1",
                allow_paths=["customer.id"],
                required_paths=["customer.id"],
                field_priorities={"customer.id": 0, "notes": 3},
                redaction_rules=[RedactionRule(path="$.customer.ssn", action="tokenize_hmac")],
                max_tokens=2000,
            ),
        ),
        (
            "artifact_pointer.schema.json",
            ArtifactPointer(
                uri=f"artifact://sha256/{SHA_A}",
                sha256=SHA_A,
                byte_size=1024,
                preview='{"ok":true}',
            ),
        ),
        (
            "commit.schema.json",
            Commit(
                commit_id=SHA_B,
                parents=[SHA_A],
                state_tree={"status": "open"},
                author_agent="intake",
                source_branch="main",
                timestamp_ns=123456,
            ),
        ),
        (
            "branch_ref.schema.json",
            BranchRef(
                name="worker/sql",
                commit_id=SHA_B,
                parent_branch="main",
                base_commit=SHA_A,
                owner_agent="sql_analyst",
                handoff_depth=1,
                delegation_chain=["intake", "sql_analyst"],
                created_at_ns=100,
                updated_at_ns=200,
            ),
        ),
        (
            "scratch_event.schema.json",
            ScratchEvent(
                event_id="ev-1",
                branch="worker/sql",
                turn_index=0,
                agent_id="sql_analyst",
                kind="tool_call",
                status="ok",
                tool_name="run_sql",
                payload={"query": "SELECT 1"},
                timestamp_ns=300,
            ),
        ),
        (
            "handoff_contract.schema.json",
            HandoffContract(
                contract_id="billing-v1",
                output_schema={"type": "object", "required": ["decision"]},
                channel_reducers={"$.flags": "append_unique"},
                post_merge_schema={
                    "type": "object",
                    "required": ["decision"],
                    "properties": {"decision": {"type": "string"}},
                },
            ),
        ),
        (
            "conflict_item.schema.json",
            ConflictItem(
                path="$.decision",
                base_val="PENDING",
                main_val="APPROVE",
                worker_val="REJECT",
            ),
        ),
        (
            "merge_proposal.schema.json",
            MergeProposal(
                source_branch="worker/sql",
                base_commit=SHA_A,
                author_agent="sql_analyst",
                updates={"decision": "APPROVE"},
                contract=HandoffContract(contract_id="c1", output_schema={"type": "object"}),
                idempotency_key="req-1",
            ),
        ),
        (
            "merge_receipt.schema.json",
            MergeReceipt(
                status="CONFLICT",
                target_branch="main",
                source_branch="worker/sql",
                base_commit=SHA_A,
                conflicts=[
                    ConflictItem(path="$.decision", base_val="P", main_val="A", worker_val="R")
                ],
                error_code=HandoffErrorCode.MERGE_CONFLICT,
            ),
        ),
    ]

    for schema_name, model in samples:
        validator = Draft202012Validator(schemas[schema_name], registry=registry)
        if isinstance(model, HandoffErrorCode):
            payload: Any = model.value
        else:
            payload = model.model_dump(mode="json")
        validator.validate(payload)
