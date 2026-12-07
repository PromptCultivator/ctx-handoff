"""Three-way merger, channel reducer, and HandoffContract validation tests (T3.5)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from ctx_handoff.core import canonical_sha256, compute_subtree_hashes
from ctx_handoff.generated import HandoffContract
from ctx_handoff.merger import apply_updates, three_way_merge, validate_handoff_contract

GOLDEN_PATH = Path(__file__).resolve().parent.parent / "golden" / "vectors.json"


def test_golden_three_way_merge_fixtures() -> None:
    """All 10 Node-generated 3-way merge fixtures (M01..M10) match byte-for-byte."""
    vectors = json.loads(GOLDEN_PATH.read_text(encoding="utf-8"))["three_way_merge"]
    assert len(vectors) == 10

    for vec in vectors:
        base_h = compute_subtree_hashes(vec["base"])
        main_h = compute_subtree_hashes(vec["main"])
        worker_h = compute_subtree_hashes(vec["worker"])

        merged, conflicts = three_way_merge(
            vec["base"],
            vec["main"],
            vec["worker"],
            reducers=vec["reducers"],
            base_hashes=base_h,
            main_hashes=main_h,
            worker_hashes=worker_h,
        )
        assert merged == vec["expected_merged"], vec["id"]
        assert canonical_sha256(merged) == vec["expected_merged_sha256"], vec["id"]

        actual_conflicts = [
            {
                "path": c.path,
                "base_val": c.base_val,
                "main_val": c.main_val,
                "worker_val": c.worker_val,
            }
            for c in conflicts
        ]
        assert actual_conflicts == vec["expected_conflicts"], vec["id"]


def test_apply_updates_and_deletes() -> None:
    """apply_updates merges nested dicts and removes deleted_paths cleanly."""
    base: dict[str, Any] = {"sections": {"a": 1, "b": 2}, "obsolete": "drop_me"}
    worker = apply_updates(
        base,
        updates={"sections": {"b": 20, "c": 30}},
        deleted_paths=["obsolete"],
    )
    assert worker == {"sections": {"a": 1, "b": 20, "c": 30}}
    assert "obsolete" in base


def test_handoff_contract_validation_and_stripping() -> None:
    """HandoffContract enforces schema, allowed_write_paths, and strip_undeclared_keys."""
    contract = HandoffContract(
        contract_id="tax-v1",
        output_schema={
            "type": "object",
            "additionalProperties": False,
            "required": ["jurisdiction", "tax_cents", "citations"],
            "properties": {
                "jurisdiction": {"type": "string", "minLength": 2},
                "tax_cents": {"type": "integer", "minimum": 0},
                "citations": {
                    "type": "array",
                    "items": {"type": "string"},
                    "minItems": 1,
                },
            },
        },
        allowed_write_paths=["jurisdiction", "tax_cents", "citations"],
    )

    bad_updates = {"tax_cents": "-50", "citations": [], "raw_prompt_dump": "leak"}
    _, errors = validate_handoff_contract(bad_updates, contract)
    assert len(errors) >= 3

    good_updates = {"jurisdiction": "US-NY", "tax_cents": 825, "citations": ["NY-ST-100"]}
    clean, ok_errors = validate_handoff_contract(good_updates, contract)
    assert ok_errors == []
    assert clean == good_updates

    strip_contract = contract.model_copy(update={"strip_undeclared_keys": True})
    stripped, strip_errs = validate_handoff_contract(
        {**good_updates, "undeclared_scratch": "ignore"},
        strip_contract,
    )
    assert strip_errs == []
    assert stripped == good_updates


def test_nested_sum_num_convergent_equal_deltas() -> None:
    """Nested sum_num channels must not short-circuit when main and worker equal-delta match."""
    base = {"metrics": {"risk_score": 0}}
    main = {"metrics": {"risk_score": 5}}
    worker = {"metrics": {"risk_score": 5}}

    merged, conflicts = three_way_merge(
        base,
        main,
        worker,
        reducers={"$.metrics.risk_score": "sum_num"},
        base_hashes=compute_subtree_hashes(base),
        main_hashes=compute_subtree_hashes(main),
        worker_hashes=compute_subtree_hashes(worker),
    )
    assert conflicts == []
    assert merged == {"metrics": {"risk_score": 10}}

    deep_base = {"a": {"b": {"score": 0}}}
    deep_main = {"a": {"b": {"score": 5}}}
    deep_worker = {"a": {"b": {"score": 5}}}
    deep_merged, deep_conflicts = three_way_merge(
        deep_base,
        deep_main,
        deep_worker,
        reducers={"$.a.b.score": "sum_num"},
        base_hashes=compute_subtree_hashes(deep_base),
        main_hashes=compute_subtree_hashes(deep_main),
        worker_hashes=compute_subtree_hashes(deep_worker),
    )
    assert deep_conflicts == []
    assert deep_merged == {"a": {"b": {"score": 10}}}
