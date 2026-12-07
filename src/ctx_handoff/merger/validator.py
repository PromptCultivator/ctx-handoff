"""HandoffContract JSON Schema validation and path write-guard gate."""

from __future__ import annotations

import copy
from collections.abc import Mapping
from typing import Any

from jsonschema import Draft202012Validator

from ctx_handoff.generated import HandoffContract


def _normalize_path(raw: str) -> tuple[str, ...]:
    cleaned = raw.removeprefix("$.")
    return tuple(s for s in cleaned.split(".") if s)


def _iter_leaf_paths(
    node: Mapping[str, Any], prefix: tuple[str, ...] = ()
) -> list[tuple[str, ...]]:
    paths: list[tuple[str, ...]] = []
    for k, v in node.items():
        child = (*prefix, str(k))
        if isinstance(v, Mapping) and v:
            paths.extend(_iter_leaf_paths(v, child))
        else:
            paths.append(child)
    return paths


def validate_handoff_contract(
    updates: Mapping[str, Any],
    contract: HandoffContract,
) -> tuple[dict[str, Any], list[str]]:
    """Validate worker updates against contract.output_schema and allowed_write_paths."""
    candidate: dict[str, Any] = copy.deepcopy(dict(updates))
    schema = contract.output_schema

    if contract.strip_undeclared_keys and isinstance(schema.get("properties"), Mapping):
        allowed_top = set(schema["properties"].keys())
        candidate = {k: v for k, v in candidate.items() if k in allowed_top}

    errors: list[str] = []

    if contract.allowed_write_paths:
        allowed_prefixes = [_normalize_path(p) for p in contract.allowed_write_paths]
        for leaf in _iter_leaf_paths(candidate):
            if not any(
                len(leaf) >= len(pref) and leaf[: len(pref)] == pref
                for pref in allowed_prefixes
                if pref
            ):
                errors.append(f"$.{'.'.join(leaf)}: write path not permitted by HandoffContract")

    Draft202012Validator.check_schema(schema)
    validator = Draft202012Validator(schema)
    for err in sorted(validator.iter_errors(candidate), key=lambda e: list(e.path)):
        loc = "$." + ".".join(str(p) for p in err.path) if err.path else "$"
        errors.append(f"{loc}: {err.message}")

    return candidate, errors


def validate_merged_state(
    merged_state: Mapping[str, Any],
    schema: Mapping[str, Any],
) -> list[str]:
    """Validate full post-merge state against a Draft 2020-12 JSON Schema."""
    schema_dict = dict(schema)
    Draft202012Validator.check_schema(schema_dict)
    validator = Draft202012Validator(schema_dict)
    errors: list[str] = []
    for err in sorted(validator.iter_errors(dict(merged_state)), key=lambda e: list(e.path)):
        loc = "$." + ".".join(str(p) for p in err.path) if err.path else "$"
        errors.append(f"{loc}: {err.message}")
    return errors


def extract_contract_required_paths(contract: HandoffContract) -> list[str]:
    """Extract required leaf/branch JSONPath expressions from contract.output_schema."""
    found: set[str] = set()

    def walk(schema: Mapping[str, Any], prefix: tuple[str, ...]) -> None:
        required = schema.get("required")
        props = schema.get("properties")
        if not isinstance(required, list):
            return
        for raw_key in required:
            if not isinstance(raw_key, str) or not raw_key:
                continue
            child_segs = (*prefix, raw_key)
            prop_schema = props.get(raw_key) if isinstance(props, Mapping) else None
            if (
                isinstance(prop_schema, Mapping)
                and isinstance(prop_schema.get("required"), list)
                and prop_schema["required"]
            ):
                walk(prop_schema, child_segs)
            else:
                found.add("$." + ".".join(child_segs))

    walk(contract.output_schema, ())
    return sorted(found)
