#!/usr/bin/env python3
"""Deterministic JSON Schema Draft 2020-12 -> Pydantic v2 model generator and drift guard."""

from __future__ import annotations

import argparse
import ast
import difflib
import hashlib
import json
import sys
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator

REPO_ROOT = Path(__file__).resolve().parent.parent
SCHEMA_DIR = REPO_ROOT / "schema"
GENERATED_DIR = REPO_ROOT / "src" / "ctx_handoff" / "generated"
SRC_PKG_DIR = REPO_ROOT / "src" / "ctx_handoff"


def load_and_validate_schemas() -> tuple[dict[str, dict[str, Any]], str]:
    """Load all schema/*.schema.json sorted by name, validate Draft 2020-12, and hash."""
    files = sorted(SCHEMA_DIR.glob("*.schema.json"))
    if not files:
        raise RuntimeError(f"No schema files found in {SCHEMA_DIR}")

    hasher = hashlib.sha256()
    schemas: dict[str, dict[str, Any]] = {}
    for path in files:
        raw = path.read_bytes()
        hasher.update(path.name.encode("utf-8"))
        hasher.update(b"\x00")
        hasher.update(raw)
        hasher.update(b"\x00")
        data = json.loads(raw.decode("utf-8"))
        Draft202012Validator.check_schema(data)
        if data.get("type") == "object" and data.get("additionalProperties") is not False:
            raise ValueError(f"{path.name}: top-level object must set additionalProperties=false")
        schemas[path.name] = data
    return schemas, hasher.hexdigest()


def _extract_refs(node: Any) -> set[str]:
    refs: set[str] = set()
    if isinstance(node, dict):
        ref = node.get("$ref")
        if isinstance(ref, str):
            refs.add(ref)
        for v in node.values():
            refs.update(_extract_refs(v))
    elif isinstance(node, list):
        for item in node:
            refs.update(_extract_refs(item))
    return refs


def topo_sort_schemas(schemas: dict[str, dict[str, Any]]) -> list[str]:
    """Topologically sort schema filenames so referenced definitions precede dependents."""
    deps: dict[str, set[str]] = {
        name: {r for r in _extract_refs(schema) if r in schemas and r != name}
        for name, schema in schemas.items()
    }
    ordered: list[str] = []
    remaining = set(schemas.keys())
    while remaining:
        ready = sorted(name for name in remaining if deps[name].issubset(ordered))
        if not ready:
            raise ValueError(f"Cyclic $ref dependency among schemas: {sorted(remaining)}")
        ordered.append(ready[0])
        remaining.remove(ready[0])
    return ordered


def _literal_type(values: list[str]) -> str:
    joined = ", ".join(json.dumps(v) for v in values)
    single = f"Literal[{joined}]"
    if len(single) <= 72:
        return single
    lines = ["Literal["]
    for v in values:
        lines.append(f"    {json.dumps(v)},")
    lines.append("]")
    return "\n".join(lines)


def _schema_type_and_constraints(
    prop_schema: dict[str, Any],
    ref_titles: dict[str, str],
) -> tuple[str, list[str], bool]:
    """Map JSON Schema property definition to (Python type annotation, Field kwargs, nullable)."""
    if not prop_schema or set(prop_schema.keys()).issubset({"default", "description"}):
        return "Any", [], True

    if "$ref" in prop_schema:
        return ref_titles[str(prop_schema["$ref"])], [], False

    if "anyOf" in prop_schema:
        variants = list(prop_schema["anyOf"])
        non_null = [v for v in variants if v.get("type") != "null"]
        has_null = len(non_null) < len(variants)
        if len(non_null) == 1:
            inner_type, field_args, _ = _schema_type_and_constraints(non_null[0], ref_titles)
            if has_null:
                return f"{inner_type} | None", field_args, True
            return inner_type, field_args, False
        raise ValueError(f"Unsupported anyOf union: {prop_schema}")

    if "enum" in prop_schema:
        return _literal_type([str(v) for v in prop_schema["enum"]]), [], False

    ptype = prop_schema.get("type")
    field_args: list[str] = []

    if ptype == "string":
        if "minLength" in prop_schema:
            field_args.append(f"min_length={int(prop_schema['minLength'])}")
        if "pattern" in prop_schema:
            pat = str(prop_schema["pattern"])
            field_args.append(f'pattern=r"{pat}"')
        return "str", field_args, False

    if ptype == "integer":
        if "minimum" in prop_schema:
            field_args.append(f"ge={int(prop_schema['minimum'])}")
        return "int", field_args, False

    if ptype == "number":
        return "float", field_args, False

    if ptype == "boolean":
        return "bool", field_args, False

    if ptype == "array":
        items = prop_schema.get("items", {})
        item_type, _, _ = _schema_type_and_constraints(items, ref_titles)
        return f"list[{item_type}]", field_args, False

    if ptype == "object":
        addl = prop_schema.get("additionalProperties", True)
        if addl is True:
            return "dict[str, Any]", field_args, False
        if isinstance(addl, dict):
            val_type, _, _ = _schema_type_and_constraints(addl, ref_titles)
            if "\n" in val_type:
                indented = "\n".join(f"    {ln}" for ln in val_type.splitlines())
                return f"dict[\n    str,\n{indented},\n]", field_args, False
            return f"dict[str, {val_type}]", field_args, False
        return "dict[str, Any]", field_args, False

    raise ValueError(f"Unsupported property schema: {prop_schema}")


def _format_field_line(
    name: str,
    py_type: str,
    required: bool,
    prop_schema: dict[str, Any],
    field_args: list[str],
) -> list[str]:
    """Render one Pydantic model field formatted cleanly within 100 columns."""
    args = list(field_args)
    if not required:
        if "default" in prop_schema:
            default_val = prop_schema["default"]
            if default_val == []:
                args.insert(0, "default_factory=list")
            elif default_val == {}:
                args.insert(0, "default_factory=dict")
            elif default_val is None:
                args.insert(0, "default=None")
            elif isinstance(default_val, bool):
                args.insert(0, f"default={'True' if default_val else 'False'}")
            elif isinstance(default_val, (int, float)):
                args.insert(0, f"default={default_val!r}")
            elif isinstance(default_val, str):
                args.insert(0, f"default={json.dumps(default_val)}")
            else:
                raise ValueError(f"Unsupported default {default_val!r} on {name}")
        else:
            args.insert(0, "default=None")

    if not args:
        return [f"    {name}: {py_type}"]

    if (
        len(args) == 1
        and args[0].startswith("default=")
        and not args[0].startswith("default_factory=")
    ):
        single = f"    {name}: {py_type} = {args[0].removeprefix('default=')}"
        if len(single) <= 100:
            return [single]

    joined_args = ", ".join(args)
    one_line = f"    {name}: {py_type} = Field({joined_args})"
    if "\n" not in one_line and len(one_line) <= 100:
        return [one_line]
    if len(args) == 1 and "\n" in py_type:
        indented_type = "\n".join(
            f"    {ln}" if i > 0 else ln for i, ln in enumerate(py_type.splitlines())
        )
        return [f"    {name}: {indented_type} = Field({joined_args})"]

    # Multiline Field(...) matching Ruff formatting
    lines = [f"    {name}: {py_type} = Field("]
    for arg in args:
        lines.append(f"        {arg},")
    lines.append("    )")
    return lines


def render_generated_files(
    schemas: dict[str, dict[str, Any]],
    ordered_names: list[str],
    schema_digest: str,
) -> tuple[str, str]:
    """Generate deterministic models.py and __init__.py contents."""
    ref_titles = {fname: str(schema["title"]) for fname, schema in schemas.items()}
    titles = [ref_titles[fname] for fname in ordered_names]

    uses_strenum = any(
        schemas[n].get("type") == "string" and "enum" in schemas[n] for n in ordered_names
    )
    body_lines: list[str] = []

    for fname in ordered_names:
        schema = schemas[fname]
        title = str(schema["title"])
        desc = str(schema.get("description", f"Generated model from {fname}."))

        if schema.get("type") == "string" and "enum" in schema:
            body_lines.append("")
            body_lines.append("")
            body_lines.append(f"class {title}(StrEnum):")
            body_lines.append(f'    """{desc}"""')
            body_lines.append("")
            for val in schema["enum"]:
                body_lines.append(f'    {val} = "{val}"')
            continue

        if schema.get("type") != "object":
            raise ValueError(f"Unsupported top-level schema kind in {fname}")

        req_set = set(schema.get("required", []))
        props: dict[str, dict[str, Any]] = schema.get("properties", {})

        body_lines.append("")
        body_lines.append("")
        body_lines.append(f"class {title}(BaseModel):")
        body_lines.append(f'    """{desc}"""')
        body_lines.append("")
        body_lines.append('    model_config = ConfigDict(frozen=True, extra="forbid")')
        body_lines.append("")
        for prop_name, prop_schema in props.items():
            py_type, field_args, _ = _schema_type_and_constraints(prop_schema, ref_titles)
            field_lines = _format_field_line(
                prop_name,
                py_type,
                prop_name in req_set,
                prop_schema,
                field_args,
            )
            body_lines.extend(field_lines)

    body_text = "\n".join(body_lines)
    typing_imports = [sym for sym in ("Any", "Literal") if sym in body_text]

    header = [
        "# DO NOT EDIT MANUALLY. Generated by scripts/gen_models.py from schema/*.schema.json.",
        f"# Schema digest: {schema_digest}",
        "",
        "from __future__ import annotations",
        "",
    ]
    if uses_strenum:
        header.append("from enum import StrEnum")
    if typing_imports:
        header.append(f"from typing import {', '.join(typing_imports)}")
    header.append("")
    header.append("from pydantic import BaseModel, ConfigDict, Field")

    models_src = "\n".join(header + body_lines) + "\n"

    sorted_titles = sorted(titles)
    init_lines = [
        "# DO NOT EDIT MANUALLY. Generated by scripts/gen_models.py from schema/*.schema.json.",
        f"# Schema digest: {schema_digest}",
        "",
        "from ctx_handoff.generated.models import (",
    ]
    for title in sorted_titles:
        init_lines.append(f"    {title},")
    init_lines.append(")")
    init_lines.append("")
    init_lines.append("__all__ = [")
    for title in sorted_titles:
        init_lines.append(f'    "{title}",')
    init_lines.append("]")
    init_src = "\n".join(init_lines) + "\n"
    return models_src, init_src


def check_ast_encapsulation(expected_titles: set[str]) -> list[str]:
    """Enforce frozen/extra=forbid on generated models and forbid duplicate models."""
    errors: list[str] = []
    models_path = GENERATED_DIR / "models.py"
    tree = ast.parse(models_path.read_text(encoding="utf-8"), filename=str(models_path))

    seen_classes: set[str] = set()
    for node in tree.body:
        if isinstance(node, ast.FunctionDef):
            errors.append(f"{models_path}: unexpected hand-written function {node.name}")
        elif isinstance(node, ast.ClassDef):
            seen_classes.add(node.name)
            base_names = {b.id for b in node.bases if isinstance(b, ast.Name)}
            if "BaseModel" in base_names:
                has_frozen_forbid = False
                for stmt in node.body:
                    if isinstance(stmt, ast.Assign):
                        targets = [t.id for t in stmt.targets if isinstance(t, ast.Name)]
                        if targets == ["model_config"] and isinstance(stmt.value, ast.Call):
                            kw = {
                                k.arg: k.value.value if isinstance(k.value, ast.Constant) else None
                                for k in stmt.value.keywords
                            }
                            if kw.get("frozen") is True and kw.get("extra") == "forbid":
                                has_frozen_forbid = True
                if not has_frozen_forbid:
                    errors.append(
                        f"{models_path}: {node.name} missing "
                        "ConfigDict(frozen=True, extra='forbid')"
                    )

    if seen_classes != expected_titles:
        errors.append(
            f"{models_path}: class set mismatch {sorted(seen_classes)} != {sorted(expected_titles)}"
        )

    for py_file in sorted(SRC_PKG_DIR.rglob("*.py")):
        if GENERATED_DIR in py_file.parents or py_file.parent == GENERATED_DIR:
            continue
        mod_tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        for node in mod_tree.body:
            if isinstance(node, ast.ClassDef) and node.name in expected_titles:
                errors.append(
                    f"{py_file}: duplicates generated schema model {node.name!r}; import from "
                    "ctx_handoff.generated instead"
                )

    return errors


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--check",
        action="store_true",
        help="Verify generated models match schemas and pass AST encapsulation lint.",
    )
    args = parser.parse_args()

    schemas, schema_digest = load_and_validate_schemas()
    ordered = topo_sort_schemas(schemas)
    models_src, init_src = render_generated_files(schemas, ordered, schema_digest)

    models_path = GENERATED_DIR / "models.py"
    init_path = GENERATED_DIR / "__init__.py"

    if args.check:
        ok = True
        for path, expected in ((models_path, models_src), (init_path, init_src)):
            if not path.exists():
                print(f"Missing generated file: {path}", file=sys.stderr)
                ok = False
                continue
            actual = path.read_text(encoding="utf-8")
            if actual != expected:
                diff = "".join(
                    difflib.unified_diff(
                        actual.splitlines(keepends=True),
                        expected.splitlines(keepends=True),
                        fromfile=str(path),
                        tofile=f"{path} (expected)",
                    )
                )
                print(f"Codegen drift detected in {path}:\n{diff}", file=sys.stderr)
                ok = False

        if ok:
            expected_titles = {str(schemas[n]["title"]) for n in ordered}
            ast_errors = check_ast_encapsulation(expected_titles)
            if ast_errors:
                for err in ast_errors:
                    print(f"AST lint error: {err}", file=sys.stderr)
                ok = False

        if not ok:
            return 1
        print(f"Codegen up-to-date ({len(ordered)} schemas, digest={schema_digest[:12]})")
        return 0

    GENERATED_DIR.mkdir(parents=True, exist_ok=True)
    models_path.write_text(models_src, encoding="utf-8")
    init_path.write_text(init_src, encoding="utf-8")
    print(f"Generated {len(ordered)} models into {GENERATED_DIR} (digest={schema_digest[:12]})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
