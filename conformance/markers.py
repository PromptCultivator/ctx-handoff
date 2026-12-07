"""FMEA and HandoffErrorCode coverage decorators and mechanical validation helpers."""

from __future__ import annotations

import re
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import TypeVar, cast

import pytest

from ctx_handoff.generated import HandoffErrorCode

F = TypeVar("F", bound=Callable[..., object])

_FMEA_ROW_RE = re.compile(r"^\|\s*\*\*(FMEA-\d{2})\*\*\s*\|")


def parse_declared_fmea_ids(doc_path: Path) -> set[str]:
    """Parse all FMEA-XX row identifiers from docs/failure-modes.md."""
    text = doc_path.read_text(encoding="utf-8")
    ids: set[str] = set()
    for line in text.splitlines():
        match = _FMEA_ROW_RE.match(line.strip())
        if match is not None:
            ids.add(match.group(1))
    if not ids:
        raise ValueError(f"No FMEA-XX rows parsed from {doc_path}")
    return ids


def fmea(*fmea_ids: str, codes: Sequence[HandoffErrorCode] = ()) -> Callable[[F], F]:
    """Bind one or more FMEA row IDs (and optional error codes) to a conformance test."""
    if not fmea_ids:
        raise ValueError("@fmea requires at least one FMEA ID")

    def decorator(func: F) -> F:
        marked = pytest.mark.fmea(*fmea_ids)(func)
        if codes:
            marked = pytest.mark.error_code(*codes)(marked)
        return cast(F, marked)

    return decorator


def error_code(*codes: HandoffErrorCode) -> Callable[[F], F]:
    """Bind one or more HandoffErrorCode enum variants to a conformance test."""
    if not codes:
        raise ValueError("@error_code requires at least one HandoffErrorCode")

    def decorator(func: F) -> F:
        return cast(F, pytest.mark.error_code(*codes)(func))

    return decorator


def validate_coverage(
    declared_fmea: set[str],
    covered_fmea: set[str],
    covered_codes: set[HandoffErrorCode],
) -> list[str]:
    """Return error messages for any missing or unknown FMEA IDs or uncovered error codes."""
    errors: list[str] = []
    missing_fmea = sorted(declared_fmea - covered_fmea)
    if missing_fmea:
        errors.append(f"Uncovered FMEA rows in docs/failure-modes.md: {missing_fmea}")

    unknown_fmea = sorted(covered_fmea - declared_fmea)
    if unknown_fmea:
        errors.append(f"Tests reference undeclared FMEA IDs: {unknown_fmea}")

    all_codes = set(HandoffErrorCode)
    missing_codes = sorted(c.value for c in (all_codes - covered_codes))
    if missing_codes:
        errors.append(f"Uncovered HandoffErrorCode enum variants: {missing_codes}")

    return errors
