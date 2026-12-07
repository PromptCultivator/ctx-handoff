"""Pytest plugin enforcing 100% FMEA and HandoffErrorCode traceability at collection time."""

from __future__ import annotations

from pathlib import Path

import pytest

from conformance.markers import parse_declared_fmea_ids, validate_coverage
from ctx_handoff.generated import HandoffErrorCode

REPO_ROOT = Path(__file__).resolve().parent.parent
FMEA_DOC_PATH = REPO_ROOT / "docs" / "failure-modes.md"


def pytest_configure(config: pytest.Config) -> None:
    """Register custom FMEA and error_code markers for --strict-markers compliance."""
    config.addinivalue_line(
        "markers",
        "fmea(*ids): bind test to declared FMEA-XX failure mode IDs in docs/failure-modes.md",
    )
    config.addinivalue_line(
        "markers",
        "error_code(*codes): bind test to HandoffErrorCode enum variants",
    )


def pytest_collection_modifyitems(
    session: pytest.Session,
    config: pytest.Config,
    items: list[pytest.Item],
) -> None:
    """Fail immediately at collection startup if any FMEA row or error code lacks coverage."""
    _ = session
    if config.option.keyword:
        return

    has_fmea_suite = any(Path(item.fspath).name == "test_fmea_coverage.py" for item in items)
    if not has_fmea_suite:
        return

    covered_fmea: set[str] = set()
    covered_codes: set[HandoffErrorCode] = set()

    for item in items:
        for mark in item.iter_markers(name="fmea"):
            for arg in mark.args:
                covered_fmea.add(str(arg))
        for mark in item.iter_markers(name="error_code"):
            for arg in mark.args:
                covered_codes.add(
                    arg if isinstance(arg, HandoffErrorCode) else HandoffErrorCode(str(arg))
                )

    declared_fmea = parse_declared_fmea_ids(FMEA_DOC_PATH)
    errors = validate_coverage(declared_fmea, covered_fmea, covered_codes)
    if errors:
        raise pytest.UsageError("FMEA traceability check failed:\n" + "\n".join(errors))
