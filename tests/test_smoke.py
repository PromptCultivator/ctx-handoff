"""Phase 0 smoke tests for ctx-handoff runtime and core SQLite WAL capability."""

import sqlite3
import sys
from pathlib import Path

import pydantic

import ctx_handoff


def test_package_version() -> None:
    """Verify package exports the expected semantic version."""
    assert ctx_handoff.__version__ == "0.1.0"


def test_python_and_core_runtime(tmp_path: Path) -> None:
    """Verify Python >= 3.12, Pydantic >= 2.8, and SQLite WAL support."""
    assert sys.version_info >= (3, 12)
    major, minor, *_ = (int(part) for part in pydantic.__version__.split(".")[:2])
    assert (major, minor) >= (2, 8)

    db_path = tmp_path / "smoke.sqlite"
    conn = sqlite3.connect(db_path)
    try:
        mode_row = conn.execute("PRAGMA journal_mode=WAL;").fetchone()
        assert mode_row is not None
        assert str(mode_row[0]).lower() == "wal"
    finally:
        conn.close()
