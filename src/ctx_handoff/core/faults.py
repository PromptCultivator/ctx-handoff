"""Deterministic instruction-boundary crash-injection hooks (CTX_CRASH_AT)."""

from __future__ import annotations

import os
import sys
import threading

_LOCK = threading.Lock()
_COUNTERS: dict[str, int] = {}


def reset_fault_counters() -> None:
    """Reset per-tag hit counters (intended for unit tests)."""
    with _LOCK:
        _COUNTERS.clear()


def maybe_crash(tag: str) -> None:
    """Trigger immediate hard process exit (137) when CTX_CRASH_AT=<tag>:<count> matches."""
    spec = os.environ.get("CTX_CRASH_AT")
    if not spec:
        return
    target_tag, _, count_str = spec.partition(":")
    if target_tag != tag:
        return
    try:
        target_count = int(count_str) if count_str else 1
    except ValueError:
        return
    if target_count < 1:
        return

    with _LOCK:
        hits = _COUNTERS.get(tag, 0) + 1
        _COUNTERS[tag] = hits
    if hits == target_count:
        sys.stdout.flush()
        sys.stderr.flush()
        os._exit(137)
