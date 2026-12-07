"""Monotonic and deterministic virtual clock primitives."""

from __future__ import annotations

import threading
import time
from typing import Protocol


class Clock(Protocol):
    """Clock interface returning monotonic/wall nanoseconds."""

    def now_ns(self) -> int:
        """Return current timestamp in integer nanoseconds."""


class SystemClock:
    """Real wall-clock / monotonic nanosecond clock backed by time.time_ns()."""

    def now_ns(self) -> int:
        return time.time_ns()


class VirtualClock:
    """Thread-safe deterministic virtual clock for reproducible simulation and tests."""

    def __init__(
        self,
        start_ns: int = 1_700_000_000_000_000_000,
        step_ns: int = 1_000_000,
        auto_step_ns: int = 0,
    ) -> None:
        if start_ns < 0 or step_ns < 0 or auto_step_ns < 0:
            raise ValueError("VirtualClock timestamps and steps must be non-negative")
        self._lock = threading.Lock()
        self._now_ns = start_ns
        self._step_ns = step_ns
        self._auto_step_ns = auto_step_ns

    def now_ns(self) -> int:
        """Return current virtual timestamp, optionally advancing by auto_step_ns."""
        with self._lock:
            current = self._now_ns
            if self._auto_step_ns > 0:
                self._now_ns += self._auto_step_ns
            return current

    def tick(self) -> int:
        """Advance virtual clock by step_ns and return the new timestamp."""
        return self.advance(self._step_ns)

    def advance(self, delta_ns: int) -> int:
        """Advance virtual clock by delta_ns (>= 0) and return the new timestamp."""
        if delta_ns < 0:
            raise ValueError("VirtualClock cannot move backwards")
        with self._lock:
            self._now_ns += delta_ns
            return self._now_ns
