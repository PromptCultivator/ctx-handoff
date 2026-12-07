"""Thread-safe OpenTelemetry-compatible metrics and span hook for ContextBroker."""

from __future__ import annotations

import statistics
import threading
from collections.abc import Callable, Mapping
from typing import Any

SpanHook = Callable[[str, Mapping[str, Any]], None]


def _percentile(sorted_vals: list[float], p: float) -> float:
    if not sorted_vals:
        return 0.0
    idx = (len(sorted_vals) - 1) * (p / 100.0)
    lo = int(idx)
    hi = min(lo + 1, len(sorted_vals) - 1)
    frac = idx - lo
    return sorted_vals[lo] * (1.0 - frac) + sorted_vals[hi] * frac


class BrokerMetrics:
    """In-process metrics accumulator with optional OTel-style span callback."""

    def __init__(self, span_hook: SpanHook | None = None) -> None:
        self._lock = threading.Lock()
        self._span_hook = span_hook
        self.checkouts_total: int = 0
        self.merges_succeeded: int = 0
        self.merges_conflicted: int = 0
        self.merges_rejected: int = 0
        self.schema_rejections_total: int = 0
        self.tokens_before_compaction: int = 0
        self.tokens_after_compaction: int = 0
        self.tokens_saved_total: int = 0
        self.pii_redactions_total: int = 0
        self.conflicts_detected: int = 0
        self.artifacts_offloaded: int = 0
        self.artifacts_resolved: int = 0
        self.handoff_latencies_ms: list[float] = []

    def record_checkout(
        self,
        *,
        tokens_before: int,
        tokens_after: int,
        pii_redactions: int,
        artifacts_offloaded: int,
        latency_ms: float,
    ) -> None:
        saved = max(0, tokens_before - tokens_after)
        with self._lock:
            self.checkouts_total += 1
            self.tokens_before_compaction += tokens_before
            self.tokens_after_compaction += tokens_after
            self.tokens_saved_total += saved
            self.pii_redactions_total += pii_redactions
            self.artifacts_offloaded += artifacts_offloaded
            self.handoff_latencies_ms.append(latency_ms)
        self.emit_span(
            "ctx_handoff.checkout",
            {
                "tokens_before": tokens_before,
                "tokens_after": tokens_after,
                "tokens_saved": saved,
                "pii_redactions": pii_redactions,
                "artifacts_offloaded": artifacts_offloaded,
                "latency_ms": round(latency_ms, 4),
            },
        )

    def record_merge_success(self, latency_ms: float) -> None:
        with self._lock:
            self.merges_succeeded += 1
            self.handoff_latencies_ms.append(latency_ms)
        self.emit_span("ctx_handoff.merge.success", {"latency_ms": round(latency_ms, 4)})

    def record_merge_conflict(self, conflict_count: int, latency_ms: float) -> None:
        with self._lock:
            self.merges_conflicted += 1
            self.conflicts_detected += conflict_count
            self.handoff_latencies_ms.append(latency_ms)
        self.emit_span(
            "ctx_handoff.merge.conflict",
            {"conflicts": conflict_count, "latency_ms": round(latency_ms, 4)},
        )

    def record_merge_rejected(self, *, schema_failure: bool, latency_ms: float) -> None:
        with self._lock:
            self.merges_rejected += 1
            if schema_failure:
                self.schema_rejections_total += 1
            self.handoff_latencies_ms.append(latency_ms)
        self.emit_span(
            "ctx_handoff.merge.rejected",
            {"schema_failure": schema_failure, "latency_ms": round(latency_ms, 4)},
        )

    def record_artifact_offload(self, count: int = 1) -> None:
        with self._lock:
            self.artifacts_offloaded += count

    def record_artifact_resolved(self) -> None:
        with self._lock:
            self.artifacts_resolved += 1

    def emit_span(self, name: str, attributes: Mapping[str, Any]) -> None:
        if self._span_hook is not None:
            self._span_hook(name, dict(attributes))

    def snapshot(self) -> dict[str, Any]:
        """Return consistent snapshot of all counters and latency percentiles."""
        with self._lock:
            s = sorted(self.handoff_latencies_ms)
            latency_summary = (
                {
                    "count": len(s),
                    "p50": round(statistics.median(s), 4),
                    "p95": round(_percentile(s, 95.0), 4),
                    "p99": round(_percentile(s, 99.0), 4),
                }
                if s
                else {"count": 0, "p50": 0.0, "p95": 0.0, "p99": 0.0}
            )
            return {
                "checkouts_total": self.checkouts_total,
                "merges_succeeded": self.merges_succeeded,
                "merges_conflicted": self.merges_conflicted,
                "merges_rejected": self.merges_rejected,
                "schema_rejections_total": self.schema_rejections_total,
                "tokens_before_compaction": self.tokens_before_compaction,
                "tokens_after_compaction": self.tokens_after_compaction,
                "tokens_saved_total": self.tokens_saved_total,
                "pii_redactions_total": self.pii_redactions_total,
                "conflicts_detected": self.conflicts_detected,
                "artifacts_offloaded": self.artifacts_offloaded,
                "artifacts_resolved": self.artifacts_resolved,
                "handoff_latency_ms": latency_summary,
            }
