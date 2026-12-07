"""Deterministic commutative channel reducers for concurrent branch merges."""

from __future__ import annotations

import copy
from typing import Any, Literal

from ctx_handoff.core.canonical import canonical_dumps

ReducerKind = Literal["append_unique", "sum_num", "max_val", "min_val", "lww_timestamp"]

MISSING = object()


def apply_reducer(
    kind: ReducerKind,
    base_val: Any,
    main_val: Any,
    worker_val: Any,
) -> Any:
    """Apply a named commutative channel reducer over (base_val, main_val, worker_val)."""
    if kind == "append_unique":
        base_list = base_val if isinstance(base_val, list) else []
        main_list = main_val if isinstance(main_val, list) else []
        worker_list = worker_val if isinstance(worker_val, list) else []

        out: list[Any] = []
        seen: set[str] = set()
        for item in main_list:
            key = canonical_dumps(item)
            if key not in seen:
                seen.add(key)
                out.append(copy.deepcopy(item))

        base_keys = {canonical_dumps(item) for item in base_list}
        for item in worker_list:
            key = canonical_dumps(item)
            if key not in seen and key not in base_keys:
                seen.add(key)
                out.append(copy.deepcopy(item))
        return out

    if kind == "sum_num":
        b = 0 if base_val is MISSING else base_val
        m = 0 if main_val is MISSING else main_val
        w = 0 if worker_val is MISSING else worker_val
        return m + (w - b)

    if kind == "max_val":
        candidates = [v for v in (main_val, worker_val) if v is not MISSING]
        return copy.deepcopy(max(candidates))

    if kind == "min_val":
        candidates = [v for v in (main_val, worker_val) if v is not MISSING]
        return copy.deepcopy(min(candidates))

    if kind == "lww_timestamp":
        if main_val is MISSING:
            return copy.deepcopy(worker_val)
        if worker_val is MISSING:
            return copy.deepcopy(main_val)
        m_ts = main_val.get("ts", 0) if isinstance(main_val, dict) else main_val
        w_ts = worker_val.get("ts", 0) if isinstance(worker_val, dict) else worker_val
        chosen = worker_val if w_ts >= m_ts else main_val
        return copy.deepcopy(chosen)

    raise ValueError(f"Unsupported reducer: {kind!r}")
