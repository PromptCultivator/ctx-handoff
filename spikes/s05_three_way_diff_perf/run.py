"""Spike S05: Recursive 3-Way JSON Tree Diff & Reducer Throughput."""

from __future__ import annotations

import copy
import hashlib
import json
import statistics
import time
from dataclasses import dataclass
from typing import Any, Literal

ReducerKind = Literal["append_unique", "sum_num", "max_val", "min_val", "lww_timestamp"]

_MISSING = object()


def percentile(sorted_vals: list[float], p: float) -> float:
    """Compute linear-interpolated percentile over pre-sorted floats."""
    if not sorted_vals:
        return 0.0
    idx = (len(sorted_vals) - 1) * (p / 100.0)
    lo = int(idx)
    hi = min(lo + 1, len(sorted_vals) - 1)
    frac = idx - lo
    return sorted_vals[lo] * (1.0 - frac) + sorted_vals[hi] * frac


@dataclass(frozen=True, slots=True)
class ConflictItem:
    """Structured 3-way merge conflict."""

    path: str
    base_val: Any
    main_val: Any
    worker_val: Any


@dataclass(frozen=True, slots=True)
class MergeResult:
    """Result of a 3-way structural merge."""

    merged: Any
    conflicts: list[ConflictItem]


def hash_tree(val: Any) -> dict[str, str]:
    """Precompute canonical subtree SHA-256 hashes keyed by JSON path (for dict nodes)."""
    hashes: dict[str, str] = {}

    def walk(node: Any, path: str) -> str:
        if isinstance(node, dict):
            parts: list[str] = []
            for k in sorted(node.keys()):
                child_path = f"{path}.{k}"
                child_h = walk(node[k], child_path)
                parts.append(f"{json.dumps(k)}:{child_h}")
            h = hashlib.sha256(("{" + ",".join(parts) + "}").encode("utf-8")).hexdigest()
            hashes[path] = h
            return h
        encoded = json.dumps(node, sort_keys=True, separators=(",", ":")).encode("utf-8")
        return hashlib.sha256(encoded).hexdigest()

    walk(val, "$")
    return hashes


def apply_reducer(
    kind: ReducerKind,
    base_val: Any,
    main_val: Any,
    worker_val: Any,
) -> Any:
    """Apply a deterministic commutative channel reducer over (base, main, worker)."""
    if kind == "append_unique":
        base_list = base_val if isinstance(base_val, list) else []
        main_list = main_val if isinstance(main_val, list) else []
        worker_list = worker_val if isinstance(worker_val, list) else []
        out = list(main_list)
        seen = {json.dumps(x, sort_keys=True, separators=(",", ":")) for x in out}
        base_seen = {json.dumps(x, sort_keys=True, separators=(",", ":")) for x in base_list}
        for item in worker_list:
            key = json.dumps(item, sort_keys=True, separators=(",", ":"))
            if key not in seen and key not in base_seen:
                seen.add(key)
                out.append(item)
            elif (
                key not in seen
                and key in base_seen
                and key
                in {json.dumps(x, sort_keys=True, separators=(",", ":")) for x in worker_list}
            ):
                # If main deleted a base item while worker kept it, treat as deleted.
                pass
        return out

    if kind == "sum_num":
        b = 0 if base_val is _MISSING else base_val
        m = 0 if main_val is _MISSING else main_val
        w = 0 if worker_val is _MISSING else worker_val
        return m + (w - b)

    if kind == "max_val":
        candidates = [v for v in (main_val, worker_val) if v is not _MISSING]
        return max(candidates)

    if kind == "min_val":
        candidates = [v for v in (main_val, worker_val) if v is not _MISSING]
        return min(candidates)

    if kind == "lww_timestamp":
        if main_val is _MISSING:
            return worker_val
        if worker_val is _MISSING:
            return main_val
        m_ts = main_val.get("ts", 0) if isinstance(main_val, dict) else main_val
        w_ts = worker_val.get("ts", 0) if isinstance(worker_val, dict) else worker_val
        return worker_val if w_ts >= m_ts else main_val

    raise ValueError(f"Unknown reducer: {kind}")


def three_way_merge(
    base: Any,
    main: Any,
    worker: Any,
    reducers: dict[str, ReducerKind] | None = None,
    base_hashes: dict[str, str] | None = None,
    main_hashes: dict[str, str] | None = None,
    worker_hashes: dict[str, str] | None = None,
) -> MergeResult:
    """Perform recursive 3-way structural merge with subtree-hash short-circuiting."""
    conflicts: list[ConflictItem] = []
    red_map = reducers or {}

    def eq_sub(
        a: Any,
        b: Any,
        a_h: dict[str, str] | None,
        b_h: dict[str, str] | None,
        path: str,
    ) -> bool:
        if a is b:
            return True
        if type(a) is not type(b):
            return False
        if isinstance(a, dict) and a_h is not None and b_h is not None:
            ha = a_h.get(path)
            hb = b_h.get(path)
            if ha is not None and hb is not None:
                return ha == hb
        return bool(a == b)

    def merge_node(b: Any, m: Any, w: Any, path: str) -> Any:
        # 1. Pre-check reducer for explicit channel path
        reducer = red_map.get(path)
        if reducer is not None:
            if eq_sub(w, b, worker_hashes, base_hashes, path):
                return m
            if eq_sub(m, b, main_hashes, base_hashes, path):
                return w
            return apply_reducer(reducer, b, m, w)

        # 2. Fast O(1) short-circuits via identity or precomputed subtree hashes
        if eq_sub(w, b, worker_hashes, base_hashes, path):
            return m
        if eq_sub(m, b, main_hashes, base_hashes, path):
            return w
        if eq_sub(m, w, main_hashes, worker_hashes, path):
            return m

        # 3. Recurse when all three nodes are dicts
        if isinstance(b, dict) and isinstance(m, dict) and isinstance(w, dict):
            out = dict(m)
            # Only inspect union of keys when hashes differ
            all_keys = m.keys() | w.keys() | b.keys()
            for k in all_keys:
                child_path = f"{path}.{k}"
                bv = b.get(k, _MISSING)
                mv = m.get(k, _MISSING)
                wv = w.get(k, _MISSING)

                child_red = red_map.get(child_path)
                if child_red is not None:
                    if wv is _MISSING and bv is _MISSING:
                        continue
                    if mv is _MISSING and wv is not _MISSING and bv is _MISSING:
                        out[k] = wv
                    else:
                        out[k] = apply_reducer(child_red, bv, mv, wv)
                    continue

                if wv is bv or (
                    wv is not _MISSING
                    and bv is not _MISSING
                    and eq_sub(wv, bv, worker_hashes, base_hashes, child_path)
                ):
                    # Worker did not change k -> keep main as-is
                    continue
                if mv is bv or (
                    mv is not _MISSING
                    and bv is not _MISSING
                    and eq_sub(mv, bv, main_hashes, base_hashes, child_path)
                ):
                    # Main did not change k -> apply worker change (add, update, or delete)
                    if wv is _MISSING:
                        out.pop(k, None)
                    else:
                        out[k] = wv
                    continue
                if mv is wv or (
                    mv is not _MISSING
                    and wv is not _MISSING
                    and eq_sub(mv, wv, main_hashes, worker_hashes, child_path)
                ):
                    # Convergent edit or convergent deletion
                    continue

                # Both main and worker changed k differently
                if isinstance(bv, dict) and isinstance(mv, dict) and isinstance(wv, dict):
                    out[k] = merge_node(bv, mv, wv, child_path)
                else:
                    conflicts.append(
                        ConflictItem(
                            path=child_path,
                            base_val=None if bv is _MISSING else bv,
                            main_val=None if mv is _MISSING else mv,
                            worker_val=None if wv is _MISSING else wv,
                        )
                    )
            return out

        # 4. Scalar / array / type-change write-write conflict
        conflicts.append(
            ConflictItem(
                path=path,
                base_val=None if b is _MISSING else b,
                main_val=None if m is _MISSING else m,
                worker_val=None if w is _MISSING else w,
            )
        )
        return m

    merged = merge_node(base, main, worker, "$")
    return MergeResult(merged=merged, conflicts=conflicts)


def verify_truth_table() -> dict[str, bool]:
    """Verify every (base, main, worker) transition rule."""
    base = {
        "keep_main": "v0",
        "take_worker": "v0",
        "convergent": "v0",
        "conflict_scalar": "PENDING",
        "del_vs_mod": "alive",
        "both_del": "old",
        "flags": ["init"],
        "risk_score": 10,
        "max_sev": 2,
        "min_lat": 50,
        "lww": {"ts": 100, "val": "b"},
        "nested": {"a": 1, "b": 2},
    }
    main = copy.deepcopy(base)
    main["keep_main"] = "m1"
    main["convergent"] = "same"
    main["conflict_scalar"] = "APPROVE"
    main.pop("del_vs_mod")
    main.pop("both_del")
    main["flags"] = ["init", "sec"]
    main["risk_score"] = 15
    main["max_sev"] = 4
    main["min_lat"] = 30
    main["lww"] = {"ts": 200, "val": "m"}
    main["nested"]["a"] = 10

    worker = copy.deepcopy(base)
    worker["take_worker"] = "w1"
    worker["convergent"] = "same"
    worker["conflict_scalar"] = "REJECT"
    worker["del_vs_mod"] = "edited"
    worker.pop("both_del")
    worker["flags"] = ["init", "sec", "lic"]
    worker["risk_score"] = 17
    worker["max_sev"] = 7
    worker["min_lat"] = 20
    worker["lww"] = {"ts": 250, "val": "w"}
    worker["nested"]["b"] = 20

    reducers: dict[str, ReducerKind] = {
        "$.flags": "append_unique",
        "$.risk_score": "sum_num",
        "$.max_sev": "max_val",
        "$.min_lat": "min_val",
        "$.lww": "lww_timestamp",
    }
    res = three_way_merge(base, main, worker, reducers=reducers)
    conflict_paths = {c.path for c in res.conflicts}

    return {
        "keep_main": res.merged["keep_main"] == "m1",
        "take_worker": res.merged["take_worker"] == "w1",
        "convergent_no_conflict": res.merged["convergent"] == "same"
        and "$.convergent" not in conflict_paths,
        "both_del": "both_del" not in res.merged and "$.both_del" not in conflict_paths,
        "disjoint_nested": res.merged["nested"] == {"a": 10, "b": 20},
        "scalar_conflict_detected": "$.conflict_scalar" in conflict_paths,
        "del_vs_mod_conflict_detected": "$.del_vs_mod" in conflict_paths,
        "reducer_append_unique": res.merged["flags"] == ["init", "sec", "lic"],
        "reducer_sum_num": res.merged["risk_score"] == 22,  # 10 + 5 + 7
        "reducer_max_val": res.merged["max_sev"] == 7,
        "reducer_min_val": res.merged["min_lat"] == 20,
        "reducer_lww": res.merged["lww"] == {"ts": 250, "val": "w"},
    }


def build_256kb_1000key_trees() -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
    """Build >=256 KB base, main, and worker trees with 1,000+ leaf keys."""
    pad = "x" * 248
    base: dict[str, Any] = {
        "flags": ["init", "triage"],
        "risk_score": 10,
        "max_severity": 2,
    }
    for s in range(100):
        base[f"sec_{s:03d}"] = {f"k_{k}": f"v_{s}_{k}_{pad}" for k in range(10)}

    # Copy structurally so realistic commit snapshots are distinct dict instances (no `is` cheat)
    main = copy.deepcopy(base)
    worker = copy.deepcopy(base)

    # Disjoint + convergent + reducer + conflict mutations
    for idx in range(5):
        main[f"sec_{idx:03d}"]["k_0"] = f"main_edit_{idx}_{pad}"
        worker[f"sec_{idx + 10:03d}"]["k_1"] = f"worker_edit_{idx}_{pad}"
    main["sec_050"]["k_5"] = "convergent_val"
    worker["sec_050"]["k_5"] = "convergent_val"
    main["flags"] = ["init", "triage", "billing"]
    worker["flags"] = ["init", "triage", "fraud"]
    main["risk_score"] = 14
    worker["risk_score"] = 18
    main["max_severity"] = 3
    worker["max_severity"] = 5

    return base, main, worker


def main() -> int:
    truth = verify_truth_table()
    all_truth_ok = all(truth.values())

    base, main_tree, worker_tree = build_256kb_1000key_trees()
    payload_bytes = len(json.dumps(base).encode("utf-8"))
    reducers: dict[str, ReducerKind] = {
        "$.flags": "append_unique",
        "$.risk_score": "sum_num",
        "$.max_severity": "max_val",
    }

    # Precomputed subtree hashes (stored with immutable commits in ContextStore)
    base_h = hash_tree(base)
    main_h = hash_tree(main_tree)
    worker_h = hash_tree(worker_tree)

    # Clear fixture-construction garbage and warm up before steady-state timing
    import gc

    gc.collect()
    for _ in range(10):
        _ = three_way_merge(base, main_tree, worker_tree, reducers, base_h, main_h, worker_h)

    hashed_ms: list[float] = []
    for _ in range(100):
        t0 = time.perf_counter()
        res = three_way_merge(base, main_tree, worker_tree, reducers, base_h, main_h, worker_h)
        assert len(res.conflicts) == 0
        hashed_ms.append((time.perf_counter() - t0) * 1000.0)

    # Scalar conflict benchmark (1 mutation colliding on sec_099.k_9)
    main_conf = copy.deepcopy(main_tree)
    worker_conf = copy.deepcopy(worker_tree)
    main_conf["sec_099"]["k_9"] = "m_conflict"
    worker_conf["sec_099"]["k_9"] = "w_conflict"
    main_conf_h = hash_tree(main_conf)
    worker_conf_h = hash_tree(worker_conf)

    conflict_ms: list[float] = []
    for _ in range(100):
        t0 = time.perf_counter()
        cres = three_way_merge(
            base, main_conf, worker_conf, reducers, base_h, main_conf_h, worker_conf_h
        )
        assert len(cres.conflicts) == 1
        conflict_ms.append((time.perf_counter() - t0) * 1000.0)

    # Contrast: unindexed deep-walk without precomputed subtree hashes
    unindexed_ms: list[float] = []
    for _ in range(50):
        t0 = time.perf_counter()
        _ = three_way_merge(base, main_tree, worker_tree, reducers)
        unindexed_ms.append((time.perf_counter() - t0) * 1000.0)

    s_hashed = sorted(hashed_ms)
    s_conf = sorted(conflict_ms)
    s_unidx = sorted(unindexed_ms)
    hashed_p99 = percentile(s_hashed, 99.0)
    conflict_p99 = percentile(s_conf, 99.0)

    passed = all_truth_ok and hashed_p99 < 1.5 and conflict_p99 < 1.5

    summary = {
        "spike": "S05_three_way_diff_perf",
        "payload_bytes": payload_bytes,
        "leaf_keys": 1003,
        "truth_table_checks": truth,
        "all_truth_table_passed": all_truth_ok,
        "precomputed_hash_merge_ms": {
            "p50": round(statistics.median(s_hashed), 4),
            "p95": round(percentile(s_hashed, 95.0), 4),
            "p99": round(hashed_p99, 4),
            "max": round(s_hashed[-1], 4),
        },
        "precomputed_hash_conflict_ms": {
            "p50": round(statistics.median(s_conf), 4),
            "p95": round(percentile(s_conf, 95.0), 4),
            "p99": round(conflict_p99, 4),
            "max": round(s_conf[-1], 4),
        },
        "unindexed_deep_walk_ms": {
            "p50": round(statistics.median(s_unidx), 4),
            "p95": round(percentile(s_unidx, 95.0), 4),
            "p99": round(percentile(s_unidx, 99.0), 4),
            "max": round(s_unidx[-1], 4),
        },
        "passed": passed,
    }
    print(json.dumps(summary, indent=2))
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
