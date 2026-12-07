"""Recursive 3-way structural JSON merger with subtree-hash short-circuiting."""

from __future__ import annotations

import copy
from collections.abc import Mapping, Sequence
from typing import Any

from ctx_handoff.generated import ConflictItem
from ctx_handoff.merger.reducers import MISSING, ReducerKind, apply_reducer


def apply_updates(
    base_state: Mapping[str, Any],
    updates: Mapping[str, Any],
    deleted_paths: Sequence[str] = (),
) -> dict[str, Any]:
    """Construct worker state tree via copy-on-write, preserving untouched subtree identity."""
    result: dict[str, Any] = dict(base_state)

    def merge_into(dst: dict[str, Any], patch: Mapping[str, Any]) -> None:
        for k, v in patch.items():
            key = str(k)
            existing = dst.get(key)
            if isinstance(v, Mapping) and isinstance(existing, Mapping):
                child = dict(existing)
                merge_into(child, v)
                dst[key] = child
            else:
                dst[key] = copy.deepcopy(dict(v) if isinstance(v, Mapping) else v)

    merge_into(result, updates)

    for raw_path in deleted_paths:
        cleaned = raw_path.removeprefix("$.")
        segs = [s for s in cleaned.split(".") if s]
        if not segs:
            continue
        if len(segs) == 1:
            result.pop(segs[0], None)
            continue
        cur: dict[str, Any] = result
        ok = True
        for seg in segs[:-1]:
            nxt = cur.get(seg)
            if not isinstance(nxt, Mapping):
                ok = False
                break
            copied = dict(nxt)
            cur[seg] = copied
            cur = copied
        if ok:
            cur.pop(segs[-1], None)

    return result


def three_way_merge(
    base: Mapping[str, Any],
    main: Mapping[str, Any],
    worker: Mapping[str, Any],
    *,
    reducers: Mapping[str, ReducerKind] | None = None,
    base_hashes: Mapping[str, str] | None = None,
    main_hashes: Mapping[str, str] | None = None,
    worker_hashes: Mapping[str, str] | None = None,
) -> tuple[dict[str, Any], list[ConflictItem]]:
    """Merge (base, main, worker) structurally without silent lost updates (INV-3)."""
    conflicts: list[ConflictItem] = []
    red_map = dict(reducers) if reducers is not None else {}

    def eq_sub(
        a: Any,
        b: Any,
        a_h: Mapping[str, str] | None,
        b_h: Mapping[str, str] | None,
        path: str,
    ) -> bool:
        if a is b:
            return True
        if type(a) is not type(b):
            return False
        if isinstance(a, Mapping) and a_h is not None and b_h is not None:
            ha = a_h.get(path)
            hb = b_h.get(path)
            if ha is not None and hb is not None:
                return ha == hb
        return bool(a == b)

    def _has_reducer_under(path: str) -> bool:
        if not red_map:
            return False
        prefix = f"{path}."
        return any(rp == path or rp.startswith(prefix) for rp in red_map)

    def merge_node(b: Any, m: Any, w: Any, path: str) -> Any:
        reducer = red_map.get(path)
        if reducer is not None:
            if eq_sub(w, b, worker_hashes, base_hashes, path):
                return copy.deepcopy(m)
            if eq_sub(m, b, main_hashes, base_hashes, path):
                return copy.deepcopy(w)
            return apply_reducer(reducer, b, m, w)

        if eq_sub(w, b, worker_hashes, base_hashes, path):
            return copy.deepcopy(m)
        if eq_sub(m, b, main_hashes, base_hashes, path):
            return copy.deepcopy(w)
        if not _has_reducer_under(path) and eq_sub(m, w, main_hashes, worker_hashes, path):
            return copy.deepcopy(m)

        if isinstance(b, Mapping) and isinstance(m, Mapping) and isinstance(w, Mapping):
            out: dict[str, Any] = dict(m)
            all_keys = sorted(set(m.keys()) | set(w.keys()) | set(b.keys()), key=str)
            for k in all_keys:
                child_path = f"{path}.{k}"
                bv = b.get(k, MISSING)
                mv = m.get(k, MISSING)
                wv = w.get(k, MISSING)

                child_red = red_map.get(child_path)
                if child_red is not None:
                    if wv is MISSING and bv is MISSING:
                        continue
                    if mv is MISSING and wv is not MISSING and bv is MISSING:
                        out[k] = copy.deepcopy(wv)
                    else:
                        out[k] = apply_reducer(child_red, bv, mv, wv)
                    continue

                if wv is bv or (
                    wv is not MISSING
                    and bv is not MISSING
                    and eq_sub(wv, bv, worker_hashes, base_hashes, child_path)
                ):
                    continue
                if mv is bv or (
                    mv is not MISSING
                    and bv is not MISSING
                    and eq_sub(mv, bv, main_hashes, base_hashes, child_path)
                ):
                    if wv is MISSING:
                        out.pop(k, None)
                    else:
                        out[k] = copy.deepcopy(wv)
                    continue
                if not _has_reducer_under(child_path) and (
                    mv is wv
                    or (
                        mv is not MISSING
                        and wv is not MISSING
                        and eq_sub(mv, wv, main_hashes, worker_hashes, child_path)
                    )
                ):
                    continue

                if isinstance(bv, Mapping) and isinstance(mv, Mapping) and isinstance(wv, Mapping):
                    out[k] = merge_node(bv, mv, wv, child_path)
                else:
                    reason = (
                        "delete_vs_modify"
                        if (mv is MISSING or wv is MISSING)
                        else "concurrent_scalar_mutation"
                    )
                    conflicts.append(
                        ConflictItem(
                            path=child_path,
                            base_val=None if bv is MISSING else copy.deepcopy(bv),
                            main_val=None if mv is MISSING else copy.deepcopy(mv),
                            worker_val=None if wv is MISSING else copy.deepcopy(wv),
                            reason=reason,
                        )
                    )
            return out

        conflicts.append(
            ConflictItem(
                path=path,
                base_val=None if b is MISSING else copy.deepcopy(b),
                main_val=None if m is MISSING else copy.deepcopy(m),
                worker_val=None if w is MISSING else copy.deepcopy(w),
            )
        )
        return copy.deepcopy(m)

    merged = merge_node(base, main, worker, "$")
    return dict(merged), conflicts
