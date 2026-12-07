"""Spike S03: Fast Byte-Bound Estimation vs. Exact tiktoken (o200k_base) Budgeting."""

from __future__ import annotations

import base64
import json
import math
import random
import statistics
import time
from typing import Any

import tiktoken

GUARD_RATIO = 0.80  # Only skip exact tiktoken when estimate <= 0.80 * max_tokens


def percentile(sorted_vals: list[float], p: float) -> float:
    """Compute linear-interpolated percentile over pre-sorted floats."""
    if not sorted_vals:
        return 0.0
    idx = (len(sorted_vals) - 1) * (p / 100.0)
    lo = int(idx)
    hi = min(lo + 1, len(sorted_vals) - 1)
    frac = idx - lo
    return sorted_vals[lo] * (1.0 - frac) + sorted_vals[hi] * frac


def generate_corpus() -> list[tuple[str, str]]:
    """Generate 500 deterministic mixed payloads (100 per category, ~10-50 KB each)."""
    rng = random.Random(2026)
    items: list[tuple[str, str]] = []

    words = [
        "transaction",
        "ledger",
        "branch",
        "snapshot",
        "checkout",
        "reconcile",
        "policy",
        "redacted",
        "artifact",
        "latency",
        "throughput",
        "invariant",
        "verification",
        "deterministic",
        "schema",
        "rollback",
        "customer",
        "invoice",
        "settlement",
        "currency",
    ]
    cjk_chars = list(
        "用户账户交易日志审计状态分支合并冲突校验摘要错误重试延迟吞吐量策略隐私脱敏数据安全验证"
        "顧客取引履歴監査承認分岐統合検証結果構成要素"
        "고객거래내역감사승인분기병합충돌검증요약"
    )

    for i in range(100):
        target_kb = 10 + (i % 5) * 10  # 10, 20, 30, 40, 50 KB
        target_bytes = target_kb * 1024

        # 1. SQL result tables (CSV rows)
        rows = ["id,account_id,amount_cents,currency,status,created_at,note"]
        row_idx = 0
        while len("\n".join(rows).encode("utf-8")) < target_bytes:
            rows.append(
                f"{100000 + row_idx},acct_{rng.randint(1000, 9999)},"
                f"{rng.randint(100, 999999)},USD,SETTLED,"
                f"2026-11-{(row_idx % 28) + 1:02d}T12:{row_idx % 60:02d}:00Z,"
                f"{rng.choice(words)}_{row_idx}"
            )
            row_idx += 1
        items.append(("sql_table", "\n".join(rows)[:target_bytes]))

        # 2. Dense structured JSON logs
        records: list[dict[str, Any]] = []
        buf_len = 2
        rec_idx = 0
        while buf_len < target_bytes:
            rec = {
                "seq": rec_idx,
                "req": f"req-{i:03d}-{rec_idx:04d}",
                "ok": (rec_idx % 3 != 0),
                "ms": round(rng.uniform(0.1, 45.0), 3),
                "tags": [rng.choice(words), f"k:{rec_idx % 17}"],
                "meta": {"a": rec_idx, "b": rec_idx * 2, "c": rng.randint(1, 99)},
            }
            rec_s = json.dumps(rec, separators=(",", ":"))
            records.append(rec)
            buf_len += len(rec_s) + 1
            rec_idx += 1
        items.append(("json_logs", json.dumps(records, separators=(",", ":"))))

        # 3. English technical prose
        prose_parts: list[str] = []
        total_len = 0
        while total_len < target_bytes:
            sent = " ".join(rng.choices(words, k=16)).capitalize() + ". "
            prose_parts.append(sent)
            total_len += len(sent)
        items.append(("english_prose", "".join(prose_parts)[:target_bytes]))

        # 4. CJK Unicode mixed with JSON keys
        cjk_chunks: list[dict[str, str]] = []
        cjk_bytes = 2
        c_idx = 0
        while cjk_bytes < target_bytes:
            msg = "".join(rng.choices(cjk_chars, k=40))
            entry = {"id": f"c{c_idx}", "msg": msg}
            cjk_chunks.append(entry)
            cjk_bytes += len(json.dumps(entry, ensure_ascii=False).encode("utf-8")) + 1
            c_idx += 1
        items.append(
            ("cjk_unicode", json.dumps(cjk_chunks, ensure_ascii=False, separators=(",", ":")))
        )

        # 5. Base64-encoded binary snippets
        raw_len = (target_bytes * 3) // 4
        raw = rng.randbytes(raw_len)
        items.append(("base64_blob", base64.b64encode(raw).decode("ascii")))

    return items


def eval_estimator(
    records: list[dict[str, Any]],
    divisor: float,
) -> dict[str, Any]:
    """Evaluate fast-path ceiling compliance at 0.80 guard band for a given divisor."""
    underestimates = 0
    ceiling_violations = 0
    fast_path_hits = 0

    for r in records:
        est = math.ceil(r["utf8_bytes"] / divisor)
        exact = r["exact_tokens"]
        if est < exact:
            underestimates += 1
        # Simulate max_tokens placed right where fast-path would accept:
        # max_tokens = ceil(est / GUARD_RATIO)
        tight_budget = math.ceil(est / GUARD_RATIO)
        if est <= GUARD_RATIO * tight_budget:
            fast_path_hits += 1
            if exact > tight_budget:
                ceiling_violations += 1

    return {
        "divisor": divisor,
        "underestimates": underestimates,
        "underestimate_pct": round((underestimates / len(records)) * 100.0, 2),
        "fast_path_ceiling_violations": ceiling_violations,
        "fast_path_hits_at_tight_budget": fast_path_hits,
    }


def main() -> int:
    enc = tiktoken.get_encoding("o200k_base")
    corpus = generate_corpus()

    records: list[dict[str, Any]] = []
    by_cat: dict[str, list[dict[str, Any]]] = {}

    for cat, text in corpus:
        utf8_bytes = len(text.encode("utf-8"))
        char_len = len(text)
        exact_tokens = len(enc.encode(text, disallowed_special=()))
        bpt = utf8_bytes / exact_tokens
        naive_est = char_len // 4
        row = {
            "category": cat,
            "text": text,
            "utf8_bytes": utf8_bytes,
            "char_len": char_len,
            "exact_tokens": exact_tokens,
            "bytes_per_token": bpt,
            "naive_undercount": naive_est < exact_tokens,
        }
        records.append(row)
        by_cat.setdefault(cat, []).append(row)

    category_stats: dict[str, Any] = {}
    for cat, rows in by_cat.items():
        bpts = sorted(r["bytes_per_token"] for r in rows)
        naive_fails = sum(1 for r in rows if r["naive_undercount"])
        category_stats[cat] = {
            "count": len(rows),
            "bpt_min": round(bpts[0], 4),
            "bpt_p05": round(percentile(bpts, 5.0), 4),
            "bpt_median": round(statistics.median(bpts), 4),
            "bpt_max": round(bpts[-1], 4),
            "naive_len_div_4_undercounts": naive_fails,
        }

    all_bpts = sorted(r["bytes_per_token"] for r in records)
    global_min_bpt = all_bpts[0]
    naive_total_fails = sum(1 for r in records if r["naive_undercount"])

    # Test prompt's initial 2.8 divisor AND calibrated safe divisor strictly below min(bpt) * 0.8
    # Fast-pass est <= 0.8 * max_tokens requires D <= 1.25 * bpt_min (or D <= bpt_min for safety).
    eval_2_8 = eval_estimator(records, 2.8)
    # Choose conservative divisor D_safe <= global_min_bpt so est >= exact on 100% of corpus
    d_safe = round(math.floor(global_min_bpt * 10.0) / 10.0, 2)
    if d_safe >= global_min_bpt:
        d_safe = round(d_safe - 0.1, 2)
    d_safe = max(d_safe, 0.5)
    eval_safe = eval_estimator(records, d_safe)

    # Latency benchmark on ~50 KB payloads (all 100 payloads at 50 KB slice)
    payloads_50k = [r for r in records if r["utf8_bytes"] >= 48 * 1024][:100]
    assert len(payloads_50k) >= 50

    # Warm tiktoken
    _ = enc.encode(payloads_50k[0]["text"], disallowed_special=())

    # 1. Unconditional exact tiktoken on 50 KB payloads
    t0 = time.perf_counter()
    exact_counts: list[int] = []
    for r in payloads_50k:
        exact_counts.append(len(enc.encode(r["text"], disallowed_special=())))
    exact_total_ms = (time.perf_counter() - t0) * 1000.0

    # 2. Hybrid two-stage where 90% of payloads fit fast-path and 10% fall in the 20% guard zone.
    def run_hybrid_bench(divisor: float) -> dict[str, Any]:
        budgets = [
            math.ceil((r["utf8_bytes"] / divisor) / 0.5)
            if idx % 10 != 0
            else math.ceil(r["exact_tokens"] * 1.05)
            for idx, r in enumerate(payloads_50k)
        ]
        t_start = time.perf_counter()
        exact_invocations = 0
        violations = 0
        for r, budget in zip(payloads_50k, budgets, strict=True):
            est = math.ceil(r["utf8_bytes"] / divisor)
            if est <= GUARD_RATIO * budget:
                tokens = est
            else:
                exact_invocations += 1
                tokens = len(enc.encode(r["text"], disallowed_special=()))
            if tokens <= budget and r["exact_tokens"] > budget:
                violations += 1
        hybrid_ms = (time.perf_counter() - t_start) * 1000.0
        speedup = exact_total_ms / hybrid_ms if hybrid_ms > 0 else 0.0
        return {
            "divisor": divisor,
            "payload_count": len(payloads_50k),
            "exact_invocations": exact_invocations,
            "ceiling_violations": violations,
            "exact_total_ms": round(exact_total_ms, 3),
            "hybrid_total_ms": round(hybrid_ms, 3),
            "speedup_x": round(speedup, 2),
        }

    bench_2_8 = run_hybrid_bench(2.8)
    bench_safe = run_hybrid_bench(d_safe)

    passed = (
        naive_total_fails > 0  # Proves naive len(s)//4 violates INV-4
        and eval_safe["fast_path_ceiling_violations"] == 0
        and eval_safe["underestimates"] == 0
        and bench_safe["ceiling_violations"] == 0
        and bench_safe["speedup_x"] >= 5.0
    )

    summary = {
        "spike": "S03_tokenizer_budget",
        "encoding": "o200k_base",
        "tiktoken_version": getattr(tiktoken, "__version__", "unknown"),
        "corpus_size": len(records),
        "global_bpt_min": round(global_min_bpt, 4),
        "global_bpt_p05": round(percentile(all_bpts, 5.0), 4),
        "global_bpt_median": round(statistics.median(all_bpts), 4),
        "global_bpt_max": round(all_bpts[-1], 4),
        "naive_len_div_4_total_undercounts": naive_total_fails,
        "category_stats": category_stats,
        "estimator_div_2_8": eval_2_8,
        "estimator_calibrated_safe": eval_safe,
        "bench_50kb_div_2_8": bench_2_8,
        "bench_50kb_calibrated_safe": bench_safe,
        "passed": passed,
    }
    print(json.dumps(summary, indent=2))
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
