"""Spike S01: SQLite WAL Concurrent Branching & Optimistic CAS."""

from __future__ import annotations

import contextlib
import hashlib
import json
import sqlite3
import statistics
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any

THREADS = 8
CYCLES_PER_THREAD = 200
PAYLOAD_SIZE_BYTES = 64 * 1024


def percentile(sorted_vals: list[float], p: float) -> float:
    """Compute linear-interpolated percentile over pre-sorted floats."""
    if not sorted_vals:
        return 0.0
    idx = (len(sorted_vals) - 1) * (p / 100.0)
    lo = int(idx)
    hi = min(lo + 1, len(sorted_vals) - 1)
    frac = idx - lo
    return sorted_vals[lo] * (1.0 - frac) + sorted_vals[hi] * frac


def summarize_latencies(vals: list[float]) -> dict[str, float]:
    """Return rounded p50/p95/p99/max latency summary in milliseconds."""
    s = sorted(vals)
    return {
        "count": float(len(s)),
        "p50": round(statistics.median(s), 4),
        "p95": round(percentile(s, 95.0), 4),
        "p99": round(percentile(s, 99.0), 4),
        "max": round(s[-1], 4),
    }


def open_wal_conn(db_path: Path, wal_autocheckpoint: int | None = None) -> sqlite3.Connection:
    """Open a thread-local SQLite WAL connection with explicit transaction control."""
    conn = sqlite3.connect(str(db_path), timeout=5.0, isolation_level=None)
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA synchronous=NORMAL;")
    conn.execute("PRAGMA busy_timeout=5000;")
    conn.execute("PRAGMA temp_store=MEMORY;")
    if wal_autocheckpoint is not None:
        conn.execute(f"PRAGMA wal_autocheckpoint={wal_autocheckpoint};")
    return conn


def run_benchmark(
    wal_autocheckpoint: int | None = None,
    use_fair_writer_lock: bool = False,
) -> dict[str, Any]:
    """Run 8-thread x 200-cycle optimistic CAS benchmark and return metrics."""
    with tempfile.TemporaryDirectory() as tmp_dir:
        db_path = Path(tmp_dir) / "wal_cas.sqlite"
        init_conn = open_wal_conn(db_path, wal_autocheckpoint=wal_autocheckpoint)
        try:
            init_conn.execute(
                """
                CREATE TABLE commits (
                    commit_id TEXT PRIMARY KEY,
                    parent_id TEXT,
                    payload BLOB NOT NULL
                );
                """
            )
            init_conn.execute(
                """
                CREATE TABLE refs (
                    name TEXT PRIMARY KEY,
                    commit_id TEXT NOT NULL
                );
                """
            )
            init_conn.execute("INSERT INTO refs(name, commit_id) VALUES ('main', 'genesis');")
        finally:
            init_conn.close()

        barrier = threading.Barrier(THREADS)
        results_lock = threading.Lock()
        writer_lock = threading.Lock() if use_fair_writer_lock else None
        all_tx_latencies: list[float] = []
        all_db_exec_latencies: list[float] = []
        all_cycle_latencies: list[float] = []
        total_cas_wins = 0
        total_cas_retries = 0
        lock_errors = 0
        other_errors: list[str] = []

        # Deterministic 64 KB template per worker
        base_blob = (b"ctx-handoff-wal-cas-benchmark-0123456789abcdef" * 1500)[:PAYLOAD_SIZE_BYTES]

        def worker(tid: int) -> None:
            nonlocal total_cas_wins, total_cas_retries, lock_errors
            conn = open_wal_conn(db_path, wal_autocheckpoint=wal_autocheckpoint)
            local_tx: list[float] = []
            local_db_exec: list[float] = []
            local_cycles: list[float] = []
            local_wins = 0
            local_retries = 0
            local_lock_errs = 0
            try:
                barrier.wait(timeout=10.0)
                for cycle in range(CYCLES_PER_THREAD):
                    cycle_t0 = time.perf_counter()
                    attempt = 0
                    while True:
                        attempt += 1
                        row = conn.execute(
                            "SELECT commit_id FROM refs WHERE name = 'main';"
                        ).fetchone()
                        assert row is not None
                        observed_head = str(row[0])

                        header = f"{tid}:{cycle}:{attempt}:{observed_head}:".encode()
                        payload = (header + base_blob)[:PAYLOAD_SIZE_BYTES]
                        commit_id = hashlib.sha256(payload).hexdigest()

                        tx_t0 = time.perf_counter()
                        try:
                            if writer_lock is not None:
                                writer_lock.acquire()
                            try:
                                db_t0 = time.perf_counter()
                                conn.execute("BEGIN IMMEDIATE;")
                                if use_fair_writer_lock:
                                    # CAS gate first: fast-fail without writing 64 KB to WAL
                                    cur = conn.execute(
                                        "UPDATE refs SET commit_id = ? "
                                        "WHERE name = 'main' AND commit_id = ?;",
                                        (commit_id, observed_head),
                                    )
                                    won = cur.rowcount == 1
                                    if won:
                                        conn.execute(
                                            "INSERT INTO commits(commit_id, parent_id, payload) "
                                            "VALUES (?, ?, ?);",
                                            (commit_id, observed_head, payload),
                                        )
                                        conn.execute("COMMIT;")
                                    else:
                                        conn.execute("ROLLBACK;")
                                else:
                                    conn.execute(
                                        "INSERT INTO commits(commit_id, parent_id, payload) "
                                        "VALUES (?, ?, ?);",
                                        (commit_id, observed_head, payload),
                                    )
                                    cur = conn.execute(
                                        "UPDATE refs SET commit_id = ? "
                                        "WHERE name = 'main' AND commit_id = ?;",
                                        (commit_id, observed_head),
                                    )
                                    won = cur.rowcount == 1
                                    if won:
                                        conn.execute("COMMIT;")
                                    else:
                                        conn.execute("ROLLBACK;")
                                db_ms = (time.perf_counter() - db_t0) * 1000.0
                            finally:
                                if writer_lock is not None:
                                    writer_lock.release()
                            tx_ms = (time.perf_counter() - tx_t0) * 1000.0
                            local_tx.append(tx_ms)
                            local_db_exec.append(db_ms)
                            if won:
                                local_wins += 1
                                break
                            local_retries += 1
                        except sqlite3.OperationalError as exc:
                            local_lock_errs += 1
                            with contextlib.suppress(sqlite3.Error):
                                conn.execute("ROLLBACK;")
                            with results_lock:
                                other_errors.append(f"t{tid}: {exc}")
                            break
                    local_cycles.append((time.perf_counter() - cycle_t0) * 1000.0)
            finally:
                conn.close()

            with results_lock:
                all_tx_latencies.extend(local_tx)
                all_db_exec_latencies.extend(local_db_exec)
                all_cycle_latencies.extend(local_cycles)
                total_cas_wins += local_wins
                total_cas_retries += local_retries
                lock_errors += local_lock_errs

        threads = [threading.Thread(target=worker, args=(i,)) for i in range(THREADS)]
        t_wall0 = time.perf_counter()
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        wall_ms = (time.perf_counter() - t_wall0) * 1000.0

        verify_conn = open_wal_conn(db_path)
        try:
            if wal_autocheckpoint == 0:
                verify_conn.execute("PRAGMA wal_checkpoint(TRUNCATE);")
            integrity = str(verify_conn.execute("PRAGMA integrity_check;").fetchone()[0])
            commit_count = int(verify_conn.execute("SELECT COUNT(*) FROM commits;").fetchone()[0])
            head_row = verify_conn.execute(
                "SELECT commit_id FROM refs WHERE name = 'main';"
            ).fetchone()
            assert head_row is not None
            cur_id = str(head_row[0])
            chain_len = 0
            while cur_id != "genesis":
                parent_row = verify_conn.execute(
                    "SELECT parent_id FROM commits WHERE commit_id = ?;", (cur_id,)
                ).fetchone()
                assert parent_row is not None
                cur_id = str(parent_row[0])
                chain_len += 1
                if chain_len > THREADS * CYCLES_PER_THREAD + 5:
                    raise RuntimeError("Cycle detected in commit chain")
        finally:
            verify_conn.close()

        return {
            "wal_autocheckpoint": "default(1000)"
            if wal_autocheckpoint is None
            else wal_autocheckpoint,
            "fair_writer_lock": use_fair_writer_lock,
            "threads": THREADS,
            "cycles_per_thread": CYCLES_PER_THREAD,
            "payload_bytes": PAYLOAD_SIZE_BYTES,
            "total_cas_wins": total_cas_wins,
            "total_cas_retries": total_cas_retries,
            "commits_stored": commit_count,
            "main_chain_length": chain_len,
            "lock_errors": lock_errors,
            "errors": other_errors[:5],
            "integrity_check": integrity,
            "wall_ms": round(wall_ms, 2),
            "tx_latency_ms": summarize_latencies(all_tx_latencies),
            "db_exec_ms": summarize_latencies(all_db_exec_latencies),
            "cycle_latency_ms": summarize_latencies(all_cycle_latencies),
        }


def main() -> int:
    raw_default = run_benchmark(wal_autocheckpoint=None, use_fair_writer_lock=False)
    raw_no_autockpt = run_benchmark(wal_autocheckpoint=0, use_fair_writer_lock=False)
    fair_lock_wal = run_benchmark(wal_autocheckpoint=0, use_fair_writer_lock=True)

    variants = [raw_default, raw_no_autockpt, fair_lock_wal]
    all_correct = all(
        v["lock_errors"] == 0
        and v["total_cas_wins"] == THREADS * CYCLES_PER_THREAD
        and v["main_chain_length"] == THREADS * CYCLES_PER_THREAD
        and v["integrity_check"] == "ok"
        for v in variants
    )
    passed = (
        all_correct
        and fair_lock_wal["tx_latency_ms"]["p99"] <= 2.0
        and fair_lock_wal["total_cas_retries"] > 0
    )

    results: dict[str, Any] = {
        "spike": "S01_sqlite_wal_cas",
        "sqlite_version": sqlite3.sqlite_version,
        "python_version": sys.version.split()[0],
        "raw_default_wal": raw_default,
        "raw_no_autocheckpoint": raw_no_autockpt,
        "fair_writer_lock_wal": fair_lock_wal,
        "passed": passed,
    }
    print(json.dumps(results, indent=2))
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
