"""Parameterized ContextStore contract tests + SQLite WAL race and corruption tests (T3.2)."""

from __future__ import annotations

import sqlite3
import threading
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from ctx_handoff.core import (
    ArtifactIntegrityError,
    VirtualClock,
    artifact_uri,
    compute_artifact_id,
    compute_commit_id,
)
from ctx_handoff.generated import (
    ArtifactPointer,
    BranchRef,
    Commit,
    MergeReceipt,
    ScratchEvent,
)
from ctx_handoff.store import ContextStore, InMemoryStore, SQLiteWALStore


@pytest.fixture(params=["memory", "sqlite"])
def store(request: pytest.FixtureRequest, tmp_path: Path) -> Iterator[ContextStore]:
    backend = str(request.param)
    s: ContextStore = (
        InMemoryStore() if backend == "memory" else SQLiteWALStore(tmp_path / "store.sqlite")
    )
    try:
        yield s
    finally:
        s.close()


def _commit(state: dict[str, Any], parents: list[str], clock: VirtualClock) -> Commit:
    sp = sorted(parents)
    return Commit(
        commit_id=compute_commit_id(state, sp),
        parents=sp,
        state_tree=state,
        author_agent="tester",
        source_branch="main",
        timestamp_ns=clock.tick(),
    )


def test_store_contract_roundtrip(store: ContextStore) -> None:
    """InMemoryStore and SQLiteWALStore satisfy identical CRUD, DAG, CAS, and receipt contracts."""
    clk = VirtualClock()
    c1 = _commit({"step": 1}, [], clk)
    c2 = _commit({"step": 2}, [c1.commit_id], clk)
    c3 = _commit({"step": 3}, [c1.commit_id], clk)
    c4 = _commit({"step": 4}, [c2.commit_id, c3.commit_id], clk)
    for c in (c1, c2, c3, c4):
        store.put_commit(c)

    assert store.has_commit(c4.commit_id)
    assert store.get_commit(c4.commit_id).state_tree == {"step": 4}
    assert store.is_ancestor(c1.commit_id, c4.commit_id)
    assert store.find_lca(c2.commit_id, c3.commit_id) == c1.commit_id

    ref = BranchRef(
        name="main",
        commit_id=c1.commit_id,
        created_at_ns=clk.tick(),
        updated_at_ns=clk.now_ns(),
    )
    store.create_branch(ref)
    assert store.cas_ref("main", c1.commit_id, c2.commit_id, clk.tick()) is True
    assert store.cas_ref("main", c1.commit_id, c3.commit_id, clk.tick()) is False
    assert store.get_ref("main").commit_id == c2.commit_id

    payload = b"hello-artifact"
    sha = compute_artifact_id(payload)
    ptr = ArtifactPointer(uri=artifact_uri(sha), sha256=sha, byte_size=len(payload))
    store.put_artifact(ptr, payload)
    assert store.get_artifact(sha).payload == payload

    ev = ScratchEvent(
        event_id="ev-1",
        branch="worker/a",
        turn_index=0,
        agent_id="a",
        kind="thought",
        payload={"msg": "hidden"},
        timestamp_ns=clk.tick(),
    )
    store.append_scratch(ev)
    assert len(store.list_scratch("worker/a")) == 1
    assert store.list_scratch("main") == []

    receipt = MergeReceipt(
        status="MERGED",
        target_branch="main",
        source_branch="worker/a",
        base_commit=c1.commit_id,
        merged_commit_id=c4.commit_id,
        parents=c4.parents,
        idempotency_key="req-1",
    )
    store.put_receipt("req-1", receipt)
    loaded_rec = store.get_receipt("req-1")
    assert loaded_rec is not None and loaded_rec.merged_commit_id == c4.commit_id
    assert store.integrity_check() == "ok"


def test_sqlite_8_thread_cas_race(tmp_path: Path) -> None:
    """8 worker threads racing on SQLiteWALStore CAS achieve 0 lock errors and exact lineage."""
    db_path = tmp_path / "race.sqlite"
    store = SQLiteWALStore(db_path)
    clk = VirtualClock()
    try:
        genesis = _commit({"n": 0}, [], clk)
        store.put_commit(genesis)
        store.create_branch(
            BranchRef(
                name="main",
                commit_id=genesis.commit_id,
                created_at_ns=clk.tick(),
                updated_at_ns=clk.now_ns(),
            )
        )

        errors: list[str] = []
        err_lock = threading.Lock()
        barrier = threading.Barrier(8)

        def worker(tid: int) -> None:
            try:
                barrier.wait(timeout=10.0)
                for step in range(25):
                    while True:
                        head = store.get_ref("main").commit_id
                        c = _commit({"tid": tid, "step": step}, [head], clk)
                        store.put_commit(c)
                        if store.cas_ref("main", head, c.commit_id, clk.tick()):
                            break
            except Exception as exc:  # pragma: no cover - test failure diagnostic
                with err_lock:
                    errors.append(f"t{tid}: {exc!r}")

        threads = [threading.Thread(target=worker, args=(i,)) for i in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        assert errors == []
        store.checkpoint("TRUNCATE")
        assert store.integrity_check() == "ok"

        cur = store.get_ref("main").commit_id
        chain = 0
        while cur != genesis.commit_id:
            commit = store.get_commit(cur)
            cur = commit.parents[0]
            chain += 1
        assert chain == 200
    finally:
        store.close()


def test_sqlite_persistence_and_bitflip_detection(tmp_path: Path) -> None:
    """Reopening SQLiteWALStore preserves state and detects bit-flipped artifact bytes."""
    db_path = tmp_path / "persist.sqlite"
    clk = VirtualClock()
    store1 = SQLiteWALStore(db_path)
    payload = b'{"secret_count": 42}'
    sha = compute_artifact_id(payload)
    c1 = _commit({"ready": True}, [], clk)
    store1.put_commit(c1)
    store1.create_branch(
        BranchRef(name="main", commit_id=c1.commit_id, created_at_ns=1, updated_at_ns=1)
    )
    store1.put_artifact(
        ArtifactPointer(uri=artifact_uri(sha), sha256=sha, byte_size=len(payload)),
        payload,
    )
    store1.checkpoint("TRUNCATE")
    store1.close()

    store2 = SQLiteWALStore(db_path)
    try:
        assert store2.get_ref("main").commit_id == c1.commit_id
        assert store2.get_artifact(sha).payload == payload
    finally:
        store2.close()

    # Corrupt artifact payload bytes directly in SQLite and verify ArtifactIntegrityError
    raw_conn = sqlite3.connect(str(db_path))
    try:
        raw_conn.execute(
            "UPDATE artifacts SET payload = ? WHERE sha256 = ?;",
            (sqlite3.Binary(b'{"secret_count": 99}'), sha),
        )
        raw_conn.commit()
    finally:
        raw_conn.close()

    store3 = SQLiteWALStore(db_path)
    try:
        with pytest.raises(ArtifactIntegrityError):
            store3.get_artifact(sha)
    finally:
        store3.close()
