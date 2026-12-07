"""Unit tests for VirtualClock and InMemoryStore (T3.1)."""

from __future__ import annotations

import threading
from typing import Any

import pytest

from ctx_handoff.core import (
    ArtifactIntegrityError,
    HandoffError,
    NonCanonicalPayloadError,
    VirtualClock,
    artifact_uri,
    compute_artifact_id,
    compute_commit_id,
)
from ctx_handoff.generated import (
    ArtifactPointer,
    BranchRef,
    Commit,
    HandoffErrorCode,
    ScratchEvent,
)
from ctx_handoff.store import InMemoryStore


def _make_commit(
    state: dict[str, Any],
    parents: list[str],
    clock: VirtualClock,
    branch: str = "main",
) -> Commit:
    sorted_parents = sorted(parents)
    cid = compute_commit_id(state, sorted_parents)
    return Commit(
        commit_id=cid,
        parents=sorted_parents,
        state_tree=state,
        author_agent="tester",
        source_branch=branch,
        timestamp_ns=clock.tick(),
    )


def test_virtual_clock_deterministic() -> None:
    """VirtualClock advances deterministically and rejects negative deltas."""
    clk = VirtualClock(start_ns=1000, step_ns=50)
    assert clk.now_ns() == 1000
    assert clk.tick() == 1050
    assert clk.advance(250) == 1300
    assert clk.now_ns() == 1300

    auto_clk = VirtualClock(start_ns=10, step_ns=5, auto_step_ns=5)
    assert auto_clk.now_ns() == 10
    assert auto_clk.now_ns() == 15

    with pytest.raises(ValueError):
        clk.advance(-1)


def test_commit_immutability_and_hash_verification() -> None:
    """Commits verify INV-1 digest and isolate external dict mutations."""
    store = InMemoryStore()
    clk = VirtualClock()
    raw = {"nested": {"a": 1}}
    c1 = _make_commit(raw, [], clk)
    store.put_commit(c1)

    # External mutation after put_commit must not corrupt stored commit
    raw["nested"]["a"] = 999
    loaded = store.get_commit(c1.commit_id)
    assert loaded.state_tree == {"nested": {"a": 1}}

    # Tampered commit_id must raise NON_CANONICAL_PAYLOAD
    bad = Commit(
        commit_id="0" * 64,
        parents=[],
        state_tree={"x": 1},
        author_agent="a",
        source_branch="main",
        timestamp_ns=1,
    )
    with pytest.raises(NonCanonicalPayloadError):
        store.put_commit(bad)


def test_dag_lineage_is_ancestor_and_lca() -> None:
    """Verify DAG ancestry and lowest common ancestor across diamond merges."""
    store = InMemoryStore()
    clk = VirtualClock()
    c1 = _make_commit({"step": 1}, [], clk)
    c2 = _make_commit({"step": 2}, [c1.commit_id], clk)
    c3 = _make_commit({"step": 3}, [c1.commit_id], clk)
    c4 = _make_commit({"step": 4}, [c2.commit_id, c3.commit_id], clk)

    for c in (c1, c2, c3, c4):
        store.put_commit(c)

    assert store.is_ancestor(c1.commit_id, c1.commit_id)
    assert store.is_ancestor(c1.commit_id, c4.commit_id)
    assert not store.is_ancestor(c4.commit_id, c1.commit_id)
    assert not store.is_ancestor(c2.commit_id, c3.commit_id)
    assert store.find_lca(c2.commit_id, c3.commit_id) == c1.commit_id
    assert store.find_lca(c2.commit_id, c4.commit_id) == c2.commit_id


def test_branch_cas_atomicity_under_threads() -> None:
    """Only one concurrent CAS winner advances a branch from a shared expected commit."""
    store = InMemoryStore()
    clk = VirtualClock()
    c1 = _make_commit({"v": 1}, [], clk)
    c2 = _make_commit({"v": 2}, [c1.commit_id], clk)
    c3 = _make_commit({"v": 3}, [c1.commit_id], clk)
    for c in (c1, c2, c3):
        store.put_commit(c)

    store.create_branch(
        BranchRef(name="main", commit_id=c1.commit_id, created_at_ns=1, updated_at_ns=1)
    )
    with pytest.raises(HandoffError) as exc_info:
        store.create_branch(
            BranchRef(name="main", commit_id=c1.commit_id, created_at_ns=1, updated_at_ns=1)
        )
    assert exc_info.value.code == HandoffErrorCode.CAS_CONFLICT

    wins: list[bool] = []
    lock = threading.Lock()
    barrier = threading.Barrier(2)

    def racer(target_cid: str) -> None:
        barrier.wait(timeout=5.0)
        ok = store.cas_ref("main", c1.commit_id, target_cid, clk.tick())
        with lock:
            wins.append(ok)

    t1 = threading.Thread(target=racer, args=(c2.commit_id,))
    t2 = threading.Thread(target=racer, args=(c3.commit_id,))
    t1.start()
    t2.start()
    t1.join()
    t2.join()

    assert sorted(wins) == [False, True]
    assert store.get_ref("main").commit_id in {c2.commit_id, c3.commit_id}


def test_artifact_and_scratch_isolation() -> None:
    """Artifacts verify integrity and scratch events stay isolated per branch."""
    store = InMemoryStore()
    payload = b'{"rows":[1,2,3]}'
    sha = compute_artifact_id(payload)
    ptr = ArtifactPointer(uri=artifact_uri(sha), sha256=sha, byte_size=len(payload))
    store.put_artifact(ptr, payload)
    rec = store.get_artifact(sha)
    assert rec.payload == payload

    with pytest.raises(ArtifactIntegrityError):
        store.put_artifact(ptr, b"tampered")
    with pytest.raises(ArtifactIntegrityError):
        store.get_artifact("f" * 64)

    store.append_scratch(
        ScratchEvent(
            event_id="e1",
            branch="worker/a",
            turn_index=0,
            agent_id="a",
            kind="thought",
            payload={"secret": "x"},
            timestamp_ns=10,
        )
    )
    store.append_scratch(
        ScratchEvent(
            event_id="e2",
            branch="worker/b",
            turn_index=0,
            agent_id="b",
            kind="thought",
            payload={"secret": "y"},
            timestamp_ns=11,
        )
    )
    assert [e.event_id for e in store.list_scratch("worker/a")] == ["e1"]
    assert store.list_scratch("main") == []
    assert store.integrity_check() == "ok"
