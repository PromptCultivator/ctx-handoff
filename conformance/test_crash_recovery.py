"""Deterministic subprocess CTX_CRASH_AT power-loss recovery suite (T5.1)."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from ctx_handoff import ContextBroker, MergeProposal, ScopePolicy, VirtualClock
from ctx_handoff.store import SQLiteWALStore

REPO_ROOT = Path(__file__).resolve().parent.parent


@pytest.mark.parametrize(
    "crash_tag",
    [
        "after_artifact_write:1",
        "after_commit_insert:1",
        "before_ref_cas:1",
    ],
)
def test_subprocess_crash_recovery_and_idempotent_replay(
    tmp_path: Path,
    crash_tag: str,
) -> None:
    """Crash subprocess with os._exit(137) at each WAL boundary and verify clean recovery."""
    db_path = tmp_path / f"{crash_tag.replace(':', '_')}.sqlite"
    store = SQLiteWALStore(db_path)
    clock = VirtualClock(auto_step_ns=1000)
    broker = ContextBroker(store=store, clock=clock)
    c1 = broker.init_main({"status": "open", "step": 1}, author_agent="intake")
    broker.fork_handoff("main", "worker/analyst", "analyst")
    store.close()

    large_payload = {"records": [{"id": i, "blob": "z" * 64} for i in range(700)]}
    assert len(json.dumps(large_payload).encode("utf-8")) >= 48 * 1024

    child_script = f"""
import json
from ctx_handoff import ContextBroker, MergeProposal
from ctx_handoff.store import SQLiteWALStore

store = SQLiteWALStore({str(db_path)!r})
broker = ContextBroker(store=store)
payload = {large_payload!r}
ptr = broker.offload_artifact("worker/analyst", payload, origin_path="$.evidence_ref")
receipt = broker.propose_merge(
    MergeProposal(
        source_branch="worker/analyst",
        base_commit={c1.commit_id!r},
        author_agent="analyst",
        updates={{"status": "resolved", "step": 2, "evidence_ref": ptr.model_dump(mode="json")}},
        idempotency_key="crash-req-991",
    )
)
raise RuntimeError(f"Expected crash at {crash_tag}, got {{receipt}}")
"""
    env = dict(os.environ)
    env["CTX_CRASH_AT"] = crash_tag
    proc = subprocess.run(
        [sys.executable, "-c", child_script],
        cwd=str(REPO_ROOT),
        env=env,
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 137, f"stderr={proc.stderr!r} stdout={proc.stdout!r}"

    # Parent reopens SQLiteWALStore and verifies clean pre-crash state
    recovered = SQLiteWALStore(db_path)
    try:
        assert recovered.integrity_check() == "ok"
        assert recovered.get_ref("main").commit_id == c1.commit_id
        assert recovered.get_receipt("crash-req-991") is None

        rec_broker = ContextBroker(store=recovered, clock=VirtualClock(start_ns=2_000_000_000))
        ptr = rec_broker.offload_artifact(
            "worker/analyst",
            large_payload,
            origin_path="$.evidence_ref",
        )
        proposal = MergeProposal(
            source_branch="worker/analyst",
            base_commit=c1.commit_id,
            author_agent="analyst",
            updates={"status": "resolved", "step": 2, "evidence_ref": ptr.model_dump(mode="json")},
            idempotency_key="crash-req-991",
        )
        r1 = rec_broker.propose_merge(proposal)
        assert r1.status == "MERGED"
        assert r1.replayed is False
        c2_id = r1.merged_commit_id
        assert c2_id is not None
        assert recovered.get_ref("main").commit_id == c2_id

        # 3rd replay returns cached MergeReceipt without creating a duplicate commit
        r2 = rec_broker.propose_merge(proposal)
        assert r2.status == "MERGED"
        assert r2.replayed is True
        assert r2.merged_commit_id == c2_id
        assert recovered.get_ref("main").commit_id == c2_id

        resolved = rec_broker.resolve_artifact(ptr.uri, ScopePolicy(allow_artifacts=True))
        assert json.loads(resolved.decode("utf-8")) == large_payload
        assert recovered.integrity_check() == "ok"
    finally:
        recovered.close()
