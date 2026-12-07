"""Persistent SQLite WAL implementation of ContextStore with crash-injection hooks."""

from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
from pathlib import Path

from ctx_handoff.core.canonical import canonical_dumps, compute_artifact_id
from ctx_handoff.core.errors import ArtifactIntegrityError, HandoffError, NonCanonicalPayloadError
from ctx_handoff.core.faults import maybe_crash
from ctx_handoff.generated import (
    ArtifactPointer,
    BranchRef,
    Commit,
    HandoffErrorCode,
    MergeReceipt,
    ScratchEvent,
)
from ctx_handoff.store.base import (
    ArtifactRecord,
    bfs_ancestors,
    verify_artifact_input,
)

_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS commits (
    commit_id TEXT PRIMARY KEY,
    parents_json TEXT NOT NULL,
    state_json TEXT NOT NULL,
    subtree_hashes_json TEXT NOT NULL,
    author_agent TEXT NOT NULL,
    source_branch TEXT NOT NULL,
    base_commit TEXT,
    timestamp_ns INTEGER NOT NULL,
    reason TEXT NOT NULL,
    idempotency_key TEXT
);

CREATE TABLE IF NOT EXISTS refs (
    name TEXT PRIMARY KEY,
    commit_id TEXT NOT NULL,
    parent_branch TEXT,
    base_commit TEXT,
    owner_agent TEXT NOT NULL,
    handoff_depth INTEGER NOT NULL,
    delegation_chain_json TEXT NOT NULL,
    created_at_ns INTEGER NOT NULL,
    updated_at_ns INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS artifacts (
    sha256 TEXT PRIMARY KEY,
    uri TEXT NOT NULL,
    byte_size INTEGER NOT NULL,
    media_type TEXT NOT NULL,
    schema_hint TEXT NOT NULL,
    preview TEXT NOT NULL,
    origin_path TEXT NOT NULL,
    created_by TEXT NOT NULL,
    payload BLOB NOT NULL
);

CREATE TABLE IF NOT EXISTS scratch_events (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id TEXT NOT NULL UNIQUE,
    branch TEXT NOT NULL,
    turn_index INTEGER NOT NULL,
    agent_id TEXT NOT NULL,
    kind TEXT NOT NULL,
    status TEXT NOT NULL,
    tool_name TEXT,
    payload_json TEXT NOT NULL,
    timestamp_ns INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_scratch_branch_seq ON scratch_events(branch, seq);

CREATE TABLE IF NOT EXISTS idempotency_receipts (
    idempotency_key TEXT PRIMARY KEY,
    receipt_json TEXT NOT NULL
);
"""


class SQLiteWALStore:
    """SQLite WAL-mode MVCC store calibrated from S01 empirical findings."""

    def __init__(self, db_path: str | Path) -> None:
        self._db_path = Path(db_path)
        self._db_path.parent.mkdir(parents=True, exist_ok=True)
        self._local = threading.local()
        self._write_lock = threading.RLock()
        self._conns_lock = threading.Lock()
        self._all_conns: list[sqlite3.Connection] = []
        self._closed = False
        self._init_schema()

    def _open_conn(self) -> sqlite3.Connection:
        conn = sqlite3.connect(
            str(self._db_path),
            timeout=5.0,
            isolation_level=None,
            check_same_thread=False,
        )
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        conn.execute("PRAGMA busy_timeout=5000;")
        conn.execute("PRAGMA temp_store=MEMORY;")
        conn.execute("PRAGMA wal_autocheckpoint=0;")
        return conn

    def _conn(self) -> sqlite3.Connection:
        if self._closed:
            raise RuntimeError("SQLiteWALStore is closed")
        conn: sqlite3.Connection | None = getattr(self._local, "conn", None)
        if conn is None:
            conn = self._open_conn()
            self._local.conn = conn
            with self._conns_lock:
                self._all_conns.append(conn)
        return conn

    def _init_schema(self) -> None:
        with self._write_lock:
            conn = self._conn()
            conn.execute("BEGIN IMMEDIATE;")
            try:
                for stmt in _SCHEMA_SQL.strip().split(";"):
                    s = stmt.strip()
                    if s:
                        conn.execute(s + ";")
                conn.execute("COMMIT;")
            except BaseException:
                conn.execute("ROLLBACK;")
                raise

    def put_commit(self, commit: Commit) -> None:
        if list(commit.parents) != sorted(commit.parents):
            raise NonCanonicalPayloadError(
                "Commit parents must be sorted deterministically",
                details={"parents": list(commit.parents)},
            )
        parents_json = canonical_dumps(list(commit.parents))
        state_json = canonical_dumps(commit.state_tree)
        expected_id = hashlib.sha256(
            f'{{"parents":{parents_json},"state_tree":{state_json}}}'.encode()
        ).hexdigest()
        if expected_id != commit.commit_id:
            raise NonCanonicalPayloadError(
                f"Commit ID mismatch: expected {expected_id}, got {commit.commit_id}",
                details={"expected": expected_id, "actual": commit.commit_id},
            )
        subtree_json = canonical_dumps(commit.subtree_hashes)

        with self._write_lock:
            conn = self._conn()
            conn.execute("BEGIN IMMEDIATE;")
            try:
                existing = conn.execute(
                    "SELECT parents_json, state_json FROM commits WHERE commit_id = ?;",
                    (commit.commit_id,),
                ).fetchone()
                if existing is not None:
                    if existing[0] != parents_json or existing[1] != state_json:
                        raise NonCanonicalPayloadError(
                            f"Conflicting content for commit_id {commit.commit_id}"
                        )
                    conn.execute("COMMIT;")
                    return

                conn.execute(
                    """
                    INSERT INTO commits(
                        commit_id, parents_json, state_json, subtree_hashes_json,
                        author_agent, source_branch, base_commit, timestamp_ns,
                        reason, idempotency_key
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
                    """,
                    (
                        commit.commit_id,
                        parents_json,
                        state_json,
                        subtree_json,
                        commit.author_agent,
                        commit.source_branch,
                        commit.base_commit,
                        commit.timestamp_ns,
                        commit.reason,
                        commit.idempotency_key,
                    ),
                )
                conn.execute("COMMIT;")
            except BaseException:
                conn.execute("ROLLBACK;")
                raise
        maybe_crash("after_commit_insert")

    def get_commit(self, commit_id: str) -> Commit:
        row = (
            self._conn()
            .execute(
                """
            SELECT commit_id, parents_json, state_json, subtree_hashes_json,
                   author_agent, source_branch, base_commit, timestamp_ns,
                   reason, idempotency_key
            FROM commits WHERE commit_id = ?;
            """,
                (commit_id,),
            )
            .fetchone()
        )
        if row is None:
            raise HandoffError(
                HandoffErrorCode.COMMIT_NOT_FOUND,
                f"Commit {commit_id!r} not found",
                details={"commit_id": commit_id},
            )
        return Commit(
            commit_id=str(row[0]),
            parents=json.loads(str(row[1])),
            state_tree=json.loads(str(row[2])),
            subtree_hashes=json.loads(str(row[3])),
            author_agent=str(row[4]),
            source_branch=str(row[5]),
            base_commit=None if row[6] is None else str(row[6]),
            timestamp_ns=int(row[7]),
            reason=str(row[8]),
            idempotency_key=None if row[9] is None else str(row[9]),
        )

    def has_commit(self, commit_id: str) -> bool:
        row = (
            self._conn()
            .execute("SELECT 1 FROM commits WHERE commit_id = ?;", (commit_id,))
            .fetchone()
        )
        return row is not None

    def create_branch(self, ref: BranchRef) -> BranchRef:
        chain_json = canonical_dumps(list(ref.delegation_chain))
        with self._write_lock:
            conn = self._conn()
            conn.execute("BEGIN IMMEDIATE;")
            try:
                existing = conn.execute(
                    "SELECT 1 FROM refs WHERE name = ?;", (ref.name,)
                ).fetchone()
                if existing is not None:
                    raise HandoffError(
                        HandoffErrorCode.CAS_CONFLICT,
                        f"Branch {ref.name!r} already exists",
                        details={"branch": ref.name},
                    )
                conn.execute(
                    """
                    INSERT INTO refs(
                        name, commit_id, parent_branch, base_commit, owner_agent,
                        handoff_depth, delegation_chain_json, created_at_ns, updated_at_ns
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?);
                    """,
                    (
                        ref.name,
                        ref.commit_id,
                        ref.parent_branch,
                        ref.base_commit,
                        ref.owner_agent,
                        ref.handoff_depth,
                        chain_json,
                        ref.created_at_ns,
                        ref.updated_at_ns,
                    ),
                )
                conn.execute("COMMIT;")
                return ref
            except BaseException:
                conn.execute("ROLLBACK;")
                raise

    @staticmethod
    def _row_to_ref(row: tuple[object, ...]) -> BranchRef:
        return BranchRef(
            name=str(row[0]),
            commit_id=str(row[1]),
            parent_branch=None if row[2] is None else str(row[2]),
            base_commit=None if row[3] is None else str(row[3]),
            owner_agent=str(row[4]),
            handoff_depth=int(str(row[5])),
            delegation_chain=json.loads(str(row[6])),
            created_at_ns=int(str(row[7])),
            updated_at_ns=int(str(row[8])),
        )

    def get_ref(self, name: str) -> BranchRef:
        row = (
            self._conn()
            .execute(
                """
            SELECT name, commit_id, parent_branch, base_commit, owner_agent,
                   handoff_depth, delegation_chain_json, created_at_ns, updated_at_ns
            FROM refs WHERE name = ?;
            """,
                (name,),
            )
            .fetchone()
        )
        if row is None:
            raise HandoffError(
                HandoffErrorCode.BRANCH_NOT_FOUND,
                f"Branch {name!r} not found",
                details={"branch": name},
            )
        return self._row_to_ref(row)

    def list_refs(self) -> list[BranchRef]:
        rows = (
            self._conn()
            .execute(
                """
            SELECT name, commit_id, parent_branch, base_commit, owner_agent,
                   handoff_depth, delegation_chain_json, created_at_ns, updated_at_ns
            FROM refs ORDER BY name ASC;
            """
            )
            .fetchall()
        )
        return [self._row_to_ref(r) for r in rows]

    def cas_ref(
        self,
        name: str,
        expected_commit_id: str,
        new_commit_id: str,
        updated_at_ns: int,
    ) -> bool:
        maybe_crash("before_ref_cas")
        with self._write_lock:
            conn = self._conn()
            conn.execute("BEGIN IMMEDIATE;")
            try:
                cur = conn.execute(
                    """
                    UPDATE refs
                    SET commit_id = ?, updated_at_ns = ?
                    WHERE name = ? AND commit_id = ?;
                    """,
                    (new_commit_id, updated_at_ns, name, expected_commit_id),
                )
                won = cur.rowcount == 1
                if won:
                    conn.execute("COMMIT;")
                else:
                    conn.execute("ROLLBACK;")
                return won
            except BaseException:
                conn.execute("ROLLBACK;")
                raise

    def put_artifact(self, pointer: ArtifactPointer, payload: bytes) -> ArtifactPointer:
        verify_artifact_input(pointer, payload)
        with self._write_lock:
            conn = self._conn()
            conn.execute("BEGIN IMMEDIATE;")
            try:
                existing = conn.execute(
                    """
                    SELECT uri, sha256, byte_size, media_type, schema_hint,
                           preview, origin_path, created_by, payload
                    FROM artifacts WHERE sha256 = ?;
                    """,
                    (pointer.sha256,),
                ).fetchone()
                if existing is not None:
                    if bytes(existing[8]) != payload:
                        raise ArtifactIntegrityError(
                            f"Conflicting bytes for artifact {pointer.sha256}"
                        )
                    conn.execute("COMMIT;")
                    return ArtifactPointer(
                        uri=str(existing[0]),
                        sha256=str(existing[1]),
                        byte_size=int(existing[2]),
                        media_type=str(existing[3]),
                        schema_hint=str(existing[4]),
                        preview=str(existing[5]),
                        origin_path=str(existing[6]),
                        created_by=str(existing[7]),
                    )

                conn.execute(
                    """
                    INSERT INTO artifacts(
                        sha256, uri, byte_size, media_type, schema_hint,
                        preview, origin_path, created_by, payload
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?);
                    """,
                    (
                        pointer.sha256,
                        pointer.uri,
                        pointer.byte_size,
                        pointer.media_type,
                        pointer.schema_hint,
                        pointer.preview,
                        pointer.origin_path,
                        pointer.created_by,
                        sqlite3.Binary(payload),
                    ),
                )
                conn.execute("COMMIT;")
            except BaseException:
                conn.execute("ROLLBACK;")
                raise
        maybe_crash("after_artifact_write")
        return pointer

    def get_artifact(self, sha256_hex: str) -> ArtifactRecord:
        row = (
            self._conn()
            .execute(
                """
            SELECT uri, sha256, byte_size, media_type, schema_hint,
                   preview, origin_path, created_by, payload
            FROM artifacts WHERE sha256 = ?;
            """,
                (sha256_hex,),
            )
            .fetchone()
        )
        if row is None:
            raise ArtifactIntegrityError(
                f"Artifact {sha256_hex!r} not found",
                details={"sha256": sha256_hex},
            )
        payload = bytes(row[8])
        actual_sha = compute_artifact_id(payload)
        if actual_sha != sha256_hex:
            raise ArtifactIntegrityError(
                f"Corrupted artifact {sha256_hex}: actual digest {actual_sha}",
                details={"expected": sha256_hex, "actual": actual_sha},
            )
        pointer = ArtifactPointer(
            uri=str(row[0]),
            sha256=str(row[1]),
            byte_size=int(row[2]),
            media_type=str(row[3]),
            schema_hint=str(row[4]),
            preview=str(row[5]),
            origin_path=str(row[6]),
            created_by=str(row[7]),
        )
        return ArtifactRecord(pointer=pointer, payload=payload)

    def append_scratch(self, event: ScratchEvent) -> ScratchEvent:
        payload_json = canonical_dumps(event.payload)
        with self._write_lock:
            conn = self._conn()
            conn.execute("BEGIN IMMEDIATE;")
            try:
                conn.execute(
                    """
                    INSERT INTO scratch_events(
                        event_id, branch, turn_index, agent_id, kind,
                        status, tool_name, payload_json, timestamp_ns
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?);
                    """,
                    (
                        event.event_id,
                        event.branch,
                        event.turn_index,
                        event.agent_id,
                        event.kind,
                        event.status,
                        event.tool_name,
                        payload_json,
                        event.timestamp_ns,
                    ),
                )
                conn.execute("COMMIT;")
                return event
            except BaseException:
                conn.execute("ROLLBACK;")
                raise

    def list_scratch(self, branch: str) -> list[ScratchEvent]:
        rows = (
            self._conn()
            .execute(
                """
            SELECT event_id, branch, turn_index, agent_id, kind,
                   status, tool_name, payload_json, timestamp_ns
            FROM scratch_events
            WHERE branch = ?
            ORDER BY seq ASC;
            """,
                (branch,),
            )
            .fetchall()
        )
        return [
            ScratchEvent(
                event_id=str(row[0]),
                branch=str(row[1]),
                turn_index=int(row[2]),
                agent_id=str(row[3]),
                kind=row[4],
                status=row[5],
                tool_name=None if row[6] is None else str(row[6]),
                payload=json.loads(str(row[7])),
                timestamp_ns=int(row[8]),
            )
            for row in rows
        ]

    def _parents_of(self, commit_id: str) -> list[str] | None:
        row = (
            self._conn()
            .execute("SELECT parents_json FROM commits WHERE commit_id = ?;", (commit_id,))
            .fetchone()
        )
        if row is None:
            return None
        parents: list[str] = json.loads(str(row[0]))
        return parents

    def is_ancestor(self, ancestor_id: str, descendant_id: str) -> bool:
        if not self.has_commit(ancestor_id) or not self.has_commit(descendant_id):
            return False
        if ancestor_id == descendant_id:
            return True
        return ancestor_id in bfs_ancestors(descendant_id, self._parents_of)

    def find_lca(self, commit_a: str, commit_b: str) -> str | None:
        dist_a = bfs_ancestors(commit_a, self._parents_of)
        dist_b = bfs_ancestors(commit_b, self._parents_of)
        common = set(dist_a.keys()) & set(dist_b.keys())
        if not common:
            return None
        return min(
            common,
            key=lambda cid: (dist_a[cid] + dist_b[cid], max(dist_a[cid], dist_b[cid]), cid),
        )

    def put_receipt(self, idempotency_key: str, receipt: MergeReceipt) -> None:
        receipt_json = canonical_dumps(receipt.model_dump(mode="json"))
        with self._write_lock:
            conn = self._conn()
            conn.execute("BEGIN IMMEDIATE;")
            try:
                conn.execute(
                    """
                    INSERT OR REPLACE INTO idempotency_receipts(idempotency_key, receipt_json)
                    VALUES (?, ?);
                    """,
                    (idempotency_key, receipt_json),
                )
                conn.execute("COMMIT;")
            except BaseException:
                conn.execute("ROLLBACK;")
                raise

    def get_receipt(self, idempotency_key: str) -> MergeReceipt | None:
        row = (
            self._conn()
            .execute(
                "SELECT receipt_json FROM idempotency_receipts WHERE idempotency_key = ?;",
                (idempotency_key,),
            )
            .fetchone()
        )
        if row is None:
            return None
        return MergeReceipt.model_validate(json.loads(str(row[0])))

    def checkpoint(self, mode: str = "PASSIVE") -> None:
        """Run explicit WAL checkpoint off the critical write path."""
        if mode not in {"PASSIVE", "FULL", "RESTART", "TRUNCATE"}:
            raise ValueError(f"Unsupported checkpoint mode: {mode}")
        with self._write_lock:
            self._conn().execute(f"PRAGMA wal_checkpoint({mode});")

    def integrity_check(self) -> str:
        row = self._conn().execute("PRAGMA integrity_check;").fetchone()
        return "error" if row is None else str(row[0])

    def close(self) -> None:
        with self._conns_lock:
            self._closed = True
            for conn in self._all_conns:
                conn.close()
            self._all_conns.clear()
            self._local = threading.local()
