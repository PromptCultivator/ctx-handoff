"""Thread-safe in-memory reference implementation of ContextStore."""

from __future__ import annotations

import copy
import threading

from ctx_handoff.core.canonical import compute_artifact_id, compute_commit_id
from ctx_handoff.core.errors import ArtifactIntegrityError, HandoffError, NonCanonicalPayloadError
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
    verify_commit_hash,
)


class InMemoryStore:
    """Thread-safe in-memory MVCC store backed by RLock and defensive deep copies."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._commits: dict[str, Commit] = {}
        self._refs: dict[str, BranchRef] = {}
        self._artifacts: dict[str, ArtifactRecord] = {}
        self._scratch: dict[str, list[ScratchEvent]] = {}
        self._receipts: dict[str, MergeReceipt] = {}

    def put_commit(self, commit: Commit) -> None:
        verify_commit_hash(commit)
        cloned = Commit.model_validate(copy.deepcopy(commit.model_dump(mode="python")))
        with self._lock:
            existing = self._commits.get(cloned.commit_id)
            if existing is not None:
                if existing.state_tree != cloned.state_tree or existing.parents != cloned.parents:
                    raise NonCanonicalPayloadError(
                        f"Conflicting content for commit_id {cloned.commit_id}"
                    )
                return
            self._commits[cloned.commit_id] = cloned

    def get_commit(self, commit_id: str) -> Commit:
        with self._lock:
            commit = self._commits.get(commit_id)
            if commit is None:
                raise HandoffError(
                    HandoffErrorCode.COMMIT_NOT_FOUND,
                    f"Commit {commit_id!r} not found",
                    details={"commit_id": commit_id},
                )
            return Commit.model_validate(copy.deepcopy(commit.model_dump(mode="python")))

    def has_commit(self, commit_id: str) -> bool:
        with self._lock:
            return commit_id in self._commits

    def create_branch(self, ref: BranchRef) -> BranchRef:
        with self._lock:
            if ref.name in self._refs:
                raise HandoffError(
                    HandoffErrorCode.CAS_CONFLICT,
                    f"Branch {ref.name!r} already exists",
                    details={"branch": ref.name},
                )
            self._refs[ref.name] = ref
            return ref

    def get_ref(self, name: str) -> BranchRef:
        with self._lock:
            ref = self._refs.get(name)
            if ref is None:
                raise HandoffError(
                    HandoffErrorCode.BRANCH_NOT_FOUND,
                    f"Branch {name!r} not found",
                    details={"branch": name},
                )
            return ref

    def list_refs(self) -> list[BranchRef]:
        with self._lock:
            return [self._refs[k] for k in sorted(self._refs)]

    def cas_ref(
        self,
        name: str,
        expected_commit_id: str,
        new_commit_id: str,
        updated_at_ns: int,
    ) -> bool:
        with self._lock:
            ref = self._refs.get(name)
            if ref is None or ref.commit_id != expected_commit_id:
                return False
            self._refs[name] = ref.model_copy(
                update={
                    "commit_id": new_commit_id,
                    "updated_at_ns": updated_at_ns,
                }
            )
            return True

    def put_artifact(self, pointer: ArtifactPointer, payload: bytes) -> ArtifactPointer:
        verify_artifact_input(pointer, payload)
        with self._lock:
            existing = self._artifacts.get(pointer.sha256)
            if existing is not None:
                if existing.payload != payload:
                    raise ArtifactIntegrityError(f"Conflicting bytes for artifact {pointer.sha256}")
                return existing.pointer
            record = ArtifactRecord(pointer=pointer, payload=bytes(payload))
            self._artifacts[pointer.sha256] = record
            return pointer

    def get_artifact(self, sha256_hex: str) -> ArtifactRecord:
        with self._lock:
            record = self._artifacts.get(sha256_hex)
        if record is None:
            raise ArtifactIntegrityError(
                f"Artifact {sha256_hex!r} not found",
                details={"sha256": sha256_hex},
            )
        actual = compute_artifact_id(record.payload)
        if actual != sha256_hex:
            raise ArtifactIntegrityError(
                f"Corrupted artifact {sha256_hex}: actual digest {actual}",
                details={"expected": sha256_hex, "actual": actual},
            )
        return ArtifactRecord(pointer=record.pointer, payload=bytes(record.payload))

    def append_scratch(self, event: ScratchEvent) -> ScratchEvent:
        cloned = ScratchEvent.model_validate(copy.deepcopy(event.model_dump(mode="python")))
        with self._lock:
            self._scratch.setdefault(cloned.branch, []).append(cloned)
            return cloned

    def list_scratch(self, branch: str) -> list[ScratchEvent]:
        with self._lock:
            events = self._scratch.get(branch, [])
            return [
                ScratchEvent.model_validate(copy.deepcopy(ev.model_dump(mode="python")))
                for ev in events
            ]

    def _parents_of(self, commit_id: str) -> list[str] | None:
        commit = self._commits.get(commit_id)
        return list(commit.parents) if commit is not None else None

    def is_ancestor(self, ancestor_id: str, descendant_id: str) -> bool:
        with self._lock:
            if ancestor_id not in self._commits or descendant_id not in self._commits:
                return False
            if ancestor_id == descendant_id:
                return True
            return ancestor_id in bfs_ancestors(descendant_id, self._parents_of)

    def find_lca(self, commit_a: str, commit_b: str) -> str | None:
        with self._lock:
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
        with self._lock:
            self._receipts[idempotency_key] = receipt

    def get_receipt(self, idempotency_key: str) -> MergeReceipt | None:
        with self._lock:
            return self._receipts.get(idempotency_key)

    def integrity_check(self) -> str:
        with self._lock:
            for cid, commit in self._commits.items():
                if compute_commit_id(commit.state_tree, commit.parents) != cid:
                    return f"commit_hash_mismatch:{cid}"
            for sha, rec in self._artifacts.items():
                if compute_artifact_id(rec.payload) != sha:
                    return f"artifact_hash_mismatch:{sha}"
        return "ok"

    def close(self) -> None:
        return None
