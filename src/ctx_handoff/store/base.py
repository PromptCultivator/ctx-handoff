"""Abstract ContextStore protocol and shared storage validation/DAG helpers."""

from __future__ import annotations

from collections import deque
from collections.abc import Callable
from dataclasses import dataclass
from typing import Protocol

from ctx_handoff.core.canonical import artifact_uri, compute_artifact_id, compute_commit_id
from ctx_handoff.core.errors import ArtifactIntegrityError, NonCanonicalPayloadError
from ctx_handoff.generated import (
    ArtifactPointer,
    BranchRef,
    Commit,
    MergeReceipt,
    ScratchEvent,
)


@dataclass(frozen=True, slots=True)
class ArtifactRecord:
    """Immutable artifact metadata pointer paired with verified raw bytes."""

    pointer: ArtifactPointer
    payload: bytes


def verify_commit_hash(commit: Commit) -> None:
    """Enforce INV-1 commit_id hash and sorted-parent invariants."""
    expected_id = compute_commit_id(commit.state_tree, commit.parents)
    if expected_id != commit.commit_id:
        raise NonCanonicalPayloadError(
            f"Commit ID mismatch: expected {expected_id}, got {commit.commit_id}",
            details={"expected": expected_id, "actual": commit.commit_id},
        )
    if list(commit.parents) != sorted(commit.parents):
        raise NonCanonicalPayloadError(
            "Commit parents must be sorted deterministically",
            details={"parents": list(commit.parents)},
        )


def verify_artifact_input(pointer: ArtifactPointer, payload: bytes) -> None:
    """Validate artifact SHA-256 digest, byte size, and URI before persistence."""
    actual_sha = compute_artifact_id(payload)
    if actual_sha != pointer.sha256:
        raise ArtifactIntegrityError(
            f"Artifact SHA-256 mismatch: expected {pointer.sha256}, got {actual_sha}"
        )
    if len(payload) != pointer.byte_size:
        raise ArtifactIntegrityError(
            f"Artifact byte_size mismatch: expected {pointer.byte_size}, got {len(payload)}"
        )
    expected_uri = artifact_uri(actual_sha)
    if pointer.uri != expected_uri:
        raise ArtifactIntegrityError(
            f"Artifact URI mismatch: expected {expected_uri}, got {pointer.uri}"
        )


def bfs_ancestors(
    start_id: str,
    get_parents: Callable[[str], list[str] | None],
) -> dict[str, int]:
    """Return mapping of reachable ancestor commit_id -> minimum BFS distance."""
    if get_parents(start_id) is None:
        return {}
    distances: dict[str, int] = {start_id: 0}
    queue: deque[str] = deque([start_id])
    while queue:
        cur_id = queue.popleft()
        cur_dist = distances[cur_id]
        parents = get_parents(cur_id)
        if parents is None:
            continue
        for parent_id in parents:
            if parent_id not in distances:
                distances[parent_id] = cur_dist + 1
                queue.append(parent_id)
    return distances


class ContextStore(Protocol):
    """Transactional MVCC storage protocol implemented by InMemoryStore and SQLiteWALStore."""

    def put_commit(self, commit: Commit) -> None:
        """Persist an immutable commit after verifying INV-1 content hash."""

    def get_commit(self, commit_id: str) -> Commit:
        """Load commit by SHA-256 commit_id or raise COMMIT_NOT_FOUND."""

    def has_commit(self, commit_id: str) -> bool:
        """Return True iff commit_id exists in the store."""

    def create_branch(self, ref: BranchRef) -> BranchRef:
        """Create a new branch ref atomically or raise CAS_CONFLICT if it already exists."""

    def get_ref(self, name: str) -> BranchRef:
        """Load branch pointer by name or raise BRANCH_NOT_FOUND."""

    def list_refs(self) -> list[BranchRef]:
        """List all branch pointers sorted deterministically by branch name."""

    def cas_ref(
        self,
        name: str,
        expected_commit_id: str,
        new_commit_id: str,
        updated_at_ns: int,
    ) -> bool:
        """Atomically advance branch ref from expected_commit_id to new_commit_id."""

    def put_artifact(self, pointer: ArtifactPointer, payload: bytes) -> ArtifactPointer:
        """Persist an immutable CAS artifact after verifying SHA-256 and byte length."""

    def get_artifact(self, sha256_hex: str) -> ArtifactRecord:
        """Load artifact bytes by SHA-256 and re-verify integrity."""

    def append_scratch(self, event: ScratchEvent) -> ScratchEvent:
        """Append a branch-local scratchpad event."""

    def list_scratch(self, branch: str) -> list[ScratchEvent]:
        """List scratchpad events strictly belonging to the named branch."""

    def is_ancestor(self, ancestor_id: str, descendant_id: str) -> bool:
        """Return True iff ancestor_id is reachable from descendant_id (including equality)."""

    def find_lca(self, commit_a: str, commit_b: str) -> str | None:
        """Return lowest common ancestor commit_id of commit_a and commit_b, or None."""

    def put_receipt(self, idempotency_key: str, receipt: MergeReceipt) -> None:
        """Persist a merge receipt keyed by idempotency_key."""

    def get_receipt(self, idempotency_key: str) -> MergeReceipt | None:
        """Retrieve a previously stored merge receipt by idempotency_key, if any."""

    def integrity_check(self) -> str:
        """Verify store integrity and return 'ok' when healthy."""

    def close(self) -> None:
        """Release underlying connections or resources."""
