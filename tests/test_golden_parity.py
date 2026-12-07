"""Cross-runtime golden vector parity tests (Python vs independent Node.js stdlib)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from ctx_handoff.core import (
    ArtifactIntegrityError,
    NonCanonicalPayloadError,
    artifact_uri,
    canonical_dumps,
    canonical_sha256,
    compute_artifact_id,
    compute_commit_id,
    compute_subtree_hashes,
    parse_artifact_uri,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
VECTORS_PATH = REPO_ROOT / "golden" / "vectors.json"


def _load_vectors() -> dict[str, Any]:
    data: dict[str, Any] = json.loads(VECTORS_PATH.read_text(encoding="utf-8"))
    return data


def test_golden_vector_counts() -> None:
    """Verify golden/vectors.json contains all 50 expected cross-runtime vectors."""
    data = _load_vectors()
    assert data["counts"] == {
        "canonical": 25,
        "commit_id": 10,
        "artifact": 5,
        "three_way_merge": 10,
        "total": 50,
    }


def test_canonical_json_matches_node_golden_vectors() -> None:
    """Every canonical vector matches Node.js RFC 8785 serialization and SHA-256 byte-for-byte."""
    data = _load_vectors()
    for vec in data["canonical"]:
        parsed = json.loads(vec["input_raw_json"])
        py_canon = canonical_dumps(parsed)
        py_sha = canonical_sha256(parsed)
        assert py_canon == vec["expected_canonical"], f"{vec['id']}: {vec['description']}"
        assert py_sha == vec["expected_sha256"], f"{vec['id']}: {vec['description']}"

    # Key permutation pair C17 and C18 must produce identical SHA-256
    c17 = next(v for v in data["canonical"] if v["id"] == "C17")
    c18 = next(v for v in data["canonical"] if v["id"] == "C18")
    assert c17["expected_sha256"] == c18["expected_sha256"]


def test_non_canonical_payloads_rejected() -> None:
    """Reject non-finite floats, non-str dict keys, and unsupported objects."""
    for bad in (float("nan"), float("inf"), float("-inf")):
        with pytest.raises(NonCanonicalPayloadError):
            canonical_dumps({"bad": bad})

    with pytest.raises(NonCanonicalPayloadError):
        canonical_dumps({1: "non-string-key"})

    with pytest.raises(NonCanonicalPayloadError):
        canonical_dumps(object())


def test_commit_id_matches_node_golden_vectors() -> None:
    """Commit IDs match Node.js vectors and remain invariant under parent-order shuffling."""
    data = _load_vectors()
    for vec in data["commit_id"]:
        py_commit_id = compute_commit_id(vec["state_tree"], vec["parents"])
        assert py_commit_id == vec["expected_commit_id"], f"{vec['id']}: {vec['description']}"

    k03 = next(v for v in data["commit_id"] if v["id"] == "K03")
    k04 = next(v for v in data["commit_id"] if v["id"] == "K04")
    assert k03["expected_commit_id"] == k04["expected_commit_id"]


def test_artifact_digest_and_uri_matches_node_golden_vectors() -> None:
    """Artifact SHA-256, byte sizes, and artifact:// URIs match Node.js vectors."""
    data = _load_vectors()
    for vec in data["artifact"]:
        raw = vec["payload_utf8"].encode("utf-8")
        digest = compute_artifact_id(raw)
        uri = artifact_uri(digest)
        assert len(raw) == vec["expected_byte_size"]
        assert digest == vec["expected_sha256"]
        assert uri == vec["expected_uri"]
        assert parse_artifact_uri(uri) == digest

    for bad_uri in ("artifact://md5/" + "a" * 64, "artifact://sha256/xyz", "https://example.com"):
        with pytest.raises(ArtifactIntegrityError):
            parse_artifact_uri(bad_uri)


def test_three_way_merge_fixture_digests_and_subtree_hashes() -> None:
    """Merge fixture expected outputs canonicalize identically across Python and Node.js."""
    data = _load_vectors()
    for vec in data["three_way_merge"]:
        merged = vec["expected_merged"]
        assert canonical_sha256(merged) == vec["expected_merged_sha256"], vec["id"]
        sub_hashes = compute_subtree_hashes(merged)
        assert sub_hashes["$"] == vec["expected_merged_sha256"]
