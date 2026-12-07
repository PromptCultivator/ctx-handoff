"""RFC 8785 (JCS) canonical JSON serialization and content-addressed SHA-256 helpers."""

from __future__ import annotations

import hashlib
import json
import math
import re
from collections.abc import Callable, Mapping, Sequence
from json.encoder import encode_basestring as _py_encode_basestring
from typing import Any

try:
    from _json import encode_basestring as _c_encode_basestring

    _ENCODE_STR: Callable[[str], str] = _c_encode_basestring
except ImportError:  # pragma: no cover
    _ENCODE_STR = _py_encode_basestring

from ctx_handoff.core.errors import ArtifactIntegrityError, NonCanonicalPayloadError

_ARTIFACT_URI_RE = re.compile(r"^artifact://sha256/([0-9a-f]{64})$")
_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")


def _format_jcs_float(val: float) -> str:
    """Format finite float according to RFC 8785 §3.2.2.3 / ECMAScript Number::toString."""
    if not math.isfinite(val):
        raise NonCanonicalPayloadError(
            f"Non-finite float is forbidden in canonical JSON: {val!r}",
            details={"value": repr(val)},
        )
    if val == 0.0:
        return "0"

    sign = "-" if val < 0.0 else ""
    abs_val = -val if val < 0.0 else val
    rep = repr(abs_val)

    if "e" in rep or "E" in rep:
        mantissa_str, exp_str = rep.lower().split("e")
        exp = int(exp_str)
    else:
        mantissa_str = rep
        exp = 0

    if "." in mantissa_str:
        int_part, frac_part = mantissa_str.split(".")
        raw_digits = int_part + frac_part
        exp += len(int_part) - 1
    else:
        raw_digits = mantissa_str
        exp += len(raw_digits) - 1

    stripped_leading = raw_digits.lstrip("0")
    leading_zeros = len(raw_digits) - len(stripped_leading)
    exp -= leading_zeros

    digits = stripped_leading.rstrip("0")
    k = len(digits)
    n = exp + 1

    if k <= n <= 21:
        body = digits + ("0" * (n - k))
    elif 0 < n <= 21:
        body = digits[:n] + "." + digits[n:]
    elif -6 < n <= 0:
        body = "0." + ("0" * (-n)) + digits
    else:
        exp_val = n - 1
        exp_sign = "+" if exp_val >= 0 else "-"
        mant = digits[0] if k == 1 else f"{digits[0]}.{digits[1:]}"
        body = f"{mant}e{exp_sign}{abs(exp_val)}"

    return sign + body


def _escape_jcs_string(value: str) -> str:
    """Escape string according to RFC 8785 §3.2.2.2 using C-accelerated encoder."""
    try:
        value.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise NonCanonicalPayloadError(
            "Lone surrogate code points are forbidden in canonical JSON",
            details={"reason": str(exc)},
        ) from exc
    return _ENCODE_STR(value)


def _can_use_c_json(obj: Any) -> bool:
    """Return True iff C json.dumps(sort_keys=True) is byte-identical to RFC 8785 for obj."""
    stack = [obj]
    pop = stack.pop
    append = stack.append
    while stack:
        cur = pop()
        t = type(cur)
        if t is dict:
            for k, v in cur.items():
                if type(k) is not str or not k.isascii():
                    return False
                vt = type(v)
                if vt is dict or vt is list:
                    append(v)
                elif vt is float or vt not in (str, int, bool, type(None)):
                    return False
        elif t is list:
            for item in cur:
                it = type(item)
                if it is dict or it is list:
                    append(item)
                elif it is float or it not in (str, int, bool, type(None)):
                    return False
        elif t is float or t not in (str, int, bool, type(None)):
            return False
    return True


def canonical_dumps(obj: Any) -> str:
    """Serialize a JSON-compatible Python value into RFC 8785 canonical JSON."""
    if obj is None:
        return "null"
    if isinstance(obj, bool):
        return "true" if obj else "false"
    if isinstance(obj, int):
        return str(obj)
    if isinstance(obj, float):
        return _format_jcs_float(obj)
    if isinstance(obj, str):
        return _escape_jcs_string(obj)
    if isinstance(obj, (dict, list)) and _can_use_c_json(obj):
        out = json.dumps(
            obj,
            sort_keys=True,
            ensure_ascii=False,
            separators=(",", ":"),
            allow_nan=False,
        )
        try:
            out.encode("utf-8")
        except UnicodeEncodeError as exc:
            raise NonCanonicalPayloadError(
                "Lone surrogate code points are forbidden in canonical JSON",
                details={"reason": str(exc)},
            ) from exc
        return out
    if isinstance(obj, (list, tuple)):
        return "[" + ",".join(canonical_dumps(item) for item in obj) + "]"
    if isinstance(obj, Mapping):
        for key in obj:
            if not isinstance(key, str):
                raise NonCanonicalPayloadError(
                    f"Canonical JSON object keys must be strings, got {type(key).__name__}",
                    details={"key_type": type(key).__name__},
                )
        # RFC 8785 §3.2.3: sort property names by UTF-16BE code units.
        sorted_items = sorted(obj.items(), key=lambda kv: kv[0].encode("utf-16-be"))
        encoded_pairs = (
            f"{_escape_jcs_string(key)}:{canonical_dumps(val)}" for key, val in sorted_items
        )
        return "{" + ",".join(encoded_pairs) + "}"
    raise NonCanonicalPayloadError(
        f"Unsupported type for RFC 8785 canonical JSON: {type(obj).__name__}",
        details={"type": type(obj).__name__},
    )


def canonical_bytes(obj: Any) -> bytes:
    """Serialize value into UTF-8 encoded RFC 8785 canonical JSON bytes."""
    return canonical_dumps(obj).encode("utf-8")


def canonical_sha256(obj: Any) -> str:
    """Compute SHA-256 hex digest of a value's RFC 8785 canonical JSON bytes."""
    return hashlib.sha256(canonical_bytes(obj)).hexdigest()


def compute_commit_id(state_tree: Mapping[str, Any], parents: Sequence[str]) -> str:
    """Compute content-addressed commit ID from state_tree and sorted parent commit IDs."""
    return canonical_sha256(
        {
            "parents": sorted(parents),
            "state_tree": dict(state_tree),
        }
    )


def compute_artifact_id(payload_bytes: bytes) -> str:
    """Compute lowercase SHA-256 hex digest for raw artifact bytes."""
    return hashlib.sha256(payload_bytes).hexdigest()


def artifact_uri(sha256_hex: str) -> str:
    """Build canonical artifact://sha256/<hex> URI from a validated 64-char hex digest."""
    if not _SHA256_HEX_RE.fullmatch(sha256_hex):
        raise ArtifactIntegrityError(
            f"Invalid artifact SHA-256 hex digest: {sha256_hex!r}",
            details={"sha256": sha256_hex},
        )
    return f"artifact://sha256/{sha256_hex}"


def parse_artifact_uri(uri: str) -> str:
    """Extract validated 64-char lowercase hex digest from an artifact://sha256/... URI."""
    match = _ARTIFACT_URI_RE.fullmatch(uri)
    if match is None:
        raise ArtifactIntegrityError(
            f"Invalid artifact URI format: {uri!r}",
            details={"uri": uri},
        )
    return match.group(1)


def _subtree_walk_and_hash(state_tree: Mapping[str, Any]) -> tuple[str, dict[str, str]]:
    hashes: dict[str, str] = {}

    def walk(node: Any, path: str) -> str:
        if isinstance(node, Mapping):
            for key in node:
                if not isinstance(key, str):
                    raise NonCanonicalPayloadError(
                        f"State tree keys must be strings, got {type(key).__name__}"
                    )
            parts: list[str] = []
            for key in sorted(node.keys(), key=lambda k: k.encode("utf-16-be")):
                child_canon = walk(node[key], f"{path}.{key}")
                parts.append(f"{_escape_jcs_string(key)}:{child_canon}")
            canon = "{" + ",".join(parts) + "}"
            hashes[path] = hashlib.sha256(canon.encode("utf-8")).hexdigest()
            return canon
        if isinstance(node, list) and _can_use_c_json(node):
            canon_list = json.dumps(
                node,
                sort_keys=True,
                ensure_ascii=False,
                separators=(",", ":"),
                allow_nan=False,
            )
            try:
                canon_list.encode("utf-8")
            except UnicodeEncodeError as exc:
                raise NonCanonicalPayloadError(
                    "Lone surrogate code points are forbidden in canonical JSON",
                    details={"reason": str(exc)},
                ) from exc
            return canon_list
        if isinstance(node, (list, tuple)):
            return "[" + ",".join(walk(item, path) for item in node) + "]"
        return canonical_dumps(node)

    root_canon = walk(state_tree, "$")
    return root_canon, hashes


def compute_subtree_hashes(state_tree: Mapping[str, Any]) -> dict[str, str]:
    """Compute canonical SHA-256 hashes for every dict subtree keyed by JSONPath."""
    _, hashes = _subtree_walk_and_hash(state_tree)
    return hashes


def compute_commit_id_and_subtree_hashes(
    state_tree: Mapping[str, Any],
    parents: Sequence[str],
) -> tuple[str, dict[str, str]]:
    """Compute commit_id and subtree_hashes in a single canonical tree pass."""
    root_canon, hashes = _subtree_walk_and_hash(state_tree)
    parents_canon = canonical_dumps(sorted(parents))
    preimage = f'{{"parents":{parents_canon},"state_tree":{root_canon}}}'
    commit_id = hashlib.sha256(preimage.encode("utf-8")).hexdigest()
    return commit_id, hashes
