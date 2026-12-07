"""Spike S02: RFC 8785 (JCS) Canonical JSON & Node.js Cross-Runtime Parity."""

from __future__ import annotations

import hashlib
import json
import math
import random
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

NODE_CANONICAL_SCRIPT = r"""
const fs = require('fs');
const crypto = require('crypto');

function jcs(val) {
  if (val === null) return 'null';
  if (typeof val === 'boolean') return val ? 'true' : 'false';
  if (typeof val === 'number') {
    if (!Number.isFinite(val)) {
      throw new Error('Non-finite number');
    }
    return Object.is(val, -0) ? '0' : JSON.stringify(val);
  }
  if (typeof val === 'string') return JSON.stringify(val);
  if (Array.isArray(val)) {
    return '[' + val.map(jcs).join(',') + ']';
  }
  if (typeof val === 'object') {
    // JS string `<` compares UTF-16 code units, matching RFC 8785 §3.2.3
    const keys = Object.keys(val).sort();
    const parts = [];
    for (const k of keys) {
      parts.push(JSON.stringify(k) + ':' + jcs(val[k]));
    }
    return '{' + parts.join(',') + '}';
  }
  throw new Error('Unsupported type');
}

const inputPath = process.argv[2];
const items = JSON.parse(fs.readFileSync(inputPath, 'utf8'));
const out = items.map((item) => {
  const s = jcs(item);
  const sha = crypto.createHash('sha256').update(s, 'utf8').digest('hex');
  return { canonical: s, sha256: sha };
});

// Explicit -0.0 and NFC/NFD sanity probe inside Node
const negZeroCanonical = jcs(-0.0);
const negZeroSha = crypto.createHash('sha256').update(negZeroCanonical, 'utf8').digest('hex');
process.stdout.write(JSON.stringify({
  node_version: process.version,
  neg_zero_canonical: negZeroCanonical,
  neg_zero_sha256: negZeroSha,
  results: out,
}));
"""


def _format_jcs_float(val: float) -> str:
    """Format finite float according to RFC 8785 §3.2.2.3 / ECMAScript Number::toString."""
    if not math.isfinite(val):
        raise ValueError(f"Non-finite float not permitted in RFC 8785: {val!r}")
    if val == 0.0:
        return "0"

    sign = "-" if val < 0 else ""
    abs_val = -val if val < 0 else val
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
        # Adjust decimal exponent relative to normalized `d.ddd * 10^e`
        exp += len(int_part) - 1
    else:
        raw_digits = mantissa_str
        exp += len(raw_digits) - 1

    # Strip leading zeros and adjust exponent if value < 1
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


def _escape_jcs_string(s: str) -> str:
    """Escape string according to RFC 8785 §3.2.2.2 (minimal escaping, raw UTF-8)."""
    out: list[str] = ['"']
    for ch in s:
        code = ord(ch)
        if ch == '"':
            out.append('\\"')
        elif ch == "\\":
            out.append("\\\\")
        elif ch == "\b":
            out.append("\\b")
        elif ch == "\f":
            out.append("\\f")
        elif ch == "\n":
            out.append("\\n")
        elif ch == "\r":
            out.append("\\r")
        elif ch == "\t":
            out.append("\\t")
        elif code < 0x20:
            out.append(f"\\u{code:04x}")
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def canonical_dumps(obj: Any) -> str:
    """Serialize Python JSON-compatible tree into RFC 8785 canonical JSON."""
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
    if isinstance(obj, list):
        return "[" + ",".join(canonical_dumps(item) for item in obj) + "]"
    if isinstance(obj, dict):
        for k in obj:
            if not isinstance(k, str):
                raise TypeError(f"Dict keys must be str, got {type(k).__name__}")
        sorted_items = sorted(obj.items(), key=lambda kv: kv[0].encode("utf-16-be"))
        return (
            "{"
            + ",".join(f"{_escape_jcs_string(k)}:{canonical_dumps(v)}" for k, v in sorted_items)
            + "}"
        )
    raise TypeError(f"Unsupported type for canonical JSON: {type(obj).__name__}")


def canonical_sha256(obj: Any) -> str:
    """Compute SHA-256 hex digest of RFC 8785 canonical JSON UTF-8 bytes."""
    return hashlib.sha256(canonical_dumps(obj).encode("utf-8")).hexdigest()


def build_adversarial_corpus(count: int = 1000) -> list[Any]:
    """Generate deterministic adversarial JSON trees covering edge floats, Unicode, and ordering."""
    rng = random.Random(42)
    edge_floats: list[float] = [
        0.0,
        -0.0,
        1.0,
        -1.0,
        1e-7,
        1e-6,
        1e-5,
        1e20,
        1e21,
        1e-20,
        3.141592653589793,
        0.1 + 0.2,
        1.7976931348623157e308,
        5e-324,
        -1.2345678901234567e-12,
        9007199254740992.0,
    ]
    edge_strings: list[str] = [
        "",
        "plain_ascii",
        "caf\u00e9",  # NFC
        "cafe\u0301",  # NFD
        "\u4e2d\u6587\u65e5\u672c\u8a9e\ud55c\uad6d\uc5b4",
        "\U0001f600\U0001f680\u2603",
        "\ue000\uffff",
        'quote"slash\\tab\tnewline\ncr\rbs\bff\fctrl\x00\x1f',
        "a/b/c",
    ]
    # Keys specifically testing UTF-16BE vs Unicode code point order (BMP U+E000..U+FFFF vs U+1F600)
    utf16_keys: list[str] = [
        "alpha",
        "beta",
        "\U0001f600",
        "\ue000",
        "\uffff",
        "caf\u00e9",
        "cafe\u0301",
        "10",
        "2",
        "",
        'k"1',
        "k\\1",
    ]

    def gen_val(depth: int) -> Any:
        choice = rng.randrange(5) if depth >= 4 else rng.randrange(7)
        if choice == 0:
            return None
        if choice == 1:
            return rng.choice([True, False])
        if choice == 2:
            return rng.randint(-(2**50), 2**50)
        if choice == 3:
            if rng.random() < 0.5:
                return rng.choice(edge_floats)
            return rng.uniform(-1e12, 1e12) * (10.0 ** rng.randint(-15, 15))
        if choice == 4:
            return rng.choice(edge_strings)
        if choice == 5:
            return [gen_val(depth + 1) for _ in range(rng.randint(0, 5))]
        n_keys = rng.randint(0, 6)
        keys = rng.sample(utf16_keys, k=n_keys)
        rng.shuffle(keys)
        return {k: gen_val(depth + 1) for k in keys}

    corpus: list[Any] = [
        # Mandatory edge-case trees first
        {
            "\uffff": 1,
            "\U0001f600": 2,
            "\ue000": 3,
            "nfc": "caf\u00e9",
            "nfd": "cafe\u0301",
            "floats": edge_floats,
        },
        {"nested": [{"a": 1.0, "b": -0.0, "c": 1e-7, "d": 1e21}]},
    ]
    while len(corpus) < count:
        corpus.append(gen_val(0))
    return corpus


def main() -> int:
    corpus = build_adversarial_corpus(1000)

    # 1. Verify NaN / Infinity rejection
    non_finite_rejected = 0
    for bad in (float("nan"), float("inf"), float("-inf")):
        try:
            canonical_dumps({"bad": bad})
        except ValueError:
            non_finite_rejected += 1

    # 2. Verify dict insertion-order invariance and NFC vs NFD distinction
    d1 = {"z": 1, "a": {"y": 2, "x": 3}, "\uffff": 4, "\U0001f600": 5}
    d2 = {"\U0001f600": 5, "a": {"x": 3, "y": 2}, "\uffff": 4, "z": 1}
    order_invariant = canonical_sha256(d1) == canonical_sha256(d2)
    nfc_nfd_distinct = canonical_sha256({"s": "caf\u00e9"}) != canonical_sha256({"s": "cafe\u0301"})
    neg_zero_py = canonical_dumps(-0.0)

    # 3. Cross-runtime Node.js parity across all 1,000 trees
    # Note: JSON.stringify(-0.0) emits "0", so replace -0.0 in serialized JSON payload
    # while checking -0.0 separately in both runtimes.
    with tempfile.TemporaryDirectory() as tmp_dir:
        tmp = Path(tmp_dir)
        corpus_path = tmp / "corpus.json"
        js_path = tmp / "canonical.cjs"
        corpus_path.write_text(json.dumps(corpus, ensure_ascii=False), encoding="utf-8")
        js_path.write_text(NODE_CANONICAL_SCRIPT, encoding="utf-8")

        proc = subprocess.run(
            ["node", str(js_path), str(corpus_path)],
            check=True,
            capture_output=True,
            text=True,
        )
        node_out = json.loads(proc.stdout)

    mismatches: list[dict[str, Any]] = []
    node_results = node_out["results"]
    for idx, (tree, node_item) in enumerate(zip(corpus, node_results, strict=True)):
        py_canon = canonical_dumps(tree)
        py_sha = hashlib.sha256(py_canon.encode("utf-8")).hexdigest()
        if py_canon != node_item["canonical"] or py_sha != node_item["sha256"]:
            mismatches.append(
                {
                    "index": idx,
                    "py_canonical": py_canon[:200],
                    "node_canonical": node_item["canonical"][:200],
                }
            )

    neg_zero_parity = (
        neg_zero_py == node_out["neg_zero_canonical"] == "0"
        and hashlib.sha256(neg_zero_py.encode("utf-8")).hexdigest() == node_out["neg_zero_sha256"]
    )

    passed = (
        len(mismatches) == 0
        and non_finite_rejected == 3
        and order_invariant
        and nfc_nfd_distinct
        and neg_zero_parity
    )

    summary = {
        "spike": "S02_canonical_json",
        "python_version": sys.version.split()[0],
        "node_version": node_out["node_version"],
        "trees_tested": len(corpus),
        "byte_and_sha256_matches": len(corpus) - len(mismatches),
        "mismatches": mismatches[:5],
        "non_finite_rejected": non_finite_rejected,
        "order_invariant": order_invariant,
        "nfc_nfd_distinct": nfc_nfd_distinct,
        "neg_zero_parity": neg_zero_parity,
        "passed": passed,
    }
    print(json.dumps(summary, indent=2))
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
