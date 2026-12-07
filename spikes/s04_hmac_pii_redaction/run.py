"""Spike S04: Nested PII Redaction & Referential HMAC Tokenization."""

from __future__ import annotations

import gc
import hashlib
import hmac
import json
import re
import statistics
import time
from typing import Any

SECRET_KEY = b"ctx-handoff-spike-s04-hmac-key-2026"

# Naive combined regex (kept to quantify backtracking overhead vs guarded scanner)
NAIVE_PII_PATTERN = re.compile(
    r"(?P<BEARER>Bearer\s+[A-Za-z0-9._\-]{16,})"
    r"|(?P<EMAIL>[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,})"
    r"|(?P<SSN>\b\d{3}-\d{2}-\d{4}\b)"
    r"|(?P<PAN>\b(?:\d[ \-]?){12,18}\d\b)"
)

# Guarded specialized patterns: avoid email prefix backtracking and 1-2 digit PAN restarts
EMAIL_RE = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}", re.ASCII)
BEARER_RE = re.compile(r"Bearer\s+[A-Za-z0-9._\-]{16,}", re.ASCII)
HAS_3DIGITS = re.compile(r"\d{3}", re.ASCII)
DIGIT_PII_RE = re.compile(
    r"(?P<SSN>\b\d{3}-\d{2}-\d{4}\b)"
    r"|(?P<PAN>\b\d{3,4}(?:[ \-]?\d{2,4}){2,4}\d{1,4}\b)",
    re.ASCII,
)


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
        "p50": round(statistics.median(s), 4),
        "p95": round(percentile(s, 95.0), 4),
        "p99": round(percentile(s, 99.0), 4),
        "max": round(s[-1], 4),
    }


def luhn_valid(digits: str) -> bool:
    """Validate payment card primary account number via Luhn mod-10 checksum."""
    n = len(digits)
    if n < 13 or n > 19:
        return False
    total = 0
    parity = n & 1
    for i, ch in enumerate(digits):
        d = ord(ch) - 48
        if (i & 1) == parity:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return (total % 10) == 0


class HmacPiiRedactor:
    """High-speed recursive path-trie + guarded regex + HMAC pseudonymizer."""

    def __init__(
        self,
        key: bytes,
        exact_path_types: dict[tuple[str, ...], str],
        descendant_field_types: dict[str, str],
        use_naive_regex: bool = False,
    ) -> None:
        self._key = key
        self._trie: dict[str, Any] = {}
        for path, ptype in exact_path_types.items():
            node = self._trie
            for seg in path[:-1]:
                node = node.setdefault(seg, {})
            node[path[-1]] = ptype
        self._descendant_field_types = descendant_field_types
        self._use_naive_regex = use_naive_regex
        self._cache: dict[tuple[str, str], str] = {}
        self.redactions_count = 0

    def token(self, pii_type: str, raw_val: str) -> str:
        """Return deterministic <PII:TYPE:8hex> pseudonym with memoization."""
        cache_key = (pii_type, raw_val)
        cached = self._cache.get(cache_key)
        if cached is not None:
            return cached
        digest = hmac.new(self._key, f"{pii_type}:{raw_val}".encode(), hashlib.sha256).hexdigest()[
            :8
        ]
        tok = f"<PII:{pii_type}:{digest}>"
        self._cache[cache_key] = tok
        return tok

    def _replace_email(self, m: re.Match[str]) -> str:
        self.redactions_count += 1
        return self.token("EMAIL", m.group(0).lower())

    def _replace_bearer(self, m: re.Match[str]) -> str:
        self.redactions_count += 1
        return "Bearer " + self.token("TOKEN", m.group(0).split(None, 1)[1])

    def _replace_digit_pii(self, m: re.Match[str]) -> str:
        val = m.group(0)
        if m.lastgroup == "SSN":
            self.redactions_count += 1
            return self.token("SSN", val)
        digits = "".join(ch for ch in val if "0" <= ch <= "9")
        if not luhn_valid(digits):
            return val
        self.redactions_count += 1
        return self.token("PAN", digits)

    def _replace_naive(self, m: re.Match[str]) -> str:
        kind = m.lastgroup
        val = m.group(0)
        if kind == "PAN":
            digits = "".join(ch for ch in val if "0" <= ch <= "9")
            if not luhn_valid(digits):
                return val
            self.redactions_count += 1
            return self.token("PAN", digits)
        if kind == "BEARER":
            self.redactions_count += 1
            return "Bearer " + self.token("TOKEN", val.split(None, 1)[1])
        if kind == "EMAIL":
            self.redactions_count += 1
            return self.token("EMAIL", val.lower())
        if kind == "SSN":
            self.redactions_count += 1
            return self.token("SSN", val)
        return val

    def _scrub_email_windowed(self, text: str) -> str:
        """Scan +/-64..+128 char windows around '@' to prevent backtracking across long logs."""
        out: list[str] = []
        pos = 0
        n = len(text)
        while True:
            at = text.find("@", pos)
            if at == -1:
                out.append(text[pos:])
                break
            w_start = max(pos, at - 64)
            w_end = min(n, at + 128)
            out.append(text[pos:w_start])
            out.append(EMAIL_RE.sub(self._replace_email, text[w_start:w_end]))
            pos = w_end
        return "".join(out)

    def _scrub_string(self, text: str) -> str:
        if len(text) < 6:
            return text
        if self._use_naive_regex:
            return NAIVE_PII_PATTERN.sub(self._replace_naive, text)
        if "@" in text:
            text = self._scrub_email_windowed(text)
        if "Bearer " in text:
            text = BEARER_RE.sub(self._replace_bearer, text)
        if len(text) >= 11 and HAS_3DIGITS.search(text) is not None:
            text = DIGIT_PII_RE.sub(self._replace_digit_pii, text)
        return text

    def _redact_node(self, obj: Any, trie_node: dict[str, Any] | None) -> Any:
        if isinstance(obj, dict):
            out: dict[str, Any] = {}
            desc = self._descendant_field_types
            for k, v in obj.items():
                rule_entry = trie_node.get(k) if trie_node is not None else None
                rule_type: str | None = rule_entry if isinstance(rule_entry, str) else desc.get(k)
                if rule_type is not None and not isinstance(v, (dict, list)):
                    raw_s = str(v)
                    if rule_type == "PAN":
                        raw_s = "".join(ch for ch in raw_s if "0" <= ch <= "9")
                    self.redactions_count += 1
                    out[k] = self.token(rule_type, raw_s)
                elif isinstance(v, str):
                    out[k] = self._scrub_string(v)
                elif isinstance(v, (dict, list)):
                    child_trie = rule_entry if isinstance(rule_entry, dict) else None
                    out[k] = self._redact_node(v, child_trie)
                else:
                    out[k] = v
            return out
        if isinstance(obj, list):
            out_list: list[Any] = []
            append = out_list.append
            for item in obj:
                if isinstance(item, str):
                    append(self._scrub_string(item))
                elif isinstance(item, (dict, list)):
                    append(self._redact_node(item, None))
                else:
                    append(item)
            return out_list
        if isinstance(obj, str):
            return self._scrub_string(obj)
        return obj

    def redact(self, obj: Any) -> Any:
        """Recursively redact dicts, lists, and strings."""
        return self._redact_node(obj, self._trie)


def build_redactor(use_naive_regex: bool = False) -> HmacPiiRedactor:
    return HmacPiiRedactor(
        key=SECRET_KEY,
        exact_path_types={("customer", "ssn"): "SSN"},
        descendant_field_types={"credit_card": "PAN", "card_pan": "PAN"},
        use_naive_regex=use_naive_regex,
    )


def verify_accuracy_and_joinability() -> dict[str, Any]:
    """Run adversarial smuggling and cross-turn joinability assertions."""
    turn1 = {
        "customer": {"id": "cust-42", "ssn": "123-45-6789"},
        "orders": [
            {"order_id": "1000000000000001", "status": "ok"},
            {"order_id": "1000000000000002", "status": "ok"},
            {"billing_notes": "Customer SSN 123-45-6789 called from alice@example.com"},
        ],
        "tool_error": "ValueError: card 4532-0151-1283-0366 declined during capture",
        "debug_headers": {
            "Authorization": "Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.payload.sig"
        },
        "nested": {"credit_card": "4532015112830366"},
    }
    turn2 = {
        "audit_ref": "followup for 123-45-6789",
        "customer": {"ssn": "123-45-6789"},
    }

    redactor = build_redactor()
    out1 = redactor.redact(turn1)
    out2 = redactor.redact(turn2)

    serialized1 = json.dumps(out1)
    serialized2 = json.dumps(out2)

    forbidden = [
        "123-45-6789",
        "alice@example.com",
        "4532-0151-1283-0366",
        "4532015112830366",
        "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9",
    ]
    leaks = [secret for secret in forbidden if secret in serialized1 or secret in serialized2]
    decoy_preserved = out1["orders"][0]["order_id"] == "1000000000000001"

    tok_path = out1["customer"]["ssn"]
    tok_turn2 = out2["customer"]["ssn"]
    joinable = (
        tok_path.startswith("<PII:SSN:")
        and tok_path == tok_turn2
        and tok_path in out1["orders"][2]["billing_notes"]
        and tok_path in out2["audit_ref"]
    )

    return {
        "false_negatives": len(leaks),
        "leaks": leaks,
        "non_luhn_decoy_preserved": decoy_preserved,
        "joinability_preserved": joinable,
        "sample_ssn_token": tok_path,
    }


def build_payload(num_events: int) -> dict[str, Any]:
    """Construct nested JSON payload with structured fields + periodic PII tool logs."""
    records: list[dict[str, Any]] = []
    for i in range(num_events):
        item: dict[str, Any] = {
            "id": f"evt_{i:05d}",
            "region": "us-east-1",
            "status": "settled",
            "amount": 1250 + i,
            "summary": "Standard ledger reconciliation item without sensitive fields.",
        }
        if i % 25 == 0:
            item["notes"] = (
                f"Escalated by user{i}@corp.example after retry; "
                "ref SSN 123-45-6789 and card 4532-0151-1283-0366"
            )
            item["debug"] = {"Authorization": "Bearer tok_live_abcdefghijklmnop123456"}
        records.append(item)

    return {
        "customer": {"id": "cust-900", "ssn": "123-45-6789"},
        "events": records,
    }


def benchmark(payload: dict[str, Any], iterations: int, use_naive: bool = False) -> dict[str, Any]:
    """Run warm benchmark iterations and return byte size + latency summary."""
    gc.collect()
    for _ in range(5):
        _ = build_redactor(use_naive_regex=use_naive).redact(payload)
    gc.collect()
    latencies: list[float] = []
    for _ in range(iterations):
        r = build_redactor(use_naive_regex=use_naive)
        t0 = time.perf_counter()
        _ = r.redact(payload)
        latencies.append((time.perf_counter() - t0) * 1000.0)
    return {
        "payload_bytes": len(json.dumps(payload).encode("utf-8")),
        "iterations": iterations,
        **summarize_latencies(latencies),
    }


def main() -> int:
    accuracy = verify_accuracy_and_joinability()
    payload_64kb = build_payload(390)
    payload_256kb = build_payload(1620)

    naive_256kb = benchmark(payload_256kb, iterations=8, use_naive=True)
    opt_64kb = benchmark(payload_64kb, iterations=60, use_naive=False)
    opt_256kb = benchmark(payload_256kb, iterations=60, use_naive=False)

    passed = (
        accuracy["false_negatives"] == 0
        and accuracy["non_luhn_decoy_preserved"]
        and accuracy["joinability_preserved"]
        and opt_64kb["p99"] < 1.0
        and opt_256kb["p99"] < 2.5
    )

    summary = {
        "spike": "S04_hmac_pii_redaction",
        "accuracy": accuracy,
        "naive_combined_regex_256kb_ms": naive_256kb,
        "optimized_64kb_ms": opt_64kb,
        "optimized_256kb_ms": opt_256kb,
        "passed": passed,
    }
    print(json.dumps(summary, indent=2))
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
