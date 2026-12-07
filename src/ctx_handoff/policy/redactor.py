"""Nested PII redactor and deterministic HMAC-SHA256 pseudonymizer."""

from __future__ import annotations

import hashlib
import hmac
import json
import re
from typing import Any, Literal

from ctx_handoff.generated import RedactionRule, ScopePolicy

EMAIL_RE = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}", re.ASCII)
BEARER_RE = re.compile(r"Bearer\s+[A-Za-z0-9._\-]{16,}", re.ASCII)
HAS_3DIGITS = re.compile(r"\d{3}", re.ASCII)
DIGIT_PII_RE = re.compile(
    r"(?P<SSN>\b\d{3}-\d{2}-\d{4}\b)"
    r"|(?P<PAN>\b\d{3,4}(?:[ \-]?\d{2,4}){2,4}\d{1,4}\b)",
    re.ASCII,
)

ActionKind = Literal["mask", "tokenize_hmac", "drop"]
REDACTED_DROP = object()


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


def parse_rule_path(raw_path: str) -> tuple[bool, tuple[str, ...]]:
    """Parse JSONPath-like rule string into (is_descendant, tuple_of_segments)."""
    p = raw_path.strip()
    if p.startswith("$.."):
        rest = p[3:]
        segs = tuple(s for s in rest.split(".") if s)
        return True, segs
    if p.startswith("$."):
        p = p[2:]
    elif p == "$":
        return False, ()
    segs = tuple(s for s in p.split(".") if s)
    return False, segs


def infer_pii_type(leaf_key: str) -> str:
    """Infer normalized PII category label from a field name."""
    lower = leaf_key.lower()
    if "ssn" in lower:
        return "SSN"
    if "card" in lower or "pan" in lower:
        return "PAN"
    if "email" in lower:
        return "EMAIL"
    if "token" in lower or "auth" in lower or "secret" in lower:
        return "TOKEN"
    return leaf_key.upper() or "GENERIC"


class PiiRedactor:
    """Recursive field-rule + JSON-string + regex + HMAC-SHA256 PII scrubber."""

    def __init__(self, policy: ScopePolicy, hmac_key: bytes) -> None:
        self._key = hmac_key
        self._enable_regex = policy.enable_regex_pii_scan
        self._exact_trie: dict[str, Any] = {}
        self._descendant_rules: dict[str, RedactionRule] = {}
        self._cache: dict[tuple[str, str], str] = {}
        self.redactions_count = 0

        for path_str in policy.mask_paths:
            self._register_rule(RedactionRule(path=path_str, action="mask", pii_type="GENERIC"))
        for path_str in policy.tokenize_pii:
            _, segs = parse_rule_path(path_str)
            leaf = segs[-1] if segs else "GENERIC"
            self._register_rule(
                RedactionRule(
                    path=path_str,
                    action="tokenize_hmac",
                    pii_type=infer_pii_type(leaf),
                )
            )
        for rule in policy.redaction_rules:
            self._register_rule(rule)

    def _register_rule(self, rule: RedactionRule) -> None:
        is_desc, segs = parse_rule_path(rule.path)
        if not segs:
            return
        if is_desc and len(segs) == 1:
            self._descendant_rules[segs[0]] = rule
            return
        node = self._exact_trie
        for seg in segs[:-1]:
            existing = node.get(seg)
            if not isinstance(existing, dict):
                existing = {}
                node[seg] = existing
            node = existing
        node[segs[-1]] = rule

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

    def _apply_rule(self, rule: RedactionRule, value: Any) -> Any:
        self.redactions_count += 1
        if rule.action == "mask":
            return rule.mask_replacement
        if rule.action == "tokenize_hmac":
            raw_s = str(value)
            if rule.pii_type == "PAN":
                raw_s = "".join(ch for ch in raw_s if "0" <= ch <= "9")
            elif rule.pii_type == "EMAIL":
                raw_s = raw_s.lower()
            return self.token(rule.pii_type, raw_s)
        return None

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

    def _scrub_email_windowed(self, text: str) -> str:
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
        if len(text) < 2:
            return text
        stripped = text.lstrip()
        if stripped.startswith(("{", "[")):
            try:
                parsed = json.loads(stripped)
            except json.JSONDecodeError:
                parsed = None
            if isinstance(parsed, (dict, list)):
                before = self.redactions_count
                redacted_inner = self._redact_node(parsed, None)
                if self.redactions_count != before:
                    return json.dumps(redacted_inner, ensure_ascii=False, separators=(",", ":"))
                return text

        if not self._enable_regex or len(text) < 6:
            return text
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
            desc = self._descendant_rules
            for k, v in obj.items():
                rule_entry = trie_node.get(k) if trie_node is not None else None
                rule = rule_entry if isinstance(rule_entry, RedactionRule) else desc.get(k)
                if rule is not None and not isinstance(v, (dict, list)):
                    if rule.action == "drop":
                        self.redactions_count += 1
                        continue
                    out[k] = self._apply_rule(rule, v)
                elif rule is not None and rule.action == "drop":
                    self.redactions_count += 1
                    continue
                elif rule is not None and rule.action == "mask":
                    out[k] = self._apply_rule(rule, v)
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
            for item in obj:
                if isinstance(item, str):
                    out_list.append(self._scrub_string(item))
                elif isinstance(item, (dict, list)):
                    # Preserve trie context through arrays of dicts when rules target array paths
                    out_list.append(self._redact_node(item, trie_node))
                else:
                    out_list.append(item)
            return out_list
        if isinstance(obj, str):
            return self._scrub_string(obj)
        return obj

    def redact(self, obj: Any) -> tuple[Any, int]:
        """Return (deeply_redacted_copy, redactions_count) without mutating obj."""
        result = self._redact_node(obj, self._exact_trie)
        return result, self.redactions_count

    def redact_at_path(self, obj: Any, origin_segs: tuple[str, ...]) -> tuple[Any, int]:
        """Redact a detached payload anchored at origin_segs without mutating obj."""
        trie_node: dict[str, Any] | None = self._exact_trie
        for idx, seg in enumerate(origin_segs):
            entry = trie_node.get(seg) if isinstance(trie_node, dict) else None
            if isinstance(entry, RedactionRule):
                if entry.action == "drop":
                    self.redactions_count += 1
                    return REDACTED_DROP, self.redactions_count
                if entry.action == "mask":
                    return self._apply_rule(entry, obj), self.redactions_count
                if (
                    entry.action == "tokenize_hmac"
                    and idx == len(origin_segs) - 1
                    and not isinstance(obj, (dict, list))
                ):
                    return self._apply_rule(entry, obj), self.redactions_count
                trie_node = None
                break
            trie_node = entry if isinstance(entry, dict) else None

        for idx, seg in enumerate(origin_segs):
            desc_rule = self._descendant_rules.get(seg)
            if desc_rule is not None:
                if desc_rule.action == "drop":
                    self.redactions_count += 1
                    return REDACTED_DROP, self.redactions_count
                if desc_rule.action == "mask":
                    return self._apply_rule(desc_rule, obj), self.redactions_count
                if (
                    desc_rule.action == "tokenize_hmac"
                    and idx == len(origin_segs) - 1
                    and not isinstance(obj, (dict, list))
                ):
                    return self._apply_rule(desc_rule, obj), self.redactions_count

        result = self._redact_node(obj, trie_node)
        return result, self.redactions_count
