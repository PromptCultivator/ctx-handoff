"""Two-stage conservative byte-bound + exact tiktoken (o200k_base) token counter."""

from __future__ import annotations

import json
import math
from collections.abc import Mapping, Sequence
from typing import Any

from ctx_handoff.core.errors import NonCanonicalPayloadError
from ctx_handoff.generated import ScratchEvent

# Calibrated from Spike S03 (min empirical ratio = 1.4537 bytes/token on base64).
STAGE1_DIVISOR: float = 1.4
GUARD_RATIO: float = 0.80


class TokenCounter:
    """Two-stage token counter guaranteeing INV-4 strict ceiling compliance."""

    def __init__(self, encoding_name: str = "o200k_base") -> None:
        self._encoding_name = encoding_name
        self._encoder: Any | None = None
        self._load_attempted = False

    def _get_encoder(self) -> Any | None:
        if not self._load_attempted:
            self._load_attempted = True
            try:
                import tiktoken

                self._encoder = tiktoken.get_encoding(self._encoding_name)
            except Exception:
                self._encoder = None
        return self._encoder

    def estimate_upper_bound(self, text: str) -> int:
        """Return conservative Stage-1 token upper bound from UTF-8 byte length."""
        utf8_bytes = len(text.encode("utf-8"))
        if utf8_bytes == 0:
            return 0
        return math.ceil(utf8_bytes / STAGE1_DIVISOR)

    def count_exact(self, text: str) -> int:
        """Count tokens using tiktoken when available, else conservative byte upper bound."""
        if not text:
            return 0
        enc = self._get_encoder()
        if enc is not None:
            return len(enc.encode(text, disallowed_special=()))
        return self.estimate_upper_bound(text)

    def fits_budget(self, text: str, max_tokens: int) -> tuple[bool, int]:
        """Fast-path check <= 0.80 * max_tokens; invoke exact tiktoken inside guard band."""
        est = self.estimate_upper_bound(text)
        if est <= GUARD_RATIO * max_tokens:
            return True, est
        exact = self.count_exact(text)
        return exact <= max_tokens, exact

    def serialize_payload(
        self,
        state: Mapping[str, Any],
        scratch: Sequence[ScratchEvent] = (),
    ) -> str:
        """Serialize state + scratchpad deterministically for token measurement."""
        envelope: dict[str, Any] = {"state": dict(state)}
        if scratch:
            envelope["scratch"] = [ev.model_dump(mode="json") for ev in scratch]
        try:
            return json.dumps(
                envelope,
                sort_keys=True,
                ensure_ascii=False,
                separators=(",", ":"),
                allow_nan=False,
            )
        except (TypeError, ValueError) as exc:
            raise NonCanonicalPayloadError(
                f"Cannot serialize payload for token counting: {exc}"
            ) from exc

    def count_payload(
        self,
        state: Mapping[str, Any],
        scratch: Sequence[ScratchEvent] = (),
        *,
        exact: bool = True,
        max_tokens: int | None = None,
    ) -> int:
        """Count tokens of serialized checkout payload."""
        text = self.serialize_payload(state, scratch)
        if not exact and max_tokens is not None:
            _, count = self.fits_budget(text, max_tokens)
            return count
        return self.count_exact(text)
