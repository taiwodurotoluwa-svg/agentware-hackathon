"""Unified SecretScrubber guarding all 4 sinks (vault, quarantine, audit, SSE/REST)."""

from __future__ import annotations

import base64
import os
import re
from typing import Any
from urllib.parse import quote, quote_plus

SECRET_ENV_HINTS = ("KEY", "TOKEN", "SECRET", "PASSWORD", "PASSWD", "AUTH", "CREDENTIAL")

TOKEN_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\bAIza[0-9A-Za-z_\-]{20,}\b"),
    re.compile(r"\bgsk_[0-9A-Za-z]{20,}\b"),
    re.compile(r"\bsk-[A-Za-z0-9_\-]{20,}\b"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bhf_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"(?i)(Bearer\s+)[A-Za-z0-9\-._~+/]+=*"),
)


class SecretScrubber:
    """Scrubs known token regexes plus exact, base64, and URL-encoded loaded env secrets."""

    def __init__(self, extra_secrets: list[str] | None = None) -> None:
        self._literals: list[str] = []
        self._refresh_literals(extra_secrets or [])

    def _refresh_literals(self, extra_secrets: list[str]) -> None:
        raw_secrets: set[str] = set()
        for key, value in os.environ.items():
            if not value or len(value) <= 12:
                continue
            upper_key = key.upper()
            if any(hint in upper_key for hint in SECRET_ENV_HINTS):
                raw_secrets.add(value)
        for value in extra_secrets:
            if value and len(value) > 12:
                raw_secrets.add(value)

        variants: set[str] = set()
        for secret in raw_secrets:
            variants.add(secret)
            encoded_bytes = secret.encode("utf-8", errors="ignore")
            b64_std = base64.b64encode(encoded_bytes).decode("ascii")
            b64_url = base64.urlsafe_b64encode(encoded_bytes).decode("ascii")
            variants.add(b64_std)
            variants.add(b64_std.rstrip("="))
            variants.add(b64_url)
            variants.add(b64_url.rstrip("="))
            variants.add(quote(secret, safe=""))
            variants.add(quote_plus(secret))

        # Longest first so partial encodings don't mask full secret matches
        self._literals = sorted((v for v in variants if len(v) >= 12), key=len, reverse=True)

    def scrub_text(self, text: str) -> str:
        if not text:
            return text
        cleaned = text
        for literal in self._literals:
            if literal in cleaned:
                cleaned = cleaned.replace(literal, "[REDACTED_SECRET]")
        for pattern in TOKEN_PATTERNS:
            if pattern.pattern.startswith("(?i)(Bearer"):
                cleaned = pattern.sub(r"\1[REDACTED_SECRET]", cleaned)
            else:
                cleaned = pattern.sub("[REDACTED_SECRET]", cleaned)
        return cleaned

    def scrub_obj(self, obj: Any) -> Any:
        if isinstance(obj, str):
            return self.scrub_text(obj)
        if isinstance(obj, dict):
            return {str(k): self.scrub_obj(v) for k, v in obj.items()}
        if isinstance(obj, list):
            return [self.scrub_obj(v) for v in obj]
        if isinstance(obj, tuple):
            return [self.scrub_obj(v) for v in obj]
        return obj
