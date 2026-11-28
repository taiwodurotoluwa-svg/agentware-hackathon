"""Unified SecretScrubber guarding all 4 sinks (vault, quarantine, audit, SSE/REST)."""

from __future__ import annotations

import base64
import os
import re
from typing import Any
from urllib.parse import quote, quote_plus

SECRET_ENV_HINTS = ("KEY", "TOKEN", "SECRET", "PASSWORD", "PASSWD", "AUTH", "CREDENTIAL")

# Explicit (pattern, replacement) pairs using lookarounds instead of \b so '_' prefixes
# and trailing '-' characters never bypass redaction.
TOKEN_RULES: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"(?<![A-Za-z0-9])AIza[0-9A-Za-z_\-]{20,}(?![A-Za-z0-9_\-])"), "[REDACTED_SECRET]"),
    (re.compile(r"(?<![A-Za-z0-9])gsk_[0-9A-Za-z_]{20,}(?![A-Za-z0-9_])"), "[REDACTED_SECRET]"),
    (re.compile(r"(?<![A-Za-z0-9])sk-[A-Za-z0-9_\-]{20,}(?![A-Za-z0-9_\-])"), "[REDACTED_SECRET]"),
    (re.compile(r"(?<![A-Za-z0-9])gh[pousr]_[A-Za-z0-9]{20,}(?![A-Za-z0-9])"), "[REDACTED_SECRET]"),
    (re.compile(r"(?<![A-Za-z0-9])github_pat_[A-Za-z0-9_]{22,}(?![A-Za-z0-9_])"), "[REDACTED_SECRET]"),
    (re.compile(r"(?<![A-Za-z0-9])hf_[A-Za-z0-9]{20,}(?![A-Za-z0-9])"), "[REDACTED_SECRET]"),
    (re.compile(r"(?<![A-Za-z0-9])AKIA[0-9A-Z]{16}(?![A-Za-z0-9])"), "[REDACTED_SECRET]"),
    (re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----[\s\S]*?-----END (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"), "[REDACTED_SECRET]"),
    (re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"), "[REDACTED_SECRET]"),
    (re.compile(r"(?i)(Bearer\s+)[A-Za-z0-9\-._~+/]{8,}=*"), r"\1[REDACTED_SECRET]"),
    (re.compile(r"\b(export\s+[A-Z0-9_]*(?:KEY|TOKEN|SECRET|PASS(?:WORD|PHRASE)?)[A-Z0-9_]*=)[^\s\"';]+"), r"\1[REDACTED_SECRET]"),
)

_PCT_HEX_RE = re.compile(r"%[0-9A-F]{2}")


def _lowercase_percent_escapes(encoded: str) -> str:
    return _PCT_HEX_RE.sub(lambda m: m.group(0).lower(), encoded)


class SecretScrubber:
    """Scrubs known token regexes plus exact, base64, and upper/lowercase URL-encoded env secrets."""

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
            q_strict = quote(secret, safe="")
            q_plus = quote_plus(secret)
            variants.add(q_strict)
            variants.add(_lowercase_percent_escapes(q_strict))
            variants.add(q_plus)
            variants.add(_lowercase_percent_escapes(q_plus))

        self._literals = sorted((v for v in variants if len(v) >= 12), key=len, reverse=True)

    def scrub_text(self, text: str) -> str:
        if not text:
            return text
        cleaned = text
        for literal in self._literals:
            if literal in cleaned:
                cleaned = cleaned.replace(literal, "[REDACTED_SECRET]")
        for pattern, replacement in TOKEN_RULES:
            cleaned = pattern.sub(replacement, cleaned)
        return cleaned

    def scrub_obj(self, obj: Any) -> Any:
        if isinstance(obj, str):
            return self.scrub_text(obj)
        if isinstance(obj, dict):
            return {self.scrub_text(str(k)): self.scrub_obj(v) for k, v in obj.items()}
        if isinstance(obj, list):
            return [self.scrub_obj(v) for v in obj]
        if isinstance(obj, tuple):
            return [self.scrub_obj(v) for v in obj]
        return obj
