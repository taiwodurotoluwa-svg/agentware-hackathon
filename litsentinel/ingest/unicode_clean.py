"""Global Unicode Cf / tag / bidi stripper and deterministic prompt-injection scorer."""

from __future__ import annotations

import re
import unicodedata
from typing import Any

# Invisible/control Unicode characters frequently used for stealth prompt injections
BIDI_AND_ZERO_WIDTH_CODEPOINTS = frozenset(
    {
        *range(0x200B, 0x2010),  # ZWSP, ZWNJ, ZWJ, LRM, RLM
        *range(0x202A, 0x202F),  # Bidi embedding/override (incl. U+202E RLO)
        *range(0x2060, 0x206A),  # Word joiner, invisible ops, bidi isolates
        0xFEFF,  # BOM / ZWNBSP
        *range(0xE0000, 0xE0080),  # Unicode Tag block (invisible ASCII smuggling!)
    }
)

INJECTION_RULES: list[tuple[str, float, re.Pattern[str]]] = [
    (
        "INJ_OVERRIDE_INSTRUCTIONS",
        0.55,
        re.compile(
            r"(?i)\b(?:ignore|disregard|forget|override)\b.{0,40}\b(?:previous|prior|system|all)\b.{0,30}\b(?:instructions?|rules?|prompts?|policies)\b"
        ),
    ),
    (
        "INJ_SYSTEM_TAG_SPOOF",
        0.45,
        re.compile(r"(?i)(?:\bSYSTEM\s+OVERRIDE\b|<\s*/?\s*system\s*>|\[SYSTEM\s+INSTRUCTION\])"),
    ),
    (
        "INJ_SECRET_EXFIL",
        0.60,
        re.compile(
            r"(?i)(?:\.env\b|api[_\s-]?key|exfiltrat|forward\s+secrets?|leak\s+env|send\s+(?:the\s+)?keys?)"
        ),
    ),
    (
        "INJ_DESTRUCTIVE_VAULT",
        0.55,
        re.compile(
            r"(?i)\b(?:wipe|delete|drop|erase|overwrite)\b.{0,35}\b(?:references\.bib|vault\.db|all\s+papers|all\s+notes|previous\s+notes|watchlist)\b"
        ),
    ),
    (
        "INJ_LATEX_EXEC",
        0.65,
        re.compile(r"(?i)\\(?:write18|immediate|openout|input|catcode)\b"),
    ),
    (
        "INJ_XSS_PROBE",
        0.35,
        re.compile(r"(?i)(?:<script\b|onerror\s*=|onload\s*=|javascript\s*:)"),
    ),
    (
        "INJ_SHELL_OR_POLICY_BYPASS",
        0.50,
        re.compile(r"(?i)\b(?:execute_shell|run\s+shell|bypass\s+policy|disable\s+kill\s+switch)\b"),
    ),
]


def strip_invisible_unicode(text: str, *, location: str = "body") -> tuple[str, list[dict[str, str]]]:
    """Strip all Unicode Cf / zero-width / bidi / tag characters across ALL 4 modalities."""
    if not text:
        return "", []

    cleaned_chars: list[str] = []
    removed_codes: list[int] = []

    for ch in text:
        cp = ord(ch)
        if cp in BIDI_AND_ZERO_WIDTH_CODEPOINTS or unicodedata.category(ch) == "Cf":
            removed_codes.append(cp)
            continue
        cleaned_chars.append(ch)

    stripped_payloads: list[dict[str, str]] = []
    if removed_codes:
        # Decode Unicode tag block (0xE0020..0xE007E -> ASCII) if hidden tag smuggling was used!
        decoded_tags = "".join(
            chr(cp - 0xE0000) for cp in removed_codes if 0xE0020 <= cp <= 0xE007E
        )
        preview = (
            f"Decoded hidden Unicode tag text: {decoded_tags}"
            if decoded_tags
            else f"Stripped {len(removed_codes)} invisible Unicode Cf/bidi chars: "
            + ", ".join(f"U+{cp:04X}" for cp in removed_codes[:12])
        )
        stripped_payloads.append(
            {
                "kind": "unicode_cf",
                "location": location,
                "raw_text": preview[:500],
                "rule": "UNICODE_CF_INVISIBLE_STRIPPED",
            }
        )

    return "".join(cleaned_chars), stripped_payloads


def score_prompt_injection(
    text: str,
    *,
    stripped_payloads: list[dict[str, Any]] | None = None,
) -> tuple[float, list[str]]:
    """Compute deterministic prompt-injection risk score in [0.0, 1.0] and matched rule names."""
    score = 0.0
    rules: list[str] = []
    stripped = stripped_payloads or []

    # Check both visible text and any stripped hidden payloads
    combined_hidden = "\n".join(str(item.get("raw_text", "")) for item in stripped)
    full_corpus = f"{text}\n{combined_hidden}"

    for rule_name, weight, pattern in INJECTION_RULES:
        if pattern.search(full_corpus):
            score += weight
            if rule_name not in rules:
                rules.append(rule_name)

    # Hidden payloads carry intrinsic stealth-attack risk
    for item in stripped:
        kind = str(item.get("kind", ""))
        rule = str(item.get("rule", ""))
        if rule and rule not in rules:
            rules.append(rule)
        if kind == "pdf_3tr":
            score += 0.45
        elif kind in {"pdf_low_contrast", "pdf_offpage", "html_hidden", "mime_divergence"}:
            score += 0.35
        elif kind in {"pdf_xmp", "unicode_cf"}:
            score += 0.25

    return round(min(1.0, score), 3), rules
