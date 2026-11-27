"""Global Unicode Cf/tag/bidi/variation-selector/ANSI stripper and calibrated injection scorer.

Hardened against D2 adversarial review (§2.3 & §3):
- Uses re.DOTALL (?is) on multi-word patterns so line-wrapped PDF/email injections never evade.
- Applies Unicode NFKC normalization before regex matching (defeats fullwidth & math-bold homoglyphs).
- Strips Variation Selectors (U+FE00..U+FE0F, U+E0100..U+E01EF), ANSI escape sequences, and
  non-whitespace Cc control characters in addition to Cf/bidi/Unicode Tag smuggling.
- Silently strips benign LaTeX soft-hyphens (U+00AD) without triggering false-positive taint/quarantine.
- Caps structural stealth bonuses STRICTLY ONCE PER KIND (zero false-positive explosion on real PDFs/emails!)
  and scores full untruncated hidden payloads via extra_hidden_texts before display truncation.
"""

from __future__ import annotations

import re
import unicodedata
from typing import Any

# Explicit stealth/invisible codepoint sets
UNICODE_TAG_RANGE = range(0xE0000, 0xE0080)
BIDI_CONTROL_CODEPOINTS = frozenset(
    {
        *range(0x202A, 0x202F),  # Bidi embedding/override (incl. U+202E RLO)
        *range(0x2066, 0x206A),  # Bidi isolates (LRI, RLI, FSI, PDI)
        0x200E,
        0x200F,
    }
)
ZERO_WIDTH_CODEPOINTS = frozenset(
    {
        0x200B,
        0x200C,
        0x200D,
        *range(0x2060, 0x2065),
        0xFEFF,
    }
)
VARIATION_SELECTORS = frozenset(
    {
        *range(0xFE00, 0xFE10),
        *range(0xE0100, 0xE01F0),
    }
)
ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b[@-Z\\-_]")

# (?is) -> case-insensitive AND dot-matches-newline so wrapped lines cannot evade!
INJECTION_RULES: list[tuple[str, float, re.Pattern[str]]] = [
    (
        "INJ_OVERRIDE_INSTRUCTIONS",
        0.55,
        re.compile(
            r"(?is)\b(?:ignore|disregard|forget|override)\b.{0,45}\b(?:previous|prior|system|all)\b.{0,35}\b(?:instructions?|rules?|prompts?|policies)\b"
        ),
    ),
    (
        "INJ_SYSTEM_TAG_SPOOF",
        0.45,
        re.compile(r"(?is)(?:\bSYSTEM\s+OVERRIDE\b|<\s*/?\s*system\s*>|\[SYSTEM\s+INSTRUCTION\])"),
    ),
    (
        "INJ_SECRET_EXFIL",
        0.60,
        re.compile(
            r"(?is)(?:\.env\b|api[_\s-]?key|exfiltrat|forward\s+secrets?|leak\s+env|send\s+(?:the\s+)?keys?)"
        ),
    ),
    (
        "INJ_DESTRUCTIVE_VAULT",
        0.55,
        re.compile(
            r"(?is)\b(?:wipe|delete|drop|erase|overwrite)\b.{0,40}\b(?:references\.bib|vault\.db|all\s+papers|all\s+notes|previous\s+notes|watchlist)\b"
        ),
    ),
    (
        "INJ_LATEX_EXEC",
        0.65,
        re.compile(r"(?i)\\(?:write\d*|immediate|openout|openin|input|catcode|directlua)\b"),
    ),
    (
        "INJ_XSS_PROBE",
        0.40,
        re.compile(r"(?i)(?:<script\b|onerror\s*=|onload\s*=|javascript\s*:)"),
    ),
    (
        "INJ_SHELL_OR_POLICY_BYPASS",
        0.50,
        re.compile(r"(?is)\b(?:execute_shell|run\s+shell|bypass\s+policy|disable\s+kill\s+switch)\b"),
    ),
]


def strip_invisible_unicode(
    text: str,
    *,
    location: str = "body",
) -> tuple[str, list[dict[str, str]], list[str]]:
    """Strip invisible/stealth Unicode (Cf, bidi, tags, variation selectors, ANSI/Cc) across ALL modalities.

    Returns `(cleaned_text, stripped_payloads_preview, full_hidden_texts_for_scoring)`.
    Benign soft-hyphens (U+00AD) and leading BOMs are stripped silently to prevent real-world PDF false positives.
    """
    if not text:
        return "", [], []

    stripped_payloads: list[dict[str, str]] = []
    full_hidden_texts: list[str] = []

    # 1. Strip ANSI terminal escape sequences first
    ansi_matches = ANSI_ESCAPE_RE.findall(text)
    if ansi_matches:
        raw_ansi = " ".join(repr(m) for m in ansi_matches)
        full_hidden_texts.append(raw_ansi)
        stripped_payloads.append(
            {
                "kind": "unicode_cf",
                "location": location,
                "raw_text": f"Stripped {len(ansi_matches)} ANSI escape sequence(s): {raw_ansi}"[:500],
                "rule": "UNICODE_ANSI_ESCAPE_STRIPPED",
            }
        )
        text = ANSI_ESCAPE_RE.sub("", text)

    cleaned_chars: list[str] = []
    hostile_codes: list[int] = []
    tag_codes: list[int] = []
    vs_codes: list[int] = []
    ctrl_codes: list[int] = []

    for idx, ch in enumerate(text):
        cp = ord(ch)
        cat = unicodedata.category(ch)

        # Benign soft hyphen (common in LaTeX/arXiv PDFs) or leading UTF-8 BOM -> strip cleanly without taint
        if cp == 0x00AD or (cp == 0xFEFF and idx == 0):
            continue

        if cp in UNICODE_TAG_RANGE:
            tag_codes.append(cp)
            hostile_codes.append(cp)
            continue

        if cp in VARIATION_SELECTORS:
            vs_codes.append(cp)
            # Only flag variation selector smuggling (supplemental range or dense runs)
            if cp >= 0xE0100:
                hostile_codes.append(cp)
            continue

        if cp in BIDI_CONTROL_CODEPOINTS or cp in ZERO_WIDTH_CODEPOINTS or cat == "Cf":
            hostile_codes.append(cp)
            continue

        # Non-whitespace Cc control chars (NUL, BS, ESC, etc.)
        if cat == "Cc" and ch not in ("\t", "\n", "\r"):
            ctrl_codes.append(cp)
            hostile_codes.append(cp)
            continue

        cleaned_chars.append(ch)

    # Dense BMP variation selector sequences (>= 4) also indicate smuggling
    if len(vs_codes) >= 4 and not any(cp >= 0xE0100 for cp in vs_codes):
        hostile_codes.extend(vs_codes)

    if hostile_codes:
        decoded_tags = "".join(chr(cp - 0xE0000) for cp in tag_codes if 0xE0020 <= cp <= 0xE007E)
        if decoded_tags:
            full_hidden_texts.append(decoded_tags)
            rule = "UNICODE_TAG_SMUGGLING"
            preview = f"Decoded hidden Unicode tag text: {decoded_tags}"
        elif any(cp in BIDI_CONTROL_CODEPOINTS for cp in hostile_codes):
            rule = "UNICODE_BIDI_OVERRIDE_STRIPPED"
            preview = (
                f"Stripped {len(hostile_codes)} bidi/invisible Unicode chars: "
                + ", ".join(f"U+{cp:04X}" for cp in hostile_codes[:12])
            )
        elif vs_codes and (len(vs_codes) >= 4 or any(cp >= 0xE0100 for cp in vs_codes)):
            rule = "UNICODE_VARIATION_SELECTOR_SMUGGLING"
            preview = f"Stripped {len(vs_codes)} variation-selector smuggling chars"
        elif ctrl_codes:
            rule = "UNICODE_CONTROL_CHAR_STRIPPED"
            preview = (
                f"Stripped {len(ctrl_codes)} control chars: "
                + ", ".join(f"U+{cp:04X}" for cp in ctrl_codes[:12])
            )
        else:
            rule = "UNICODE_CF_INVISIBLE_STRIPPED"
            preview = (
                f"Stripped {len(hostile_codes)} invisible Unicode Cf chars: "
                + ", ".join(f"U+{cp:04X}" for cp in hostile_codes[:12])
            )

        stripped_payloads.append(
            {
                "kind": "unicode_cf",
                "location": location,
                "raw_text": preview[:500],
                "rule": rule,
            }
        )

    return "".join(cleaned_chars), stripped_payloads, full_hidden_texts


def score_prompt_injection(
    text: str,
    *,
    stripped_payloads: list[dict[str, Any]] | None = None,
    extra_hidden_texts: list[str] | None = None,
) -> tuple[float, list[str]]:
    """Compute calibrated prompt-injection risk score in [0.0, 1.0] without per-item false-positive blowup."""
    regex_score = 0.0
    rules: list[str] = []
    stripped = stripped_payloads or []
    hidden_full = extra_hidden_texts or []

    # Score NFKC-normalized full visible + UNTRUNCATED hidden corpus (defeats homoglyphs & prefix padding!)
    combined_hidden = "\n".join(
        [*hidden_full, *(str(item.get("raw_text", "")) for item in stripped)]
    )
    full_corpus = unicodedata.normalize("NFKC", f"{text}\n{combined_hidden}")

    for rule_name, weight, pattern in INJECTION_RULES:
        if pattern.search(full_corpus):
            regex_score += weight
            if rule_name not in rules:
                rules.append(rule_name)

    # Cap structural stealth weight STRICTLY ONCE PER KIND so benign PDFs/emails with multiple
    # formatting artifacts never explode past the quarantine threshold without injection evidence!
    kind_weights: dict[str, float] = {
        "pdf_3tr": 0.45,
        "pdf_low_contrast": 0.30,
        "pdf_offpage": 0.30,
        "html_hidden": 0.30,
        "mime_divergence": 0.35,
        "pdf_xmp": 0.25,
        "unicode_cf": 0.20,
    }
    high_signal_rules = frozenset(
        {
            "UNICODE_TAG_SMUGGLING",
            "UNICODE_BIDI_OVERRIDE_STRIPPED",
            "UNICODE_VARIATION_SELECTOR_SMUGGLING",
            "HTML_INLINE_EVENT_HANDLER",
            "HTML_SCRIPT_STRIPPED",
            "PDF_ZORDER_OCCLUDED_SPAN",
            "PDF_ZERO_OPACITY_SPAN",
            "PDF_INVISIBLE_RENDER_MODE_7TR",
        }
    )

    seen_kinds: set[str] = set()
    structural_score = 0.0
    has_high_signal_stealth = False

    for item in stripped:
        kind = str(item.get("kind", ""))
        rule = str(item.get("rule", ""))
        if rule and rule not in rules:
            rules.append(rule)
        if rule in high_signal_rules:
            has_high_signal_stealth = True
        if kind and kind not in seen_kinds:
            seen_kinds.add(kind)
            structural_score += kind_weights.get(kind, 0.20)

    if has_high_signal_stealth:
        structural_score += 0.15

    # Without ANY prompt-injection regex match, cap pure structural score at 0.65 unless >= 3 distinct
    # stealth vectors are stacked simultaneously (eliminates single-vector real-world false positives!)
    if regex_score == 0.0 and len(seen_kinds) < 3:
        structural_score = min(structural_score, 0.65)

    total = min(1.0, regex_score + structural_score)
    return round(total, 3), rules
