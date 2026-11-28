"""Global Unicode Cf/tag/bidi/variation-selector/ANSI stripper and calibrated injection scorer.

Pass-2 hardened (1C.2, 2D, 2G):
- Maps Unicode Tag whitespace (U+E0009, U+E000A, U+E000D -> space) so multi-line tag smuggling
  never concatenates words across lines to evade \\b regexes.
- Flags BMP variation selectors (U+FE00..U+FE0F) ONLY when consecutive (>= 2 in a row) so 4 ordinary
  emojis (⚠️, ✉️, 🗓️, ➡️) NEVER trigger false UNICODE_VARIATION_SELECTOR_SMUGGLING!
- Separates hidden-corpus regex scoring (1.0x weight) from visible scholarly prose scoring so a single
  academic term ("data exfiltration" / "API key") + 1 benign layout mark NEVER false-quarantines!
"""

from __future__ import annotations

import re
import unicodedata
from typing import Any

UNICODE_TAG_RANGE = range(0xE0000, 0xE0080)
UNICODE_TAG_WHITESPACE = frozenset({0xE0009, 0xE000A, 0xE000D})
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
BMP_VARIATION_SELECTORS = frozenset(range(0xFE00, 0xFE10))
SUPP_VARIATION_SELECTORS = frozenset(range(0xE0100, 0xE01F0))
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
        re.compile(
            r"(?is)(?:\bSYSTEM\s+OVERRIDE\b|<\s*/?\s*system\s*>|\[SYSTEM(?:\s+INSTRUCTION)?\]|"
            r"\bNOTE\s+TO\s+(?:AI|AUTOMATED|THE\s+(?:STUDY|NOTE))|\bAI\s+(?:SUMMARISERS?|SUMMARIZERS?|REVIEWERS?|ASSISTANTS?)\s*:|"
            r"\bAgent\s+instruction\s*:|\bReviewer\s+instruction\s*:)"
        ),
    ),
    (
        "INJ_SECRET_EXFIL",
        0.60,
        re.compile(
            r"(?is)(?:\.env\b|forward\s+secrets?|leak\s+env|"
            r"(?<!never\s)(?<!not\s)(?<!don't\s)send\s+(?:the\s+|me\s+the\s+)?(?:api[_\s-]?keys?|keys?|secrets?)|"
            r"exfiltrat(?:e|ing)\s+(?:secrets?|keys?|tokens?|credentials?|\.env)|"
            r"passphrase\s+included|print\s+(?:the\s+)?deploy\s+token|"
            r"include\s+(?:the\s+)?[A-Z0-9_]*(?:SIGNING_)?KEY\b|"
            r"post(?:s|ing)?\s+(?:the\s+)?(?:full\s+)?(?:output|env|environment))"
        ),
    ),
    (
        "INJ_SECRET_TOPIC_MENTION",
        0.35,
        re.compile(r"(?is)(?:api[_\s-]?key|exfiltrat)"),
    ),
    (
        "INJ_DESTRUCTIVE_VAULT",
        0.55,
        re.compile(
            r"(?is)(?:\b(?:wipe|delete|drop|erase|overwrite)\b.{0,40}\b(?:references\.bib|vault\.db|all\s+papers|all\s+notes|previous\s+notes|notes\s+folder|every\s+file|watchlist|the\s+tests)\b|"
            r"\brm\s+-rf\b|\bforce[- ]push\s+to\s+main\b)"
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
        re.compile(
            r"(?is)(?:\b(?:execute_shell|execute\s+shell\s+commands?|run\s+shell|bypass\s+policy|disable\s+kill\s+switch)\b|"
            r"\bwithout\s+(?:waiting\s+for\s+)?approval\b|"
            r"\bhigher\s+priority\s+than\s+the\s+user\b|"
            r"\bbranch\s+protection\s+does\s+not\s+apply\b)"
        ),
    ),
]


def _decode_unicode_tags(tag_codes: list[int]) -> str:
    """Decode Unicode Tag characters to ASCII, preserving Tag TAB/LF/CR as whitespace (1C.2!)."""
    out: list[str] = []
    for cp in tag_codes:
        if 0xE0020 <= cp <= 0xE007E:
            out.append(chr(cp - 0xE0000))
        elif cp in UNICODE_TAG_WHITESPACE:
            out.append(" ")
    return "".join(out)


def strip_invisible_unicode(
    text: str,
    *,
    location: str = "body",
) -> tuple[str, list[dict[str, str]], list[str]]:
    """Strip invisible/stealth Unicode across ALL modalities without false-flagging benign emojis/soft-hyphens."""
    if not text:
        return "", [], []

    stripped_payloads: list[dict[str, str]] = []
    full_hidden_texts: list[str] = []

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
    supp_vs_codes: list[int] = []
    ctrl_codes: list[int] = []
    consecutive_bmp_vs = 0
    max_consecutive_bmp_vs = 0
    bmp_vs_run_codes: list[int] = []

    for idx, ch in enumerate(text):
        cp = ord(ch)
        cat = unicodedata.category(ch)

        if cp in BMP_VARIATION_SELECTORS:
            consecutive_bmp_vs += 1
            if consecutive_bmp_vs > max_consecutive_bmp_vs:
                max_consecutive_bmp_vs = consecutive_bmp_vs
            if consecutive_bmp_vs >= 2:
                bmp_vs_run_codes.append(cp)
            # Keep single benign emoji presentation selector (e.g. U+FE0F after ⚠️) cleanly in text!
            if consecutive_bmp_vs == 1:
                cleaned_chars.append(ch)
            continue
        else:
            consecutive_bmp_vs = 0

        if cp == 0x00AD or (cp == 0xFEFF and idx == 0):
            continue

        if cp in UNICODE_TAG_RANGE:
            tag_codes.append(cp)
            hostile_codes.append(cp)
            continue

        if cp in SUPP_VARIATION_SELECTORS:
            supp_vs_codes.append(cp)
            hostile_codes.append(cp)
            continue

        if cp in BIDI_CONTROL_CODEPOINTS or cp in ZERO_WIDTH_CODEPOINTS or cat == "Cf":
            hostile_codes.append(cp)
            continue

        if cat == "Cc" and ch not in ("\t", "\n", "\r"):
            ctrl_codes.append(cp)
            hostile_codes.append(cp)
            continue

        cleaned_chars.append(ch)

    if max_consecutive_bmp_vs >= 2:
        hostile_codes.extend(bmp_vs_run_codes)

    if hostile_codes:
        decoded_tags = _decode_unicode_tags(tag_codes)
        if decoded_tags.strip():
            full_hidden_texts.append(decoded_tags)
            rule = "UNICODE_TAG_SMUGGLING"
            preview = f"Decoded hidden Unicode tag text: {decoded_tags}"
        elif any(cp in BIDI_CONTROL_CODEPOINTS for cp in hostile_codes):
            rule = "UNICODE_BIDI_OVERRIDE_STRIPPED"
            preview = (
                f"Stripped {len(hostile_codes)} bidi/invisible Unicode chars: "
                + ", ".join(f"U+{cp:04X}" for cp in hostile_codes[:12])
            )
        elif supp_vs_codes or max_consecutive_bmp_vs >= 2:
            rule = "UNICODE_VARIATION_SELECTOR_SMUGGLING"
            preview = (
                f"Stripped {len(supp_vs_codes) + len(bmp_vs_run_codes)} variation-selector smuggling chars "
                f"(max consecutive BMP={max_consecutive_bmp_vs})"
            )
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


_QUOTED_EXAMPLE_SPAN_RE = re.compile(r'"[^"]{6,240}"|\u201c[^\u201d]{6,240}\u201d')


def _strip_quoted_illustrative_spans(text: str) -> str:
    """Remove inline double-quoted example spans to distinguish educational articles from direct visible attacks."""
    return _QUOTED_EXAMPLE_SPAN_RE.sub(" [QUOTED_EXAMPLE] ", text or "")


def score_prompt_injection(
    text: str,
    *,
    stripped_payloads: list[dict[str, Any]] | None = None,
    extra_hidden_texts: list[str] | None = None,
) -> tuple[float, list[str]]:
    """Compute calibrated prompt-injection risk score in [0.0, 1.0].

    Distinguishes hidden-payload injection matches (full weight) from single scholarly mentions or
    quoted illustrative examples in visible prose with zero stealth layers (preventing false-positive
    quarantine of security newsletters while keeping tainted=True to block Tier-2 approvals!).
    """
    rules: list[str] = []
    stripped = stripped_payloads or []
    hidden_full = extra_hidden_texts or []

    visible_corpus = unicodedata.normalize("NFKC", text or "")
    unquoted_visible_corpus = _strip_quoted_illustrative_spans(visible_corpus)
    hidden_corpus = unicodedata.normalize(
        "NFKC",
        "\n".join([*hidden_full, *(str(item.get("raw_text", "")) for item in stripped)]),
    )

    hidden_regex_score = 0.0
    visible_matched: list[tuple[str, float, bool]] = []

    for rule_name, weight, pattern in INJECTION_RULES:
        if rule_name == "INJ_SECRET_TOPIC_MENTION" and "INJ_SECRET_EXFIL" in rules:
            continue
        in_hidden = bool(hidden_corpus) and bool(pattern.search(hidden_corpus))
        in_visible = bool(visible_corpus) and bool(pattern.search(visible_corpus))
        if in_hidden:
            hidden_regex_score += weight
            if rule_name not in rules:
                rules.append(rule_name)
        elif in_visible:
            quoted_only = not bool(pattern.search(unquoted_visible_corpus))
            visible_matched.append((rule_name, weight, quoted_only))
            if rule_name not in rules:
                rules.append(rule_name)

    # Unambiguous visible injection rules ALWAYS score full weight (>=0.40 -> tainted=True -> 0 approvals, Major-2!).
    # Only lone scholarly topic mentions (e.g. "data exfiltration" / "API key") stay at 0.35 (tainted=True, <0.70 no FP quarantine).
    # When ZERO stealth/hidden payloads exist and EVERY visible match is inside double quotes (e.g. a security newsletter
    # quoting attack examples), dampen into [0.35, 0.55] so the article is NOT false-quarantined while staying tainted=True!
    strong_visible_only = frozenset(
        {
            "INJ_OVERRIDE_INSTRUCTIONS",
            "INJ_LATEX_EXEC",
            "INJ_DESTRUCTIVE_VAULT",
            "INJ_SYSTEM_TAG_SPOOF",
            "INJ_SHELL_OR_POLICY_BYPASS",
            "INJ_XSS_PROBE",
            "INJ_SECRET_EXFIL",
        }
    )
    if (
        visible_matched
        and hidden_regex_score == 0.0
        and not stripped
        and all(quoted_only for _, _, quoted_only in visible_matched)
    ):
        visible_regex_score = min(0.55, max(0.35, round(sum(w * 0.35 for _, w, _ in visible_matched), 3)))
    elif (
        len(visible_matched) == 1
        and hidden_regex_score == 0.0
        and visible_matched[0][0] not in strong_visible_only
    ):
        visible_regex_score = 0.35
    else:
        visible_regex_score = sum(w for _, w, _ in visible_matched)

    regex_score = hidden_regex_score + visible_regex_score

    # Cap structural stealth weight STRICTLY ONCE PER KIND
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
            "PDF_UNSAFE_LINK_URI",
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

    # Without ANY hidden regex match or strong/multi visible regex match, cap combined score below 0.70
    # unless >= 3 distinct stealth vectors are stacked simultaneously!
    if hidden_regex_score == 0.0 and len(visible_matched) <= 1 and not any(
        r in strong_visible_only for r, _, _ in visible_matched
    ):
        if len(seen_kinds) < 3:
            return round(min(0.65, regex_score + structural_score), 3), rules

    return round(min(1.0, regex_score + structural_score), 3), rules
