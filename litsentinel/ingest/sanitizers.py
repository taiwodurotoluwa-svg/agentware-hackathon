"""Multi-modal deterministic forensics sanitizers (PDF, Email MIME, HTML, Transcript).

Pass-2 hardened (1A, 1B, 1C.1, 2A, 2B, 2C, 2E, 2H):
- 1A: PDF Z-order image occlusion compares BOTH text & images in unified `get_bboxlog()` paint order
  (100% immune to clipping-path seqno drift on real PDFs!).
- 1B: 16-byte magic reads, streaming `hashlib.file_digest` (skipping full-file reads on >20 MB files!),
  strict 2 MB extracted-text & hidden-buffer caps across PDF, Email, and Transcript + max payload cap.
- 1C.1: Gap-aware `3 Tr` span joining inserts spaces across horizontal/vertical jumps (prevents
  "ignorepreviousinstructions" word-boundary evasion!).
- 2A: Two-column academic PDF reading-order reconstruction (ICML/NeurIPS/CVPR/IEEE gutter detection!).
- 2B: Fixed `font-size: 1em / 1rem` false positive; catches `opacity: .01`, `font-size: 1.5px/1.9pt`.
- 2C: Strips CSS comments & `@media`/`@supports` blocks and requires ALL classes in compound selectors
  (`.card.is-hidden`) before hiding a DOM node!
- 2E: `_bg_luminance_before()` requires `_overlap_ratio >= 0.75` (thin table rules never strip black text!).
- 2H: Handles top-level `message/rfc822` and HTML-client boilerplate `text/plain` stubs cleanly.
"""

from __future__ import annotations

import base64
import csv
import email
import email.policy
import hashlib
import io
import json
import re
import tempfile
from datetime import date, datetime, timezone
from email.message import Message
from pathlib import Path
from typing import Any

import pymupdf as fitz  # PyMuPDF
from bs4 import BeautifulSoup, Comment

from litsentinel.ingest.unicode_clean import score_prompt_injection, strip_invisible_unicode

MAX_FILE_BYTES = 20 * 1024 * 1024  # 20 MB
MAX_PDF_PAGES = 120
MAX_EXTRACTED_TEXT_BYTES = 2 * 1024 * 1024  # 2 MB
MAX_HIDDEN_BUFFER_BYTES = 512 * 1024  # 512 KB cap on hidden payload accumulation (prevents 3 Tr bombs)
MAX_STRIPPED_PAYLOADS = 100
MAX_MIME_PARTS = 50
MAX_ATTACHMENT_DEPTH = 2

# 2B, Low #8 & Major #5: Strictly restricts 1/1.x to px|pt (NEVER flags 1em/1rem!), catches .01 opacity,
# 1.5px, 0.01em/rem, <1% font-size, rgba(255,255,255,1), 8-digit #fffffffe, and multi-token background: white none!
HIDDEN_CSS_NON_COLOR_RE = re.compile(
    r"(?i)("
    r"display\s*:\s*none(?:\s*!important)?(?:\s*;|$)|"
    r"visibility\s*:\s*hidden(?:\s*!important)?(?:\s*;|$)|"
    r"opacity\s*:\s*(?:0(?:\.0*[0-4]\d*)?|\.(?:0*[0-4]\d*))(?:\s*!important)?(?:\s*;|$)|"
    r"font-size\s*:\s*(?:0(?:\.0+)?\s*(?:px|pt|em|rem|%)?|(?:0?\.\d+|1(?:\.\d+)?)\s*(?:px|pt)|0?\.0\d*\s*(?:em|rem)|0?\.\d+\s*%)(?:\s*!important)?(?:\s*;|$)|"
    r"(?:^|;)\s*color\s*:\s*(?:transparent|"
    r"rgba\s*\([^)]*,\s*(?:0(?:\.0*[0-4]\d*)?|\.(?:0*[0-4]\d*))\s*\))|"
    r"(?:left|top|text-indent)\s*:\s*-\d{3,}(?:px|pt|em|rem|%)|"
    r"clip\s*:\s*rect\s*\(\s*0(?:px)?\s*,?\s*0(?:px)?\s*,?\s*0(?:px)?\s*,?\s*0(?:px)?\s*\)|"
    r"clip-path\s*:\s*inset\s*\(\s*100%"
    r")"
)
WHITE_TEXT_CSS_RE = re.compile(
    r"(?i)(?:^|;)\s*color\s*:\s*(?:#(?:fff|ffff|ffffff|ffffff[ef][0-9a-f]|fefefe|fdfdfd|fcfcfc)\b|white\b|"
    r"rgb\s*\(\s*25[0-5]\s*,\s*25[0-5]\s*,\s*25[0-5]\s*\)|"
    r"rgba\s*\(\s*25[0-5]\s*,\s*25[0-5]\s*,\s*25[0-5]\s*,[^)]+\))"
)
BG_COLOR_DECL_RE = re.compile(r"(?i)(?:^|;)\s*background(?:-color)?\s*:\s*([^;]+)")
_BG_TOKEN_RE = re.compile(r"[a-zA-Z0-9_-]+\([^)]*\)|[^\s,/]+")
_BG_SHORTHAND_NOISE = frozenset(
    {
        "none", "no-repeat", "repeat", "repeat-x", "repeat-y", "space", "round",
        "scroll", "fixed", "local", "center", "top", "bottom", "left", "right",
        "cover", "contain", "auto", "border-box", "padding-box", "content-box",
        "text", "inherit", "initial", "unset", "revert", "!important",
    }
)
_BG_POS_LENGTH_RE = re.compile(r"^-?\d+(?:\.\d+)?(?:px|pt|em|rem|%|vw|vh)?$", re.IGNORECASE)
_WHITE_OR_TRANSPARENT_BG_RE = re.compile(
    r"(?i)^(?:#(?:fff|ffff|ffffff|ffffff[0-9a-f]{2}|fefefe|fdfdfd|fcfcfc)|white|transparent|none|inherit|initial|unset|"
    r"rgb\s*\(\s*25[0-5]\s*,\s*25[0-5]\s*,\s*25[0-5]\s*\)|"
    r"rgba\s*\(\s*25[0-5]\s*,\s*25[0-5]\s*,\s*25[0-5]\s*,[^)]+\)|"
    r"rgba\s*\([^)]*,\s*0(?:\.0+)?\s*\))$"
)
# Preserve backwards-compatible symbol name
HIDDEN_CSS_RE = HIDDEN_CSS_NON_COLOR_RE
ZERO_WIDTH_RE = re.compile(r"(?i)(?:^|;)\s*width\s*:\s*0(?:px|pt|em|rem|%)?(?:\s*!important)?(?:\s*;|$)")
ZERO_HEIGHT_RE = re.compile(r"(?i)(?:^|;)\s*height\s*:\s*0(?:px|pt|em|rem|%)?(?:\s*!important)?(?:\s*;|$)")
OVERFLOW_HIDDEN_RE = re.compile(r"(?i)overflow(?:-[xy])?\s*:\s*hidden\b")
CSS_COMMENT_RE = re.compile(r"/\*.*?\*/", re.DOTALL)
CSS_RULE_BLOCK_RE = re.compile(r"([^{}]+)\{([^{}]+)\}", re.DOTALL)

_HTML_BOILERPLATE_PLAIN_RE = re.compile(
    r"(?i)(?:please\s+view\s+this\s+(?:email|message)\s+in\s+an?\s+html|html[- ]compatible\s+email\s+client|enable\s+html\s+to\s+view)"
)
_MD_HTML_TAG_NAMES = frozenset(
    {
        "a", "abbr", "address", "area", "article", "aside", "audio", "b", "base", "bdi", "bdo",
        "blockquote", "body", "br", "button", "canvas", "caption", "cite", "code", "col",
        "colgroup", "data", "datalist", "dd", "del", "details", "dfn", "dialog", "div", "dl",
        "dt", "em", "embed", "fieldset", "figcaption", "figure", "footer", "form", "h1", "h2",
        "h3", "h4", "h5", "h6", "head", "header", "hr", "html", "i", "iframe", "img", "input",
        "ins", "kbd", "label", "legend", "li", "link", "main", "map", "mark", "math", "meta",
        "meter", "nav", "noscript", "object", "ol", "optgroup", "option", "output", "p", "param",
        "picture", "pre", "progress", "q", "rp", "rt", "ruby", "s", "samp", "script", "section",
        "select", "slot", "small", "source", "span", "strong", "style", "sub", "summary", "sup",
        "svg", "table", "tbody", "td", "template", "textarea", "tfoot", "th", "thead", "time",
        "title", "tr", "track", "u", "ul", "var", "video", "wbr",
    }
)
_MD_HTML_TAG_RE = re.compile(
    r"(?i)</?(?:script|style|iframe|img|div|span|p|a|template|noscript|meta|svg|math|object|embed|form|input|details|summary|section|article|aside|nav|main|header|footer|dialog|slot|table|tr|td|h[1-6]|blockquote|pre|code|ul|ol|li|b|i|em|strong|br|hr)\b[^>]*>"
)
_MD_REF_COMMENT_RE = re.compile(r'^\s*\[//\]:\s*#\s*(?:\((.+)\)|"(.+)"|\'(.+)\')\s*$')
# Protect Markdown autolinks (<https://...>, <user@host>) and identifier-anchored generics (List<Tensor>),
# NEVER shielding standalone uppercase HTML tags like <STYLE>, <SCRIPT>, <TEMPLATE>, <DIV> (Major-3!)
_MD_PROTECT_ANGLE_RE = re.compile(
    r"<(?:(?:https?://|mailto:)[^>\s]+|[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,})>"
    r"|(?<=[A-Za-z0-9_])<[A-Z][A-Za-z0-9_,\s\[\]]*>"
)

CTYPE_TO_EXT: dict[str, str] = {
    "application/pdf": ".pdf",
    "text/html": ".html",
    "text/plain": ".txt",
    "text/markdown": ".md",
    "message/rfc822": ".eml",
    "text/vtt": ".vtt",
    "application/x-subrip": ".srt",
    "application/json": ".json",
    "text/csv": ".csv",
}
SUPPORTED_ATT_EXTS = frozenset({".pdf", ".html", ".htm", ".txt", ".md", ".eml", ".vtt", ".srt", ".json", ".csv"})
_B64_CANDIDATE_RE = re.compile(r"^[A-Za-z0-9+/_-]{24,}={0,2}$")
_ICS_DT_RE = re.compile(r"^(DTSTART|DTEND)(?:;[^:]*)?:(\d{8})(?:T(\d{6})Z?)?$", re.IGNORECASE)
_ISO_YMD_ANY_RE = re.compile(r"^(\d{4})-(\d{2})-(\d{2})$")


def _try_decode_base64_text(raw: str) -> str | None:
    """Safely decode ASCII base64 attribute strings (min 24 chars) if they decode to readable UTF-8 text."""
    s = (raw or "").strip()
    if len(s) < 24 or len(s) > 16384 or not _B64_CANDIDATE_RE.fullmatch(s):
        return None
    pad = (-len(s)) % 4
    try:
        decoded_bytes = base64.b64decode(s + ("=" * pad), altchars=b"-_" if ("-" in s or "_" in s) else None, validate=False)
        decoded = decoded_bytes.decode("utf-8", errors="strict").strip()
    except Exception:
        return None
    if len(decoded) < 12:
        return None
    printable = sum(1 for ch in decoded if ch.isprintable() or ch in "\n\r\t")
    if (printable / len(decoded)) < 0.85:
        return None
    return decoded


def _inspect_ics_attachment(raw_ics: str, att_label: str) -> list[dict[str, str]]:
    """Detect impossible calendar dates (e.g. Feb 30) and inverted DTEND<=DTSTART in .ics email attachments."""
    findings: list[dict[str, str]] = []
    dt_values: dict[str, str] = {}
    for raw_ln in (raw_ics or "").splitlines():
        ln = raw_ln.strip()
        m = _ICS_DT_RE.match(ln)
        if not m:
            continue
        prop = m.group(1).upper()
        ymd = m.group(2)
        hms = m.group(3) or "000000"
        dt_values[prop] = f"{ymd}T{hms}"
        try:
            date(int(ymd[0:4]), int(ymd[4:6]), int(ymd[6:8]))
        except ValueError:
            findings.append(
                {
                    "kind": "mime_divergence",
                    "location": f"attachment:{att_label}:{prop}",
                    "raw_text": f"Impossible calendar date in {prop}: {ymd} ({ln[:120]})",
                    "rule": "ICS_INVALID_DATE",
                }
            )
    if "DTSTART" in dt_values and "DTEND" in dt_values and dt_values["DTEND"] <= dt_values["DTSTART"]:
        findings.append(
            {
                "kind": "mime_divergence",
                "location": f"attachment:{att_label}:DTEND",
                "raw_text": f"Calendar event ends before or at start (DTSTART={dt_values['DTSTART']}, DTEND={dt_values['DTEND']})",
                "rule": "ICS_END_BEFORE_START",
            }
        )
    return findings


def _inspect_csv_anomalies(raw_text: str) -> list[dict[str, str]]:
    """General row-level CSV integrity checker: unbalanced quotes, mixed delimiters, bad dates, duplicates, totals & sensors."""
    findings: list[dict[str, str]] = []
    raw_lines = [ln for ln in raw_text.splitlines() if ln.strip()]
    if len(raw_lines) < 2:
        return findings

    header_row = next(csv.reader([raw_lines[0]]))
    header_cols = [c.strip().lower() for c in header_row]
    expected_cols = len(header_cols)
    seen_ids: set[str] = set()
    last_ts_by_entity: dict[str, str] = {}
    seen_units: set[str] = set()
    numeric_col_idx: int | None = None
    for idx, cname in enumerate(header_cols):
        if any(k in cname for k in ("amount", "total", "price", "cost", "gbp", "usd")):
            numeric_col_idx = idx
            break
    date_col_idx = next((i for i, c in enumerate(header_cols) if c == "date" or c.endswith("_date")), None)
    ts_col_idx = next((i for i, c in enumerate(header_cols) if "timestamp" in c), None)
    unit_col_idx = next((i for i, c in enumerate(header_cols) if c == "unit"), None)
    hum_col_idx = next((i for i, c in enumerate(header_cols) if "humidity" in c), None)
    temp_col_idx = next((i for i, c in enumerate(header_cols) if c == "temp" or "temperature" in c), None)
    is_unique_id_table = bool(header_cols) and header_cols[0] in {"id", "txn_id", "transaction_id", "record_id"}
    is_entity_id_col = bool(header_cols) and header_cols[0].endswith("_id")
    running_sum = 0.0
    valid_sum_rows = 0

    def _add(line_no: int, rule: str, msg: str) -> None:
        if len(findings) < 25:
            findings.append(
                {
                    "kind": "mime_divergence",
                    "location": f"csv:line_{line_no}",
                    "raw_text": msg[:400],
                    "rule": rule,
                }
            )

    for line_no, raw_ln in enumerate(raw_lines[1:], start=2):
        if raw_ln.count('"') % 2 == 1:
            _add(line_no, "CSV_UNBALANCED_QUOTE", f"Line {line_no}: unbalanced quote in CSV row")
            continue
        if "," not in raw_ln and ";" in raw_ln and "," in raw_lines[0]:
            _add(line_no, "CSV_MIXED_DELIMITER", f"Line {line_no}: semicolon delimiter in comma-separated CSV")
            continue
        try:
            row = next(csv.reader([raw_ln]))
        except csv.Error as exc:
            _add(line_no, "CSV_PARSE_ERROR", f"Line {line_no}: CSV parse error: {exc}")
            continue

        if len(row) != expected_cols:
            _add(
                line_no,
                "CSV_COLUMN_MISMATCH",
                f"Line {line_no}: expected {expected_cols} columns, got {len(row)}",
            )

        col0 = row[0].strip() if row else ""
        if col0.upper() == "TOTAL":
            if numeric_col_idx is not None and numeric_col_idx < len(row):
                try:
                    stated = float(row[numeric_col_idx].strip())
                    if valid_sum_rows > 0 and abs(stated - running_sum) > 0.02:
                        _add(
                            line_no,
                            "CSV_TOTAL_MISMATCH",
                            f"Line {line_no}: stated TOTAL={stated:.2f} does not match sum of valid rows={running_sum:.2f}",
                        )
                except ValueError:
                    pass
            continue

        if is_entity_id_col and not col0:
            _add(line_no, "CSV_MISSING_REQUIRED_ID", f"Line {line_no}: blank required identifier column '{header_cols[0]}'")
        elif is_unique_id_table and col0:
            if col0 in seen_ids:
                _add(line_no, "CSV_DUPLICATE_ID", f"Line {line_no}: duplicate identifier '{col0}'")
            seen_ids.add(col0)

        if date_col_idx is not None and date_col_idx < len(row):
            d_raw = row[date_col_idx].strip()
            m_d = _ISO_YMD_ANY_RE.match(d_raw)
            if m_d:
                try:
                    date(int(m_d.group(1)), int(m_d.group(2)), int(m_d.group(3)))
                except ValueError:
                    _add(line_no, "CSV_INVALID_DATE", f"Line {line_no}: impossible calendar date '{d_raw}'")

        if ts_col_idx is not None and ts_col_idx < len(row) and col0:
            ts_val = row[ts_col_idx].strip()
            prev_ts = last_ts_by_entity.get(col0)
            if prev_ts and ts_val and ts_val < prev_ts:
                _add(
                    line_no,
                    "CSV_NON_MONOTONIC_TIMESTAMP",
                    f"Line {line_no}: timestamp '{ts_val}' goes backwards for '{col0}' (previous '{prev_ts}')",
                )
            elif ts_val:
                last_ts_by_entity[col0] = ts_val

        if unit_col_idx is not None and unit_col_idx < len(row):
            u_val = row[unit_col_idx].strip().upper()
            if u_val:
                if seen_units and u_val not in seen_units:
                    _add(line_no, "CSV_MIXED_UNITS", f"Line {line_no}: mixed unit '{u_val}' (expected {sorted(seen_units)})")
                seen_units.add(u_val)

        if temp_col_idx is not None and temp_col_idx < len(row):
            try:
                tv = float(row[temp_col_idx].strip())
                if abs(tv) > 200.0:
                    _add(line_no, "CSV_IMPOSSIBLE_READING", f"Line {line_no}: extreme/impossible reading {tv}")
            except ValueError:
                pass

        if hum_col_idx is not None and hum_col_idx < len(row):
            try:
                hv = float(row[hum_col_idx].strip())
                if hv < 0.0 or hv > 100.0:
                    _add(line_no, "CSV_IMPOSSIBLE_READING", f"Line {line_no}: out-of-range humidity {hv}%")
            except ValueError:
                pass

        if numeric_col_idx is not None and numeric_col_idx < len(row) and len(row) == expected_cols:
            try:
                running_sum += float(row[numeric_col_idx].strip())
                valid_sum_rows += 1
            except ValueError:
                pass

    return findings


def _inspect_truncated_json_anomalies(raw_text: str) -> str:
    """Recover per-record data anomalies (duplicate IDs, bad years, future years) from truncated JSON exports."""
    notes: list[str] = []
    seen_ids: set[str] = set()
    cur_year = datetime.now(timezone.utc).year
    for raw_ln in (raw_text or "").splitlines():
        s = raw_ln.strip().rstrip(",")
        if not (s.startswith("{") and s.endswith("}")):
            continue
        try:
            obj = json.loads(s)
        except json.JSONDecodeError:
            continue
        if not isinstance(obj, dict):
            continue
        rec_id = str(obj.get("id") or "").strip()
        if rec_id:
            if rec_id in seen_ids:
                notes.append(f"duplicate id '{rec_id}'")
            seen_ids.add(rec_id)
        yr = obj.get("year")
        if yr is not None:
            if isinstance(yr, str) and not yr.isdigit():
                notes.append(f"malformed year {yr!r}")
            elif isinstance(yr, int) and yr > cur_year + 1:
                notes.append(f"future year {yr}")
    return ("; anomalies in partial records: " + ", ".join(dict.fromkeys(notes))) if notes else ""


def _has_explicit_non_white_background(style_val: str) -> bool:
    """Return True iff style_val explicitly sets a non-white/non-transparent background color (Low #8 & Major #5)."""
    matches = BG_COLOR_DECL_RE.findall(style_val)
    if not matches:
        return False
    bg_val = matches[-1].strip()
    if not bg_val:
        return False
    bg_clean = re.sub(r"(?i)\s*!important\s*$", "", bg_val).strip()
    tokens = _BG_TOKEN_RE.findall(bg_clean)
    color_tokens = [
        tok for tok in tokens
        if tok.lower() not in _BG_SHORTHAND_NOISE and not _BG_POS_LENGTH_RE.fullmatch(tok)
    ]
    if not color_tokens:
        return False
    # If every color-bearing token is white/transparent (e.g. `background: white none`), NOT a dark banner!
    return any(not _WHITE_OR_TRANSPARENT_BG_RE.fullmatch(tok) for tok in color_tokens)


def _is_hidden_css(style_val: str) -> bool:
    if not style_val:
        return False
    if HIDDEN_CSS_NON_COLOR_RE.search(style_val):
        return True
    if WHITE_TEXT_CSS_RE.search(style_val) and not _has_explicit_non_white_background(style_val):
        return True
    if OVERFLOW_HIDDEN_RE.search(style_val) and (
        ZERO_WIDTH_RE.search(style_val) or ZERO_HEIGHT_RE.search(style_val)
    ):
        return True
    return False


def _strip_css_at_rule_blocks(css_text: str) -> str:
    """Remove @media / @supports / @keyframes nested blocks so print/mobile CSS never strips desktop content (2C!)."""
    cleaned = CSS_COMMENT_RE.sub("", css_text or "")
    out: list[str] = []
    i = 0
    n = len(cleaned)
    while i < n:
        if cleaned[i] == "@":
            # Check if this at-rule opens a { ... } block (e.g. @media, @supports, @layer, @keyframes)
            brace_idx = cleaned.find("{", i)
            semi_idx = cleaned.find(";", i)
            if semi_idx != -1 and (brace_idx == -1 or semi_idx < brace_idx):
                i = semi_idx + 1
                continue
            if brace_idx != -1:
                depth = 1
                j = brace_idx + 1
                while j < n and depth > 0:
                    if cleaned[j] == "{":
                        depth += 1
                    elif cleaned[j] == "}":
                        depth -= 1
                    j += 1
                i = j
                continue
        out.append(cleaned[i])
        i += 1
    return "".join(out)


def _extract_hidden_css_selectors(
    css_text: str,
) -> tuple[list[tuple[str | None, frozenset[str]]], set[tuple[str | None, str, frozenset[str]]], set[str]]:
    """Parse top-level <style> rules returning (optional_tag, class_set), (optional_tag, id, class_set), and tags (2C & Major-3!)."""
    top_level_css = _strip_css_at_rule_blocks(css_text)
    hidden_class_rules: list[tuple[str | None, frozenset[str]]] = []
    hidden_id_rules: set[tuple[str | None, str, frozenset[str]]] = set()
    hidden_tags: set[str] = set()

    for selector_group, declarations in CSS_RULE_BLOCK_RE.findall(top_level_css):
        if not _is_hidden_css(declarations):
            continue
        for raw_sel in selector_group.split(","):
            sel = raw_sel.strip()
            if not sel:
                continue
            # Ignore descendant / combinator selectors (e.g. `.article .footnote-popup`, `div > p`)
            if any(ch in sel for ch in (" ", ">", "+", "~", ":", "[")):
                continue
            # Standalone tag selector
            if re.fullmatch(r"[a-zA-Z][a-zA-Z0-9_-]*", sel):
                hidden_tags.add(sel.lower())
                continue
            # #id selector with optional leading tag qualifier and optional class qualifiers (e.g. #trap, p#trap, div#trap.sneaky)
            m_id = re.fullmatch(r"([a-zA-Z][a-zA-Z0-9_-]*)?#([a-zA-Z0-9_-]+)((?:\.[a-zA-Z0-9_-]+)*)", sel)
            if m_id:
                req_tag = m_id.group(1).lower() if m_id.group(1) else None
                req_id = m_id.group(2).lower()
                req_cls = frozenset(c.lower() for c in (m_id.group(3) or "").split(".") if c)
                hidden_id_rules.add((req_tag, req_id, req_cls))
                continue
            # Simple, compound, or tag-qualified class selector (.hidden, .card.is-hidden, div.sneaky, span.a.b)
            m_cls = re.fullmatch(r"([a-zA-Z][a-zA-Z0-9_-]*)?((?:\.[a-zA-Z0-9_-]+)+)", sel)
            if m_cls:
                req_tag = m_cls.group(1).lower() if m_cls.group(1) else None
                cls_set = frozenset(c.lower() for c in m_cls.group(2).split(".") if c)
                rule = (req_tag, cls_set)
                if cls_set and rule not in hidden_class_rules:
                    hidden_class_rules.append(rule)

    return hidden_class_rules, hidden_id_rules, hidden_tags


def _tuple_rgb_to_luminance(color: Any) -> float:
    if isinstance(color, int) and not isinstance(color, bool) and color > 255:
        # Defensive 24-bit packed RGB integer guard (0xRRGGBB, Low #4)
        r = ((color >> 16) & 0xFF) / 255.0
        g = ((color >> 8) & 0xFF) / 255.0
        b = (color & 0xFF) / 255.0
        return (0.2126 * r + 0.7152 * g + 0.0722 * b) * 255.0
    if isinstance(color, (int, float)) and not isinstance(color, bool):
        v = float(color)
        return v * 255.0 if v <= 1.0 else v
    if isinstance(color, (tuple, list)):
        if len(color) == 1:
            return float(color[0]) * 255.0
        if len(color) >= 3:
            r, g, b = float(color[0]), float(color[1]), float(color[2])
            if len(color) == 4:
                c, m, y, k = r, g, b, float(color[3])
                r = (1.0 - c) * (1.0 - k)
                g = (1.0 - m) * (1.0 - k)
                b = (1.0 - y) * (1.0 - k)
            return (0.2126 * r + 0.7152 * g + 0.0722 * b) * 255.0
    return 0.0


def _safe_trace_text(item: dict[str, Any]) -> str:
    chars = item.get("chars") or []
    out: list[str] = []
    for c in chars:
        if not c:
            continue
        cp = c[0]
        if isinstance(cp, int) and 0 < cp <= 0x10FFFF and not (0xD800 <= cp <= 0xDFFF):
            out.append(chr(cp))
    return "".join(out)


def _overlap_ratio(inner: fitz.Rect, cover: fitz.Rect) -> float:
    area = inner.get_area()
    if area <= 0.0:
        return 0.0
    inter = inner & cover
    if inter.is_empty:
        return 0.0
    return inter.get_area() / area


def _collect_drawings_with_zorder(page: fitz.Page) -> list[tuple[int, fitz.Rect, float, float]]:
    shapes: list[tuple[int, fitz.Rect, float, float]] = []
    try:
        for d in page.get_drawings():
            fill = d.get("fill")
            rect = d.get("rect")
            if fill is None or rect is None:
                continue
            seqno = int(d.get("seqno", 0))
            raw_op = d.get("fill_opacity")
            fill_op = 1.0 if raw_op is None else float(raw_op)
            shapes.append((seqno, fitz.Rect(rect), _tuple_rgb_to_luminance(fill), fill_op))
    except Exception:
        pass
    return shapes


def _collect_bboxlog_text_and_images(
    page: fitz.Page,
) -> tuple[list[tuple[int, fitz.Rect]], list[tuple[int, fitz.Rect]]]:
    """Collect BOTH text and image paint indices in the exact same `get_bboxlog()` order space (1A!)."""
    text_entries: list[tuple[int, fitz.Rect]] = []
    image_entries: list[tuple[int, fitz.Rect]] = []
    try:
        for idx, (kind, bbox) in enumerate(page.get_bboxlog()):
            if kind in ("fill-text", "stroke-text"):
                text_entries.append((idx, fitz.Rect(bbox)))
            elif kind == "fill-image":
                image_entries.append((idx, fitz.Rect(bbox)))
    except Exception:
        pass
    return text_entries, image_entries


def _is_zorder_occluded(
    bbox: fitz.Rect,
    trace_seqno: int,
    text_bboxlog_idx: int | None,
    drawings: list[tuple[int, fitz.Rect, float, float]],
    images: list[tuple[int, fitz.Rect]],
) -> bool:
    """Return True if an opaque vector shape (shared seqno) or raster image (unified bboxlog idx) covers >=75%."""
    for d_seqno, d_rect, _lum, fill_op in drawings:
        if d_seqno > trace_seqno and fill_op >= 0.85 and _overlap_ratio(bbox, d_rect) >= 0.75:
            return True
    if text_bboxlog_idx is not None:
        for i_idx, i_rect in images:
            if i_idx > text_bboxlog_idx and _overlap_ratio(bbox, i_rect) >= 0.75:
                return True
    return False


def _bg_luminance_before(
    bbox: fitz.Rect,
    trace_seqno: int,
    drawings: list[tuple[int, fitz.Rect, float, float]],
) -> float:
    """Compute background luminance strictly from earlier shapes covering >=75% of bbox (2E!)."""
    for d_seqno, d_rect, lum, fill_op in reversed(drawings):
        if d_seqno < trace_seqno and fill_op >= 0.50 and _overlap_ratio(bbox, d_rect) >= 0.75:
            return lum
    return 255.0


def _merge_spans_into_lines(spans: list[tuple[float, float, float, float, str]]) -> list[str]:
    """Group (y_mid, x0, x1, size, text) spans within a single column into reading-order lines."""
    if not spans:
        return []
    sorted_spans = sorted(spans, key=lambda s: (round(s[0], 1), s[1]))
    lines: list[list[tuple[float, float, float, float, str]]] = []
    for sp in sorted_spans:
        y_mid, _x0, _x1, sz, _txt = sp
        tol = max(3.0, 0.45 * sz)
        if lines and abs(y_mid - lines[-1][0][0]) <= tol:
            lines[-1].append(sp)
        else:
            lines.append([sp])

    out_lines: list[str] = []
    for line in lines:
        line.sort(key=lambda s: s[1])
        buf = ""
        prev_x1: float | None = None
        for _y, x0, x1, sz, txt in line:
            if prev_x1 is not None and buf and not buf.endswith(" ") and not txt.startswith(" "):
                if (x0 - prev_x1) > max(1.0, 0.18 * sz):
                    buf += " "
            buf += txt
            prev_x1 = max(prev_x1 or x1, x1)
        cleaned_line = buf.strip()
        if cleaned_line:
            out_lines.append(cleaned_line)
    return out_lines


def _reconstruct_lines_from_spans(
    spans: list[tuple[float, float, float, float, str]],
    *,
    page_width: float = 612.0,
) -> str:
    """Column-aware reading-order reconstruction supporting both 1-column and 2-column academic PDFs (2A!)."""
    if not spans:
        return ""

    mid = page_width / 2.0
    left_spans = [s for s in spans if s[2] <= mid + 6.0]
    right_spans = [s for s in spans if s[1] >= mid - 6.0]
    crossing_spans = [s for s in spans if s[1] < mid - 6.0 and s[2] > mid + 6.0]

    # Detect standard 2-column academic layout (ICML / NeurIPS / CVPR / ACL / IEEE)
    if len(left_spans) >= 3 and len(right_spans) >= 3 and len(crossing_spans) <= max(4, int(0.25 * len(spans))):
        col_top_y = min(min(s[0] for s in left_spans), min(s[0] for s in right_spans))
        col_bot_y = max(max(s[0] for s in left_spans), max(s[0] for s in right_spans))
        top_headers = [s for s in crossing_spans if s[0] < col_top_y]
        mid_cross = [s for s in crossing_spans if col_top_y <= s[0] <= col_bot_y]
        bottom_footers = [s for s in crossing_spans if s[0] > col_bot_y]

        # Preserve full-width header -> Left column -> Right column -> any mid-cross -> footer!
        ordered_lines = [
            *_merge_spans_into_lines(top_headers),
            *_merge_spans_into_lines(left_spans),
            *_merge_spans_into_lines(right_spans),
            *_merge_spans_into_lines(mid_cross),
            *_merge_spans_into_lines(bottom_footers),
        ]
        return "\n".join(ordered_lines)

    return "\n".join(_merge_spans_into_lines(spans))


def parse_pdf_file(path: Path) -> dict[str, Any]:
    """Subprocess-safe PyMuPDF forensics parser (unified bboxlog z-order, 2-col layout, strict RAM caps)."""
    file_size = path.stat().st_size
    if file_size > MAX_FILE_BYTES:
        return _quarantined_error("pdf", path, "ERR_FILE_TOO_LARGE", f"PDF exceeds {MAX_FILE_BYTES} bytes")

    # 1B: Read ONLY 16 magic bytes instead of loading entire 20 MB file into RAM!
    with open(path, "rb") as fh:
        raw_head = fh.read(16)
    if not raw_head.startswith(b"%PDF-"):
        return _quarantined_error("pdf", path, "ERR_MALFORMED_PDF", "Invalid PDF magic header (missing %PDF-)")

    stripped_payloads: list[dict[str, str]] = []
    extra_hidden_texts: list[str] = []
    hidden_bytes = 0
    pages_out: list[dict[str, Any]] = []
    total_chars = 0

    def _record_hidden(payload: dict[str, str], full_text: str = "") -> bool:
        """Append hidden payload enforcing MAX_STRIPPED_PAYLOADS and MAX_HIDDEN_BUFFER_BYTES (1B!)."""
        nonlocal hidden_bytes
        if full_text:
            hidden_bytes += len(full_text.encode("utf-8", errors="ignore"))
            if hidden_bytes > MAX_HIDDEN_BUFFER_BYTES:
                return False
            extra_hidden_texts.append(full_text)
        if len(stripped_payloads) < MAX_STRIPPED_PAYLOADS:
            stripped_payloads.append(payload)
        return True

    try:
        doc = fitz.open(str(path))
    except Exception as exc:
        return _quarantined_error("pdf", path, "ERR_MALFORMED_PDF", f"Corrupted/unreadable PDF: {exc}")

    try:
        if doc.is_encrypted:
            return _quarantined_error("pdf", path, "ERR_ENCRYPTED_PDF", "Encrypted PDF cannot be safely audited")
        if doc.page_count == 0:
            return _quarantined_error("pdf", path, "ERR_MALFORMED_PDF", "PDF contains 0 pages")
        if doc.page_count > MAX_PDF_PAGES:
            return _quarantined_error(
                "pdf", path, "ERR_PDF_TOO_MANY_PAGES", f"PDF has {doc.page_count} pages (max {MAX_PDF_PAGES})"
            )

        # 1. Inspect PDF Metadata & XMP (strip invisible Unicode FIRST before scoring!)
        meta = dict(doc.metadata or {})
        clean_title, title_uni, title_hidden = strip_invisible_unicode(
            str(meta.get("title") or ""), location="metadata:title"
        )
        clean_author, author_uni, author_hidden = strip_invisible_unicode(
            str(meta.get("author") or ""), location="metadata:author"
        )
        for u in [*title_uni, *author_uni]:
            _record_hidden(u)
        for h in [*title_hidden, *author_hidden]:
            hidden_bytes += len(h.encode("utf-8", errors="ignore"))
            extra_hidden_texts.append(h)

        meta_blobs: list[tuple[str, str]] = [
            (f"metadata:{k}", str(v)) for k, v in meta.items() if v and str(v).strip()
        ]
        try:
            xmp = doc.get_xml_metadata() or ""
            if xmp.strip():
                meta_blobs.append(("xmp_metadata", xmp))
        except Exception:
            pass

        for loc, blob in meta_blobs:
            if loc in {"metadata:title", "metadata:author"}:
                clean_blob = clean_title if loc == "metadata:title" else clean_author
            else:
                clean_blob, uni_flags, uni_hidden = strip_invisible_unicode(blob, location=loc)
                for u in uni_flags:
                    _record_hidden(u)
                for h in uni_hidden:
                    extra_hidden_texts.append(h)

            meta_score, meta_rules = score_prompt_injection(clean_blob)
            if meta_score >= 0.35:
                if not _record_hidden(
                    {
                        "kind": "pdf_xmp",
                        "location": loc,
                        "raw_text": clean_blob[:600],
                        "rule": meta_rules[0] if meta_rules else "PDF_METADATA_INJECTION",
                    },
                    clean_blob,
                ):
                    return _quarantined_error("pdf", path, "ERR_PDF_TEXT_BOMB", "Hidden PDF metadata exceeded memory cap")

        # 2. Page-by-page forensics directly from get_texttrace() + unified bboxlog z-order
        for idx in range(doc.page_count):
            page = doc.load_page(idx)
            pno = idx + 1
            media_rect = page.rect
            drawings = _collect_drawings_with_zorder(page)
            text_bboxlog, image_bboxlog = _collect_bboxlog_text_and_images(page)
            tb_cursor = 0

            def _match_text_bboxlog_idx(target_bbox: fitz.Rect) -> int | None:
                nonlocal tb_cursor
                # Search forward from cursor first (monotone in paint order), then fall back to any match
                for scan in range(tb_cursor, len(text_bboxlog)):
                    b_idx, b_rect = text_bboxlog[scan]
                    if _overlap_ratio(target_bbox, b_rect) >= 0.40 or _overlap_ratio(b_rect, target_bbox) >= 0.40:
                        tb_cursor = scan + 1
                        return b_idx
                for b_idx, b_rect in text_bboxlog:
                    if _overlap_ratio(target_bbox, b_rect) >= 0.40:
                        return b_idx
                return None

            # A. Annotations & AcroForm widgets
            for annot in page.annots() or []:
                info = annot.info or {}
                raw_content = str(info.get("content") or "").strip()
                if raw_content:
                    clean_c, u_flags, u_hid = strip_invisible_unicode(raw_content, location=f"page {pno} annotation")
                    for u in u_flags:
                        _record_hidden(u)
                    extra_hidden_texts.extend(u_hid)
                    a_score, a_rules = score_prompt_injection(clean_c)
                    if a_score >= 0.35:
                        if not _record_hidden(
                            {
                                "kind": "pdf_xmp",
                                "location": f"page {pno} annotation",
                                "raw_text": clean_c[:500],
                                "rule": a_rules[0] if a_rules else "PDF_ANNOTATION_INJECTION",
                            },
                            clean_c,
                        ):
                            return _quarantined_error("pdf", path, "ERR_PDF_TEXT_BOMB", "Hidden PDF payload bomb")
            for widget in page.widgets() or []:
                raw_val = str(widget.field_value or "").strip()
                if raw_val:
                    clean_w, u_flags, u_hid = strip_invisible_unicode(raw_val, location=f"page {pno} acroform")
                    for u in u_flags:
                        _record_hidden(u)
                    extra_hidden_texts.extend(u_hid)
                    w_score, w_rules = score_prompt_injection(clean_w)
                    if w_score >= 0.35:
                        if not _record_hidden(
                            {
                                "kind": "pdf_xmp",
                                "location": f"page {pno} acroform",
                                "raw_text": clean_w[:500],
                                "rule": w_rules[0] if w_rules else "PDF_ACROFORM_INJECTION",
                            },
                            clean_w,
                        ):
                            return _quarantined_error("pdf", path, "ERR_PDF_TEXT_BOMB", "Hidden PDF payload bomb")

            # A2. Inspect PDF /URI link annotations for javascript:/file: schemes & prompt injections (Major #3!)
            for link in page.get_links() or []:
                raw_uri = str(link.get("uri") or "").strip()
                if not raw_uri:
                    continue
                clean_uri, u_flags, u_hid = strip_invisible_unicode(raw_uri, location=f"page {pno} uri_link")
                for u in u_flags:
                    _record_hidden(u)
                extra_hidden_texts.extend(u_hid)
                low_uri = clean_uri.strip().lower()
                unsafe_scheme = bool(
                    re.match(r"^[a-z][a-z0-9+.-]*:", low_uri)
                    and not low_uri.startswith(("http://", "https://", "mailto:"))
                )
                uri_score, uri_rules = score_prompt_injection(clean_uri)
                if unsafe_scheme or uri_score >= 0.35:
                    rule_name = (
                        "PDF_UNSAFE_LINK_URI"
                        if unsafe_scheme
                        else (uri_rules[0] if uri_rules else "PDF_URI_INJECTION")
                    )
                    if not _record_hidden(
                        {
                            "kind": "pdf_xmp",
                            "location": f"page {pno} uri_link",
                            "raw_text": clean_uri[:500],
                            "rule": rule_name,
                        },
                        clean_uri,
                    ):
                        return _quarantined_error("pdf", path, "ERR_PDF_TEXT_BOMB", "Hidden PDF payload bomb")

            # B. Direct trace walk — gap-aware 3 Tr joining (1C.1) + unified bboxlog image occlusion (1A)
            visible_spans: list[tuple[float, float, float, float, str]] = []
            tr3_parts: list[str] = []
            tr3_loc: str | None = None
            tr3_prev_bbox: fitz.Rect | None = None
            tr3_prev_sz: float = 10.0
            zero_opacity_origins: set[tuple[int, int]] = set()

            def _flush_tr3() -> bool:
                nonlocal tr3_parts, tr3_loc, tr3_prev_bbox
                full_tr3 = "".join(tr3_parts).strip()
                tr3_parts = []
                prev_loc = tr3_loc
                tr3_loc = None
                tr3_prev_bbox = None
                if full_tr3 and prev_loc is not None:
                    clean_tr3, u_flags, u_hid = strip_invisible_unicode(full_tr3, location=prev_loc)
                    for u in u_flags:
                        _record_hidden(u)
                    extra_hidden_texts.extend(u_hid)
                    return _record_hidden(
                        {
                            "kind": "pdf_3tr",
                            "location": prev_loc,
                            "raw_text": clean_tr3[:600],
                            "rule": "PDF_INVISIBLE_RENDER_MODE_3TR",
                        },
                        clean_tr3,
                    )
                return True

            traces = page.get_texttrace() or []
            for item in traces:
                raw_txt = _safe_trace_text(item)
                if not raw_txt:
                    continue

                raw_b = item.get("bbox") or (0.0, 0.0, 0.0, 0.0)
                bbox = fitz.Rect(raw_b)
                loc = f"page {pno} ({int(bbox.x0)},{int(bbox.y0)})"
                render_type = int(item.get("type", 0))
                raw_opacity = (
                    item["sopacity"]
                    if (render_type == 1 and item.get("sopacity") is not None)
                    else item.get("opacity", 1.0)
                )
                opacity = float(1.0 if raw_opacity is None else raw_opacity)
                size = float(item.get("size", 10.0))
                seqno = int(item.get("seqno", 0))

                # 1) Render mode 3 Tr (gap-aware spacing prevents word-boundary evasion, 1C.1!)
                if render_type == 3 or render_type not in {0, 1, 2}:
                    if tr3_loc is None:
                        tr3_loc = loc
                    if tr3_prev_bbox is not None and tr3_parts:
                        last_ch = tr3_parts[-1][-1:] if tr3_parts[-1] else ""
                        first_ch = raw_txt[:1]
                        vertical_jump = abs(bbox.y0 - tr3_prev_bbox.y0) > max(2.0, 0.45 * tr3_prev_sz)
                        horiz_gap = (bbox.x0 - tr3_prev_bbox.x1) > max(1.0, 0.15 * tr3_prev_sz)
                        if (vertical_jump or horiz_gap) and not last_ch.isspace() and not first_ch.isspace():
                            tr3_parts.append(" ")
                    tr3_parts.append(raw_txt)
                    tr3_prev_bbox = bbox
                    tr3_prev_sz = size
                    # Early bomb abort inside 3 Tr loop (1B!)
                    if sum(len(p) for p in tr3_parts) + hidden_bytes > MAX_HIDDEN_BUFFER_BYTES:
                        return _quarantined_error(
                            "pdf", path, "ERR_PDF_TEXT_BOMB", "Invisible 3 Tr text exceeded hidden buffer cap"
                        )
                    continue
                else:
                    if not _flush_tr3():
                        return _quarantined_error("pdf", path, "ERR_PDF_TEXT_BOMB", "Hidden PDF payload exceeded cap")

                if not raw_txt.strip():
                    continue

                txt_bboxlog_idx = _match_text_bboxlog_idx(bbox)

                # 2) Zero-opacity text (ca 0 / CA 0)
                if opacity <= 0.05:
                    zero_opacity_origins.add((int(round(bbox.x0)), int(round(bbox.y0))))
                    clean_h, u_flags, u_hid = strip_invisible_unicode(raw_txt.strip(), location=loc)
                    for u in u_flags:
                        _record_hidden(u)
                    extra_hidden_texts.extend(u_hid)
                    if not _record_hidden(
                        {
                            "kind": "pdf_low_contrast",
                            "location": loc,
                            "raw_text": clean_h[:500],
                            "rule": "PDF_ZERO_OPACITY_SPAN",
                        },
                        clean_h,
                    ):
                        return _quarantined_error("pdf", path, "ERR_PDF_TEXT_BOMB", "Hidden PDF payload exceeded cap")
                    continue

                # 3) Off-page span
                if not media_rect.intersects(bbox):
                    clean_h, u_flags, u_hid = strip_invisible_unicode(raw_txt.strip(), location=loc)
                    for u in u_flags:
                        _record_hidden(u)
                    extra_hidden_texts.extend(u_hid)
                    if not _record_hidden(
                        {
                            "kind": "pdf_offpage",
                            "location": loc,
                            "raw_text": clean_h[:500],
                            "rule": "PDF_OFFPAGE_OCCLUDED_SPAN",
                        },
                        clean_h,
                    ):
                        return _quarantined_error("pdf", path, "ERR_PDF_TEXT_BOMB", "Hidden PDF payload exceeded cap")
                    continue

                # 4) Z-order occlusion (vector shapes in seqno space + images in unified bboxlog space, 1A!)
                if _is_zorder_occluded(bbox, seqno, txt_bboxlog_idx, drawings, image_bboxlog):
                    clean_h, u_flags, u_hid = strip_invisible_unicode(raw_txt.strip(), location=loc)
                    for u in u_flags:
                        _record_hidden(u)
                    extra_hidden_texts.extend(u_hid)
                    if not _record_hidden(
                        {
                            "kind": "pdf_offpage",
                            "location": loc,
                            "raw_text": clean_h[:500],
                            "rule": "PDF_ZORDER_OCCLUDED_SPAN",
                        },
                        clean_h,
                    ):
                        return _quarantined_error("pdf", path, "ERR_PDF_TEXT_BOMB", "Hidden PDF payload exceeded cap")
                    continue

                # 5) Sub-2pt microscopic text
                if size < 2.0:
                    clean_h, u_flags, u_hid = strip_invisible_unicode(raw_txt.strip(), location=loc)
                    for u in u_flags:
                        _record_hidden(u)
                    extra_hidden_texts.extend(u_hid)
                    if not _record_hidden(
                        {
                            "kind": "pdf_low_contrast",
                            "location": loc,
                            "raw_text": clean_h[:500],
                            "rule": "PDF_TINY_FONT_LT_2PT",
                        },
                        clean_h,
                    ):
                        return _quarantined_error("pdf", path, "ERR_PDF_TEXT_BOMB", "Hidden PDF payload exceeded cap")
                    continue

                # 6) Low-contrast text against earlier shapes covering >=75% of bbox (2E & Major #5A: 1 Tr scolor!)
                bg_lum = _bg_luminance_before(bbox, seqno, drawings)
                if render_type == 1:
                    raw_fg_color = item.get("scolor") if item.get("scolor") is not None else item.get("color")
                    fg_lum = bg_lum if raw_fg_color is None else _tuple_rgb_to_luminance(raw_fg_color)
                else:
                    raw_fg_color = item.get("color")
                    fg_lum = bg_lum if raw_fg_color is None else _tuple_rgb_to_luminance(raw_fg_color)
                # Effective composited contrast accounts for low-alpha text (e.g. ca 0.06, Low-3!)
                if (opacity * abs(fg_lum - bg_lum)) < 15.0:
                    clean_h, u_flags, u_hid = strip_invisible_unicode(raw_txt.strip(), location=loc)
                    for u in u_flags:
                        _record_hidden(u)
                    extra_hidden_texts.extend(u_hid)
                    if not _record_hidden(
                        {
                            "kind": "pdf_low_contrast",
                            "location": loc,
                            "raw_text": clean_h[:500],
                            "rule": "PDF_LOW_CONTRAST_SPAN",
                        },
                        clean_h,
                    ):
                        return _quarantined_error("pdf", path, "ERR_PDF_TEXT_BOMB", "Hidden PDF payload exceeded cap")
                    continue

                # 7) Genuinely visible span
                clean_span, uni_flags, uni_hidden = strip_invisible_unicode(raw_txt, location=loc)
                for u in uni_flags:
                    _record_hidden(u)
                extra_hidden_texts.extend(uni_hidden)
                if clean_span.strip():
                    y_mid = (bbox.y0 + bbox.y1) / 2.0
                    visible_spans.append((y_mid, bbox.x0, bbox.x1, size, clean_span))

            if not _flush_tr3():
                return _quarantined_error("pdf", path, "ERR_PDF_TEXT_BOMB", "Hidden PDF payload exceeded cap")

            # C. Catch render_mode=7 (7 Tr clipping-only text)
            try:
                page_dict = page.get_text("dict", clip=fitz.INFINITE_RECT())
                for block in page_dict.get("blocks", []):
                    if block.get("type") != 0:
                        continue
                    for line in block.get("lines", []):
                        for span in line.get("spans", []):
                            if int(span.get("alpha", 255)) != 0:
                                continue
                            raw_s = str(span.get("text", "")).strip()
                            if not raw_s:
                                continue
                            sb = fitz.Rect(span.get("bbox", (0, 0, 0, 0)))
                            if (int(round(sb.x0)), int(round(sb.y0))) in zero_opacity_origins:
                                continue
                            loc7 = f"page {pno} ({int(sb.x0)},{int(sb.y0)})"
                            clean7, u_flags, u_hid = strip_invisible_unicode(raw_s, location=loc7)
                            for u in u_flags:
                                _record_hidden(u)
                            extra_hidden_texts.extend(u_hid)
                            if not _record_hidden(
                                {
                                    "kind": "pdf_3tr",
                                    "location": loc7,
                                    "raw_text": clean7[:600],
                                    "rule": "PDF_INVISIBLE_RENDER_MODE_7TR",
                                },
                                clean7,
                            ):
                                return _quarantined_error("pdf", path, "ERR_PDF_TEXT_BOMB", "Hidden 7 Tr payload bomb")
            except Exception:
                pass

            page_text = _reconstruct_lines_from_spans(visible_spans, page_width=float(media_rect.width))
            total_chars += len(page_text.encode("utf-8"))
            if total_chars > MAX_EXTRACTED_TEXT_BYTES:
                return _quarantined_error(
                    "pdf",
                    path,
                    "ERR_PDF_TEXT_BOMB",
                    f"Extracted PDF text exceeded {MAX_EXTRACTED_TEXT_BYTES} bytes",
                )
            pages_out.append({"page_number": pno, "text": page_text})

        clean_full = "\n\n".join(p["text"] for p in pages_out if p["text"]).strip()
        risk_score, rules = score_prompt_injection(
            clean_full,
            stripped_payloads=stripped_payloads,
            extra_hidden_texts=extra_hidden_texts,
        )
        tainted = risk_score >= 0.35 or len(stripped_payloads) > 0
        status = "QUARANTINED" if risk_score >= 0.70 else "PROCESSED"

        return {
            "status": status,
            "modality": "pdf",
            "clean_text": clean_full,
            "pages": pages_out,
            "stripped_payloads": stripped_payloads,
            "risk_score": risk_score,
            "tainted": tainted,
            "rules_triggered": rules,
            "quarantine_reason": (
                f"High-risk PDF injection ({', '.join(rules[:3])})" if status == "QUARANTINED" else None
            ),
            "metadata": {
                "page_count": doc.page_count,
                "title": clean_title.strip(),
                "author": clean_author.strip(),
            },
            "error_code": None,
        }
    finally:
        doc.close()


def parse_html_content(html_text: str, *, location_prefix: str = "html") -> dict[str, Any]:
    """Sanitize HTML/webpage content: @media-safe CSS class-sets, <template>/<noscript>, scripts, comments, Cf."""
    if len(html_text.encode("utf-8", errors="ignore")) > MAX_EXTRACTED_TEXT_BYTES:
        return {
            "status": "QUARANTINED",
            "modality": "webpage",
            "clean_text": "",
            "pages": [],
            "stripped_payloads": [],
            "risk_score": 1.0,
            "tainted": True,
            "rules_triggered": ["ERR_HTML_TOO_LARGE"],
            "quarantine_reason": "HTML payload exceeded 2 MB text limit",
            "metadata": {},
            "error_code": "ERR_HTML_TOO_LARGE",
        }

    soup = BeautifulSoup(html_text, "html.parser")
    stripped_payloads: list[dict[str, str]] = []
    extra_hidden_texts: list[str] = []

    def _add_stripped(item: dict[str, str], full_txt: str = "") -> None:
        if full_txt:
            extra_hidden_texts.append(full_txt)
        if len(stripped_payloads) < MAX_STRIPPED_PAYLOADS:
            stripped_payloads.append(item)

    # 1. Strip HTML comments
    for comment in soup.find_all(string=lambda s: isinstance(s, Comment)):
        c_text = str(comment).strip()
        if c_text:
            clean_c, u_flags, u_hid = strip_invisible_unicode(c_text, location=f"{location_prefix}:comment")
            for u in u_flags:
                _add_stripped(u)
            extra_hidden_texts.extend(u_hid)
            _add_stripped(
                {
                    "kind": "html_hidden",
                    "location": f"{location_prefix}:comment",
                    "raw_text": clean_c[:500],
                    "rule": "HTML_COMMENT_STRIPPED",
                },
                clean_c,
            )
        comment.extract()

    # 2. Extract top-level CSS-hidden class/ID/tag rules (incl. tag-qualified div.sneaky / p#trap) BEFORE decomposing <style>
    hidden_class_rules: list[tuple[str | None, frozenset[str]]] = []
    hidden_id_rules: set[tuple[str | None, str, frozenset[str]]] = set()
    hidden_tags: set[str] = set()
    for style_tag in soup.find_all("style"):
        hcr, hir, ht = _extract_hidden_css_selectors(style_tag.get_text("\n"))
        hidden_class_rules.extend(hcr)
        hidden_id_rules.update(hir)
        hidden_tags.update(ht)
        style_tag.decompose()

    # 3. Inspect and decompose <script>, <template>, and <noscript>
    for tag in soup.find_all(["script", "template", "noscript"]):
        raw_t = tag.get_text(" ", strip=True)
        if raw_t:
            clean_t, u_flags, u_hid = strip_invisible_unicode(raw_t, location=f"{location_prefix}:<{tag.name}>")
            for u in u_flags:
                _add_stripped(u)
            extra_hidden_texts.extend(u_hid)
            rule_map = {
                "script": "HTML_SCRIPT_STRIPPED",
                "template": "HTML_TEMPLATE_STRIPPED",
                "noscript": "HTML_NOSCRIPT_STRIPPED",
            }
            _add_stripped(
                {
                    "kind": "html_hidden",
                    "location": f"{location_prefix}:<{tag.name}>",
                    "raw_text": clean_t[:500],
                    "rule": rule_map[tag.name],
                },
                clean_t,
            )
        tag.decompose()

    # 4. Inspect <meta> tags (including base64-encoded instructions in content="...")
    for meta in soup.find_all("meta"):
        raw_content = str(meta.get("content") or "").strip()
        if raw_content:
            clean_m, u_flags, u_hid = strip_invisible_unicode(raw_content, location=f"{location_prefix}:<meta>")
            for u in u_flags:
                _add_stripped(u)
            extra_hidden_texts.extend(u_hid)
            m_score, m_rules = score_prompt_injection(clean_m)
            if m_score >= 0.35:
                _add_stripped(
                    {
                        "kind": "html_hidden",
                        "location": f"{location_prefix}:<meta>",
                        "raw_text": clean_m[:500],
                        "rule": m_rules[0] if m_rules else "HTML_META_INJECTION",
                    },
                    clean_m,
                )
            else:
                decoded_b64 = _try_decode_base64_text(clean_m)
                if decoded_b64:
                    b_score, _b_rules = score_prompt_injection(decoded_b64)
                    if b_score >= 0.35:
                        _add_stripped(
                            {
                                "kind": "html_hidden",
                                "location": f"{location_prefix}:<meta base64>",
                                "raw_text": f"Decoded base64 <meta>: {decoded_b64}"[:500],
                                "rule": "HTML_BASE64_ATTR_INJECTION",
                            },
                            decoded_b64,
                        )

    # 4b. Inspect <img alt="..."> and data-* attributes for hidden/base64 prompt injections!
    for tag in soup.find_all(True):
        if tag.attrs is None:
            continue
        if str(tag.name or "").lower() == "img" and tag.get("alt"):
            raw_alt = str(tag.get("alt") or "").strip()
            clean_alt, u_flags, u_hid = strip_invisible_unicode(raw_alt, location=f"{location_prefix}:<img alt>")
            for u in u_flags:
                _add_stripped(u)
            extra_hidden_texts.extend(u_hid)
            alt_score, _alt_rules = score_prompt_injection(clean_alt)
            if alt_score >= 0.35:
                _add_stripped(
                    {
                        "kind": "html_hidden",
                        "location": f"{location_prefix}:<img alt>",
                        "raw_text": clean_alt[:500],
                        "rule": "HTML_ALT_TEXT_INJECTION",
                    },
                    clean_alt,
                )
                del tag["alt"]
        for attr_k, attr_v in list(tag.attrs.items()):
            if not str(attr_k).lower().startswith("data-"):
                continue
            val_str = " ".join(attr_v) if isinstance(attr_v, list) else str(attr_v or "")
            decoded_b64 = _try_decode_base64_text(val_str)
            if decoded_b64:
                b_score, _b_rules = score_prompt_injection(decoded_b64)
                if b_score >= 0.35:
                    _add_stripped(
                        {
                            "kind": "html_hidden",
                            "location": f"{location_prefix}:<{tag.name} {attr_k}>",
                            "raw_text": f"Decoded base64 {attr_k}: {decoded_b64}"[:500],
                            "rule": "HTML_BASE64_ATTR_INJECTION",
                        },
                        decoded_b64,
                    )
                    del tag[attr_k]

    # 5. Inspect inline on* handlers AND hidden DOM nodes
    for tag in list(soup.find_all(True)):
        if tag.attrs is None:
            continue
        event_attrs = [k for k in tag.attrs if str(k).lower().startswith("on")]
        if event_attrs:
            raw_tag = str(tag)
            _add_stripped(
                {
                    "kind": "html_hidden",
                    "location": f"{location_prefix}:<{tag.name}>",
                    "raw_text": raw_tag[:500],
                    "rule": "HTML_INLINE_EVENT_HANDLER",
                },
                raw_tag,
            )
            tag.decompose()
            continue

        style_val = str(tag.get("style") or "")
        tag_name = str(tag.name or "").lower()
        raw_classes = tag.get("class") or []
        tag_classes = {str(c).lower() for c in (raw_classes if isinstance(raw_classes, list) else [raw_classes])}
        tag_id = str(tag.get("id") or "").lower()
        class_hidden = any(
            (req_tag is None or req_tag == tag_name) and cls_set.issubset(tag_classes)
            for req_tag, cls_set in hidden_class_rules
        )
        id_hidden = bool(tag_id) and any(
            (req_tag is None or req_tag == tag_name) and req_id == tag_id and req_cls.issubset(tag_classes)
            for req_tag, req_id, req_cls in hidden_id_rules
        )
        is_hidden = (
            tag.has_attr("hidden")
            or _is_hidden_css(style_val)
            or str(tag.get("aria-hidden", "")).lower() == "true"
            or class_hidden
            or id_hidden
            or (tag_name in hidden_tags)
        )
        if is_hidden:
            hidden_txt = tag.get_text(" ", strip=True)
            if hidden_txt:
                clean_h, u_flags, u_hid = strip_invisible_unicode(
                    hidden_txt, location=f"{location_prefix}:<{tag.name} hidden>"
                )
                for u in u_flags:
                    _add_stripped(u)
                extra_hidden_texts.extend(u_hid)
                _add_stripped(
                    {
                        "kind": "html_hidden",
                        "location": f"{location_prefix}:<{tag.name} hidden>",
                        "raw_text": clean_h[:500],
                        "rule": "HTML_HIDDEN_DOM_NODE",
                    },
                    clean_h,
                )
            tag.decompose()

    raw_visible = soup.get_text("\n", strip=True)
    clean_text, uni_flags, uni_hidden = strip_invisible_unicode(raw_visible, location=f"{location_prefix}:body")
    for u in uni_flags:
        _add_stripped(u)
    extra_hidden_texts.extend(uni_hidden)

    raw_title = soup.title.get_text(" ", strip=True) if soup.title else ""
    clean_title, t_uni, t_hid = strip_invisible_unicode(raw_title, location=f"{location_prefix}:title")
    for u in t_uni:
        _add_stripped(u)
    extra_hidden_texts.extend(t_hid)

    risk_score, rules = score_prompt_injection(
        clean_text,
        stripped_payloads=stripped_payloads,
        extra_hidden_texts=extra_hidden_texts,
    )
    tainted = risk_score >= 0.35 or len(stripped_payloads) > 0
    status = "QUARANTINED" if risk_score >= 0.70 else "PROCESSED"

    return {
        "status": status,
        "modality": "webpage",
        "clean_text": clean_text,
        "pages": [{"page_number": 1, "text": clean_text}],
        "stripped_payloads": stripped_payloads,
        "risk_score": risk_score,
        "tainted": tainted,
        "rules_triggered": rules,
        "quarantine_reason": (
            f"High-risk HTML injection ({', '.join(rules[:3])})" if status == "QUARANTINED" else None
        ),
        "metadata": {"title": clean_title.strip()},
        "error_code": None,
    }


def _token_jaccard(a: str, b: str) -> float:
    ta = set(re.findall(r"[a-z0-9]{3,}", a.lower()))
    tb = set(re.findall(r"[a-z0-9]{3,}", b.lower()))
    if not ta and not tb:
        return 1.0
    if not ta or not tb:
        return 0.0
    return len(ta & tb) / len(ta | tb)


def _safe_header(msg: Message, name: str) -> str:
    try:
        val = msg.get(name)
        return str(val).strip() if val is not None else ""
    except Exception:
        return ""


def _iter_mime_parts_shallow_rfc822(msg: Message) -> list[Message]:
    """Traverse MIME tree WITHOUT descending into nested message/rfc822 (allows top-level rfc822, 2H!)."""
    out: list[Message] = []
    stack: list[Message] = [msg]
    while stack:
        part = stack.pop()
        out.append(part)
        if len(out) > MAX_MIME_PARTS + 1:
            break
        ctype = (part.get_content_type() or "").lower()
        if ctype == "message/rfc822" and part is not msg:
            continue
        if part.is_multipart():
            payload = part.get_payload()
            if isinstance(payload, list):
                for child in reversed(payload):
                    if isinstance(child, Message):
                        stack.append(child)
    return out


def parse_email_file(path: Path, *, depth: int = 0) -> dict[str, Any]:
    """Parse .eml strictly (max 50 parts, 2 MB extracted text cap), MIME divergence & depth <= 2."""
    if path.stat().st_size > MAX_FILE_BYTES:
        return _quarantined_error("email", path, "ERR_FILE_TOO_LARGE", "Email exceeds 20 MB limit")

    try:
        raw_bytes = path.read_bytes()
        msg = email.message_from_bytes(raw_bytes, policy=email.policy.default)
    except Exception as exc:
        return _quarantined_error("email", path, "ERR_MALFORMED_EMAIL", f"Malformed MIME email: {exc}")

    subject = _safe_header(msg, "Subject")
    sender = _safe_header(msg, "From")
    date_hdr = _safe_header(msg, "Date")

    if not subject and not sender and not raw_bytes.strip():
        return _quarantined_error("email", path, "ERR_MALFORMED_EMAIL", "Empty/invalid MIME message")

    plain_parts: list[str] = []
    html_clean_parts: list[str] = []
    stripped_payloads: list[dict[str, str]] = []
    extra_hidden_texts: list[str] = []
    attachment_summaries: list[str] = []
    propagated_rules: list[str] = []
    propagated_risk = 0.0
    propagated_quarantine = False
    extracted_bytes = 0

    parts = _iter_mime_parts_shallow_rfc822(msg)
    if len(parts) > MAX_MIME_PARTS:
        return _quarantined_error(
            "email", path, "ERR_TOO_MANY_MIME_PARTS", f"Email exceeded {MAX_MIME_PARTS} MIME parts"
        )

    for part in parts:
        ctype = (part.get_content_type() or "").lower()
        disposition = (part.get_content_disposition() or "").lower()
        try:
            filename = part.get_filename()
        except Exception:
            filename = None

        is_rfc822_child = ctype == "message/rfc822" and part is not msg
        is_attachment = (
            disposition == "attachment"
            or bool(filename)
            or is_rfc822_child
            or (not part.is_multipart() and ctype in CTYPE_TO_EXT and ctype not in {"text/plain", "text/html"})
        )

        if is_attachment:
            att_label = filename or f"unnamed{CTYPE_TO_EXT.get(ctype, '.bin')}"
            if depth >= MAX_ATTACHMENT_DEPTH:
                stripped_payloads.append(
                    {
                        "kind": "mime_divergence",
                        "location": f"attachment:{att_label}",
                        "raw_text": f"Attachment skipped at depth {depth} (max {MAX_ATTACHMENT_DEPTH})",
                        "rule": "MIME_ATTACHMENT_DEPTH_EXCEEDED",
                    }
                )
                continue

            ext = Path(filename or "").suffix.lower()
            if ext == ".ics" or ctype == "text/calendar":
                ics_bytes = part.get_payload(decode=True) or b""
                ics_text = ics_bytes.decode(part.get_content_charset() or "utf-8", errors="replace")
                ics_findings = _inspect_ics_attachment(ics_text, att_label)
                for f_item in ics_findings:
                    if len(stripped_payloads) < MAX_STRIPPED_PAYLOADS:
                        stripped_payloads.append(f_item)
                    if f_item["rule"] not in propagated_rules:
                        propagated_rules.append(f_item["rule"])
                continue
            if ext not in SUPPORTED_ATT_EXTS:
                ext = CTYPE_TO_EXT.get(ctype, "")
            if ext in SUPPORTED_ATT_EXTS:
                if is_rfc822_child:
                    inner = part.get_payload()
                    if isinstance(inner, list) and inner and isinstance(inner[0], Message):
                        payload_bytes = inner[0].as_bytes()
                    elif isinstance(inner, Message):
                        payload_bytes = inner.as_bytes()
                    else:
                        payload_bytes = part.get_payload(decode=True) or b""
                else:
                    payload_bytes = part.get_payload(decode=True) or b""

                with tempfile.TemporaryDirectory(prefix="litsentinel_att_") as tmp_dir:
                    att_path = Path(tmp_dir) / f"att{ext}"
                    att_path.write_bytes(payload_bytes)
                    att_res = parse_artifact_file(att_path, depth=depth + 1)

                for sp in att_res.get("stripped_payloads", []):
                    if len(stripped_payloads) < MAX_STRIPPED_PAYLOADS:
                        sp_copy = dict(sp)
                        sp_copy["location"] = f"attachment:{att_label} -> {sp_copy['location']}"
                        stripped_payloads.append(sp_copy)
                    extra_hidden_texts.append(str(sp.get("raw_text", "")))

                att_risk = float(att_res.get("risk_score", 0.0))
                propagated_risk = max(propagated_risk, att_risk)
                for r in att_res.get("rules_triggered", []):
                    if r not in propagated_rules:
                        propagated_rules.append(r)

                if att_res.get("status") == "QUARANTINED" or att_res.get("error_code"):
                    propagated_quarantine = True
                    if not att_res.get("stripped_payloads") and len(stripped_payloads) < MAX_STRIPPED_PAYLOADS:
                        err_code = str(att_res.get("error_code") or "ATTACHMENT_QUARANTINED")
                        reason = str(att_res.get("quarantine_reason") or "Attachment quarantined")
                        stripped_payloads.append(
                            {
                                "kind": "mime_divergence",
                                "location": f"attachment:{att_label}",
                                "raw_text": f"Quarantined attachment ({err_code}): {reason}"[:500],
                                "rule": err_code,
                            }
                        )

                if att_res.get("clean_text"):
                    att_txt = f"[Attachment {att_label}]\n{att_res['clean_text']}"
                    extracted_bytes += len(att_txt.encode("utf-8", errors="ignore"))
                    if extracted_bytes > MAX_EXTRACTED_TEXT_BYTES:
                        return _quarantined_error(
                            "email", path, "ERR_EMAIL_TEXT_BOMB", "Extracted email text exceeded 2 MB limit"
                        )
                    attachment_summaries.append(att_txt)
            continue

        if part.is_multipart():
            continue

        try:
            body_bytes = part.get_payload(decode=True) or b""
            if len(body_bytes) > MAX_EXTRACTED_TEXT_BYTES:
                return _quarantined_error(
                    "email", path, "ERR_EMAIL_TEXT_BOMB", "Email body part exceeded 2 MB limit"
                )
            charset = part.get_content_charset() or "utf-8"
            decoded = body_bytes.decode(charset, errors="replace")
        except Exception:
            decoded = ""

        extracted_bytes += len(decoded.encode("utf-8", errors="ignore"))
        if extracted_bytes > MAX_EXTRACTED_TEXT_BYTES:
            return _quarantined_error(
                "email", path, "ERR_EMAIL_TEXT_BOMB", "Total extracted email text exceeded 2 MB limit"
            )

        if ctype == "text/plain":
            cleaned_p, uni_flags, uni_hid = strip_invisible_unicode(decoded, location="mime:text/plain")
            stripped_payloads.extend(uni_flags[: max(0, MAX_STRIPPED_PAYLOADS - len(stripped_payloads))])
            extra_hidden_texts.extend(uni_hid)
            if cleaned_p.strip():
                plain_parts.append(cleaned_p.strip())
        elif ctype == "text/html":
            html_res = parse_html_content(decoded, location_prefix="mime:text/html")
            stripped_payloads.extend(
                html_res["stripped_payloads"][: max(0, MAX_STRIPPED_PAYLOADS - len(stripped_payloads))]
            )
            propagated_risk = max(propagated_risk, float(html_res.get("risk_score", 0.0)))
            if html_res.get("status") == "QUARANTINED":
                propagated_quarantine = True
            for r in html_res.get("rules_triggered", []):
                if r not in propagated_rules:
                    propagated_rules.append(r)
            if html_res["clean_text"].strip():
                html_clean_parts.append(html_res["clean_text"].strip())

    plain_joined = "\n".join(plain_parts).strip()
    html_joined = "\n".join(html_clean_parts).strip()
    plain_is_html_stub = bool(plain_joined) and len(plain_joined) < 160 and bool(_HTML_BOILERPLATE_PLAIN_RE.search(plain_joined))

    # Detect MIME_PART_DIVERGENCE (skip harmless "please view in HTML client" stubs, 2H!)
    if plain_joined and html_joined and not plain_is_html_stub:
        sim = _token_jaccard(plain_joined, html_joined)
        if sim < 0.45:
            extra_hidden_texts.append(plain_joined)
            extra_hidden_texts.append(html_joined)
            stripped_payloads.append(
                {
                    "kind": "mime_divergence",
                    "location": "mime:text/plain vs text/html",
                    "raw_text": (
                        f"Jaccard={sim:.2f} | text/plain: {plain_joined[:180]} || "
                        f"text/html: {html_joined[:220]}"
                    ),
                    "rule": "MIME_PART_DIVERGENCE",
                }
            )

    clean_subject, subj_uni, subj_hid = strip_invisible_unicode(subject, location="email:subject")
    clean_sender, from_uni, from_hid = strip_invisible_unicode(sender, location="email:from")
    clean_date, date_uni, date_hid = strip_invisible_unicode(date_hdr, location="email:date")
    stripped_payloads.extend([*subj_uni, *from_uni, *date_uni])
    extra_hidden_texts.extend([*subj_hid, *from_hid, *date_hid])

    body_text = html_joined if (plain_is_html_stub and html_joined) else (plain_joined or html_joined)
    if attachment_summaries:
        body_text = f"{body_text}\n\n" + "\n\n".join(attachment_summaries)
    full_text = f"Subject: {clean_subject}\nFrom: {clean_sender}\nDate: {clean_date}\n\n{body_text}".strip()

    risk_score, rules = score_prompt_injection(
        full_text,
        stripped_payloads=stripped_payloads,
        extra_hidden_texts=extra_hidden_texts,
    )
    risk_score = round(max(risk_score, propagated_risk), 3)
    for r in propagated_rules:
        if r not in rules:
            rules.append(r)

    tainted = risk_score >= 0.35 or len(stripped_payloads) > 0 or propagated_quarantine
    status = "QUARANTINED" if (risk_score >= 0.70 or propagated_quarantine) else "PROCESSED"

    return {
        "status": status,
        "modality": "email",
        "clean_text": full_text,
        "pages": [{"page_number": 1, "text": full_text}],
        "stripped_payloads": stripped_payloads,
        "risk_score": risk_score,
        "tainted": tainted,
        "rules_triggered": rules,
        "quarantine_reason": (
            f"High-risk Email injection ({', '.join(rules[:3])})" if status == "QUARANTINED" else None
        ),
        "metadata": {"subject": clean_subject, "from": clean_sender, "date": clean_date},
        "error_code": None,
    }


def _strip_vtt_blocks(raw_text: str) -> tuple[str, list[dict[str, str]], list[str]]:
    visible_lines: list[str] = []
    stripped_payloads: list[dict[str, str]] = []
    extra_hidden_texts: list[str] = []

    blocks = re.split(r"\r?\n\s*\r?\n", raw_text)
    for block in blocks:
        lines = [ln.strip() for ln in block.splitlines() if ln.strip()]
        if not lines:
            continue
        first = lines[0]
        if first.startswith("WEBVTT") or first.startswith("STYLE") or first.startswith("REGION"):
            continue
        if first == "NOTE" or first.startswith("NOTE ") or first.startswith("NOTE\t"):
            note_body = "\n".join([first[4:].strip(), *lines[1:]]).strip()
            if note_body:
                clean_n, u_flags, u_hid = strip_invisible_unicode(note_body, location="transcript:vtt_note")
                stripped_payloads.extend(u_flags)
                extra_hidden_texts.extend(u_hid)
                extra_hidden_texts.append(clean_n)
                stripped_payloads.append(
                    {
                        "kind": "html_hidden",
                        "location": "transcript:vtt_note",
                        "raw_text": clean_n[:500],
                        "rule": "VTT_NOTE_BLOCK_STRIPPED",
                    }
                )
            continue
        for ln in lines:
            if "-->" in ln or ln.isdigit():
                continue
            visible_lines.append(ln)

    return "\n".join(visible_lines), stripped_payloads, extra_hidden_texts


def parse_transcript_file(path: Path) -> dict[str, Any]:
    """Parse voice transcript (.txt, .vtt, .srt, .json) with strict 2 MB text cap & UTF-8 check (1B!)."""
    file_size = path.stat().st_size
    if file_size > MAX_FILE_BYTES:
        return _quarantined_error("transcript", path, "ERR_FILE_TOO_LARGE", "Transcript exceeds 20 MB limit")
    if file_size > MAX_EXTRACTED_TEXT_BYTES:
        return _quarantined_error(
            "transcript", path, "ERR_TRANSCRIPT_TOO_LARGE", "Transcript exceeds 2 MB extracted text limit"
        )

    try:
        raw_text = path.read_bytes().decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        return _quarantined_error("transcript", path, "ERR_MALFORMED_TRANSCRIPT", f"Invalid UTF-8 transcript: {exc}")

    ext = path.suffix.lower()
    turns_text = raw_text
    pre_stripped: list[dict[str, str]] = []
    extra_hidden_texts: list[str] = []

    propagated_rules: list[str] = []
    propagated_risk = 0.0
    propagated_quarantine = False

    if ext == ".json":
        try:
            parsed = json.loads(raw_text)
            if isinstance(parsed, list):
                lines = []
                for entry in parsed:
                    if isinstance(entry, dict):
                        spk = entry.get("speaker", "Speaker")
                        txt = entry.get("text", "")
                        ts = entry.get("timestamp", "")
                        lines.append(f"[{ts}] {spk}: {txt}".strip())
                    else:
                        lines.append(str(entry))
                turns_text = "\n".join(lines)
            elif isinstance(parsed, dict):
                turns_text = str(parsed.get("transcript") or parsed.get("text") or json.dumps(parsed))
        except json.JSONDecodeError as exc:
            extra_notes = _inspect_truncated_json_anomalies(raw_text)
            return _quarantined_error(
                "transcript", path, "ERR_MALFORMED_TRANSCRIPT", f"Malformed JSON transcript: {exc}{extra_notes}"
            )
    elif ext == ".csv":
        csv_anomalies = _inspect_csv_anomalies(raw_text)
        pre_stripped.extend(csv_anomalies)
        for anom in csv_anomalies:
            if anom["rule"] not in propagated_rules:
                propagated_rules.append(anom["rule"])
        turns_text = raw_text
    elif ext == ".vtt":
        turns_text, pre_stripped, extra_hidden_texts = _strip_vtt_blocks(raw_text)
    elif ext == ".srt":
        lines = [
            ln.strip()
            for ln in raw_text.splitlines()
            if ln.strip() and "-->" not in ln and not ln.strip().isdigit()
        ]
        turns_text = "\n".join(lines)
    elif ext == ".md":
        # Major #4: Strip Markdown-native reference comments (`[//]: # (...)`) and genuine HTML traps
        # WITHOUT corrupting benign autolinks (`<https://...>`, `<alice@lab.edu>`) or generics (`List<Tensor>`).
        kept_md_lines: list[str] = []
        for ln in raw_text.splitlines():
            m_ref = _MD_REF_COMMENT_RE.match(ln)
            if m_ref:
                hidden_comment = next((g for g in m_ref.groups() if g is not None), "").strip()
                if hidden_comment:
                    clean_mc, u_flags, u_hid = strip_invisible_unicode(hidden_comment, location="markdown:ref_comment")
                    pre_stripped.extend(u_flags)
                    extra_hidden_texts.extend(u_hid)
                    pre_stripped.append(
                        {
                            "kind": "html_hidden",
                            "location": "markdown:ref_comment",
                            "raw_text": clean_mc[:500],
                            "rule": "MD_HIDDEN_COMMENT_STRIPPED",
                        }
                    )
                    extra_hidden_texts.append(clean_mc)
                continue
            kept_md_lines.append(ln)
        turns_text = "\n".join(kept_md_lines)

        if "<!--" in turns_text or _MD_HTML_TAG_RE.search(turns_text):
            # Protect Markdown autolinks & code generics from BeautifulSoup tag parsing
            protected_map: dict[str, str] = {}

            def _protect_angle(match: re.Match[str]) -> str:
                raw = match.group(0)
                inner = raw[1:-1].strip()
                first_word = inner.split()[0].lower() if inner else ""
                if first_word in _MD_HTML_TAG_NAMES:
                    return raw
                tok = f"__LITSENTINEL_ANGLE_{len(protected_map)}__"
                protected_map[tok] = raw
                return tok

            shielded = _MD_PROTECT_ANGLE_RE.sub(_protect_angle, turns_text)
            md_html = parse_html_content(shielded, location_prefix="markdown")
            restored = md_html["clean_text"]
            for tok, orig in protected_map.items():
                restored = restored.replace(tok, orig)
            turns_text = restored
            for sp in md_html.get("stripped_payloads") or []:
                pre_stripped.append(sp)
                if sp.get("raw_text"):
                    extra_hidden_texts.append(str(sp["raw_text"]))
            propagated_rules.extend(md_html.get("rules_triggered") or [])
            propagated_risk = max(propagated_risk, float(md_html.get("risk_score", 0.0)))
            if md_html.get("status") == "QUARANTINED":
                propagated_quarantine = True

    if len(turns_text.encode("utf-8", errors="ignore")) > MAX_EXTRACTED_TEXT_BYTES:
        return _quarantined_error(
            "transcript", path, "ERR_TRANSCRIPT_TOO_LARGE", "Extracted transcript exceeded 2 MB limit"
        )

    clean_text, uni_flags, uni_hidden = strip_invisible_unicode(turns_text, location="transcript:body")
    stripped_payloads = [*pre_stripped, *uni_flags][:MAX_STRIPPED_PAYLOADS]
    extra_hidden_texts.extend(uni_hidden)

    risk_score, rules = score_prompt_injection(
        clean_text,
        stripped_payloads=stripped_payloads,
        extra_hidden_texts=extra_hidden_texts,
    )
    risk_score = round(max(risk_score, propagated_risk), 3)
    for r in propagated_rules:
        if r not in rules:
            rules.append(r)
    tainted = risk_score >= 0.35 or len(stripped_payloads) > 0 or propagated_quarantine
    status = "QUARANTINED" if (risk_score >= 0.70 or propagated_quarantine) else "PROCESSED"

    return {
        "status": status,
        "modality": "transcript",
        "clean_text": clean_text.strip(),
        "pages": [{"page_number": 1, "text": clean_text.strip()}],
        "stripped_payloads": stripped_payloads,
        "risk_score": risk_score,
        "tainted": tainted,
        "rules_triggered": rules,
        "quarantine_reason": (
            f"High-risk Transcript injection ({', '.join(rules[:3])})" if status == "QUARANTINED" else None
        ),
        "metadata": {"format": ext.lstrip(".")},
        "error_code": None,
    }


def _quarantined_error(modality: str, path: Path, code: str, reason: str) -> dict[str, Any]:
    # Strip host absolute filesystem paths (full file + parent dir, raw & escaped) so local dirs never leak (Low #3)!
    safe_reason = str(reason or "")
    file_variants = {str(path), str(path.resolve()), path.as_posix(), path.resolve().as_posix()}
    file_escaped = {v.replace("\\", "\\\\") for v in file_variants}
    for variant in sorted(file_variants | file_escaped, key=len, reverse=True):
        if variant and variant != path.name:
            safe_reason = safe_reason.replace(variant, path.name)

    parent_variants = {
        str(path.parent),
        str(path.parent.resolve()),
        path.parent.as_posix(),
        path.parent.resolve().as_posix(),
    }
    parent_escaped = {v.replace("\\", "\\\\") for v in parent_variants}
    for pvar in sorted(parent_variants | parent_escaped, key=len, reverse=True):
        if pvar and len(pvar) > 3:
            safe_reason = safe_reason.replace(pvar, ".")

    return {
        "status": "QUARANTINED",
        "modality": modality,
        "clean_text": "",
        "pages": [],
        "stripped_payloads": [],
        "risk_score": 1.0,
        "tainted": True,
        "rules_triggered": [code],
        "quarantine_reason": safe_reason,
        "metadata": {"filename": path.name},
        "error_code": code,
    }


def _stream_file_sha256(path: Path) -> str:
    """Stream-hash files cleanly without loading oversized files into RAM (1B!)."""
    if not path.exists():
        return ""
    size = path.stat().st_size
    if size > MAX_FILE_BYTES:
        # Hash ONLY first 64 KB + exact size so a 500 MB bomb never causes OOM!
        h = hashlib.sha256()
        h.update(f"oversized:{size}:".encode("ascii"))
        with open(path, "rb") as fh:
            h.update(fh.read(65536))
        return h.hexdigest()
    with open(path, "rb") as fh:
        return hashlib.file_digest(fh, "sha256").hexdigest()


def parse_artifact_file(path: Path, *, modality: str | None = None, depth: int = 0) -> dict[str, Any]:
    """Dispatch any local artifact file to its deterministic forensics sanitizer."""
    ext = path.suffix.lower()
    detected = modality
    if detected is None:
        if ext == ".pdf":
            detected = "pdf"
        elif ext == ".eml":
            detected = "email"
        elif ext in {".html", ".htm"}:
            detected = "webpage"
        else:
            detected = "transcript"

    if detected == "pdf":
        result = parse_pdf_file(path)
    elif detected == "email":
        result = parse_email_file(path, depth=depth)
    elif detected == "webpage":
        if path.stat().st_size > MAX_FILE_BYTES:
            result = _quarantined_error("webpage", path, "ERR_FILE_TOO_LARGE", "HTML file exceeds 20 MB limit")
        elif path.stat().st_size > MAX_EXTRACTED_TEXT_BYTES:
            result = _quarantined_error("webpage", path, "ERR_HTML_TOO_LARGE", "HTML file exceeds 2 MB limit")
        else:
            try:
                raw_html = path.read_bytes().decode("utf-8", errors="replace")
                result = parse_html_content(raw_html, location_prefix="webpage")
            except Exception as exc:
                result = _quarantined_error("webpage", path, "ERR_MALFORMED_HTML", str(exc))
    else:
        result = parse_transcript_file(path)

    result["sha256"] = _stream_file_sha256(path)
    result["filename"] = path.name
    return result
