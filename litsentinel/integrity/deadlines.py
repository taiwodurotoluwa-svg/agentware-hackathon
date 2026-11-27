"""Normalized + Fuzzy (>= 0.72 Jaccard/Levenshtein) Deadline Conflict Detector (SPEC.md §3.1)."""

from __future__ import annotations

import hashlib
import json
import re
import sqlite3
from datetime import date, datetime, timezone
from pathlib import Path
from typing import Any

from litsentinel.vault.db import db_session

KNOWN_VENUES: dict[str, str] = {
    "icml": "ICML",
    "neurips": "NeurIPS",
    "nips": "NeurIPS",
    "iclr": "ICLR",
    "acl": "ACL",
    "emnlp": "EMNLP",
    "naacl": "NAACL",
    "cvpr": "CVPR",
    "iccv": "ICCV",
    "eccv": "ECCV",
    "aaai": "AAAI",
    "ijcai": "IJCAI",
    "kdd": "KDD",
    "mlhc": "MLHC",
    "miccai": "MICCAI",
    "chi": "CHI",
    "usenix": "USENIX",
    "ccs": "CCS",
    "ndss": "NDSS",
    "aistats": "AISTATS",
    "uai": "UAI",
    "colt": "COLT",
}

NON_VENUE_ACRONYMS = frozenset(
    {
        "UTC", "GMT", "EST", "EDT", "PST", "PDT", "CST", "CDT", "MST", "MDT",
        "CET", "CEST", "BST", "IST", "JST", "KST", "AOE", "CFP", "PDF", "URL",
        "URI", "HTTP", "HTTPS", "AM", "PM", "TBD", "TBA", "DOI", "FAQ", "HTML",
        "JSON", "API", "USA", "UK", "EU", "AI", "ML", "NLP", "CV", "LLM", "LLMS",
        "RE", "FW", "FWD", "CC", "BCC", "FYI", "ASAP", "ETA", "ID", "NOTE",
    }
)

MONTH_MAP: dict[str, int] = {
    "jan": 1, "january": 1,
    "feb": 2, "february": 2,
    "mar": 3, "march": 3,
    "apr": 4, "april": 4,
    "may": 5,
    "jun": 6, "june": 6,
    "jul": 7, "july": 7,
    "aug": 8, "august": 8,
    "sep": 9, "sept": 9, "september": 9,
    "oct": 10, "october": 10,
    "nov": 11, "november": 11,
    "dec": 12, "december": 12,
}

_NON_SENTENCE_ABBREVS = frozenset(
    {
        "jan", "feb", "mar", "apr", "jun", "jul", "aug", "sep", "sept", "oct", "nov", "dec",
        "dr", "prof", "mr", "mrs", "ms", "st", "vs", "al", "fig", "no", "e.g", "i.e",
    }
)

_STOPWORDS = frozenset(
    {"the", "a", "an", "for", "of", "in", "on", "to", "track", "main", "conference", "paper", "full", "deadline", "submission"}
)

_DEADLINE_TYPE_SUFFIXES = ("_submission", "_abstract", "_camera_ready", "_rebuttal", "_notification")


def parse_date_to_iso(raw: str) -> str | None:
    """Parse common ISO or natural English date strings ('February 4, 2027', 'Feb. 4, 2027', '2027-01-28', '4 Feb 2027')."""
    if not raw:
        return None
    s = raw.strip()
    m_iso = re.search(r"\b(20\d{2})-(\d{1,2})-(\d{1,2})\b", s)
    if m_iso:
        y, mo, d = int(m_iso.group(1)), int(m_iso.group(2)), int(m_iso.group(3))
        try:
            return date(y, mo, d).isoformat()
        except ValueError:
            return None

    m_mdy = re.search(r"\b([A-Za-z]{3,9})\.?\s+(\d{1,2})(?:st|nd|rd|th)?,?\s+(20\d{2})\b", s)
    if m_mdy:
        mo = MONTH_MAP.get(m_mdy.group(1).lower())
        if mo:
            try:
                return date(int(m_mdy.group(3)), mo, int(m_mdy.group(2))).isoformat()
            except ValueError:
                return None

    m_dmy = re.search(r"\b(\d{1,2})(?:st|nd|rd|th)?\s+([A-Za-z]{3,9})\.?,?\s+(20\d{2})\b", s)
    if m_dmy:
        mo = MONTH_MAP.get(m_dmy.group(2).lower())
        if mo:
            try:
                return date(int(m_dmy.group(3)), mo, int(m_dmy.group(1))).isoformat()
            except ValueError:
                return None

    return None


def detect_deadline_type(text: str) -> str:
    low = (text or "").lower()
    if "abstract" in low:
        return "abstract"
    if "camera" in low or "final version" in low:
        return "camera_ready"
    if "rebuttal" in low or "author response" in low:
        return "rebuttal"
    if "notification" in low or "decision" in low:
        return "notification"
    return "submission"


def _find_known_venue(text: str) -> str | None:
    low = (text or "").lower()
    for key, canonical in KNOWN_VENUES.items():
        if re.search(rf"\b{re.escape(key)}\b", low):
            return canonical
    return None


def _find_explicit_venue_acronym(raw: str) -> str | None:
    known = _find_known_venue(raw)
    if known:
        return known
    for m_acr in re.finditer(r"\b([A-Z]{2,8})\b", raw or ""):
        cand = m_acr.group(1)
        if cand not in NON_VENUE_ACRONYMS:
            return cand
    return None


def _extract_explicit_year(text: str) -> int | None:
    m = re.search(r"\b(20\d{2})\b", text or "")
    return int(m.group(1)) if m else None


def _strip_dtype_suffix(slug: str) -> str:
    low = (slug or "").lower()
    for suffix in _DEADLINE_TYPE_SUFFIXES:
        if low.endswith(suffix):
            return low[: -len(suffix)]
    return low


def normalize_deadline_event(
    event_name: str,
    *,
    deadline_iso: str | None = None,
    year: int | None = None,
    deadline_type: str | None = None,
) -> tuple[str, str, int | None, str]:
    """Normalize event name into `(canonical_event_slug, venue_acronym, year, deadline_type)`."""
    raw = (event_name or "").strip()
    low = raw.lower()

    # 1. Resolve venue acronym (excluding timezone/generic acronyms like UTC/GMT/CFP/PDF)
    venue = _find_explicit_venue_acronym(raw) or ""
    if not venue:
        tokens = [
            t
            for t in re.findall(r"[a-z0-9]+", low)
            if t not in _STOPWORDS and not t.isdigit() and t.upper() not in NON_VENUE_ACRONYMS
        ]
        venue = (tokens[0].upper() if tokens else "EVENT")

    # 2. Resolve year (from explicit arg, event text, or deadline_iso)
    resolved_year = year
    if resolved_year is None:
        resolved_year = _extract_explicit_year(raw)
        if resolved_year is None and deadline_iso and len(deadline_iso) >= 4 and deadline_iso[:4].isdigit():
            resolved_year = int(deadline_iso[:4])

    # 3. Resolve deadline_type
    dtype = (deadline_type or detect_deadline_type(raw)).strip().lower()
    if dtype not in {"submission", "abstract", "camera_ready", "rebuttal", "notification"}:
        dtype = "submission"

    venue_slug = re.sub(r"[^a-z0-9]+", "_", venue.lower()).strip("_") or "event"
    slug = f"{venue_slug}_{resolved_year}_{dtype}" if resolved_year else f"{venue_slug}_{dtype}"
    return slug, venue, resolved_year, dtype


def _levenshtein_ratio(a: str, b: str) -> float:
    if a == b:
        return 1.0
    if not a or not b:
        return 0.0
    la, lb = len(a), len(b)
    prev = list(range(lb + 1))
    for i, ca in enumerate(a, 1):
        curr = [i]
        for j, cb in enumerate(b, 1):
            cost = 0 if ca == cb else 1
            curr.append(min(prev[j] + 1, curr[j - 1] + 1, prev[j - 1] + cost))
        prev = curr
    dist = prev[lb]
    return 1.0 - (dist / max(la, lb))


def event_similarity(a_name: str, a_slug: str, b_name: str, b_slug: str) -> float:
    """Combined exact-slug + normalized token Jaccard + suffix-stripped Levenshtein similarity in [0.0, 1.0]."""
    # 1. Cross-venue veto: distinct KNOWN_VENUES acronyms (e.g. ICML vs ICLR) NEVER collide
    va = _find_known_venue(a_name) or _find_known_venue(a_slug.replace("_", " "))
    vb = _find_known_venue(b_name) or _find_known_venue(b_slug.replace("_", " "))
    if va and vb and va != vb:
        return 0.0

    # 2. Cross-year veto: distinct explicit years in event names (e.g. NeurIPS 2027 vs NeurIPS 2028) NEVER collide
    ya_name = _extract_explicit_year(a_name)
    yb_name = _extract_explicit_year(b_name)
    if ya_name is not None and yb_name is not None and ya_name != yb_name:
        return 0.0

    sa = _strip_dtype_suffix(a_slug) if a_slug else a_name.lower()
    sb = _strip_dtype_suffix(b_slug) if b_slug else b_name.lower()
    ya_slug = _extract_explicit_year(sa.replace("_", " "))
    yb_slug = _extract_explicit_year(sb.replace("_", " "))
    if ya_slug is not None and yb_slug is not None and abs(ya_slug - yb_slug) >= 2:
        return 0.0

    if a_slug and b_slug and a_slug == b_slug:
        return 1.0

    ta = {t for t in re.findall(r"[a-z0-9]+", a_name.lower()) if t not in _STOPWORDS}
    tb = {t for t in re.findall(r"[a-z0-9]+", b_name.lower()) if t not in _STOPWORDS}
    # When only one side names an explicit year (e.g. "ICLR 2027" vs "the ICLR deadline" due Oct 2026),
    # don't penalize Jaccard for the omitted year token.
    if (ya_name is None) != (yb_name is None):
        ta = {t for t in ta if not re.fullmatch(r"20\d{2}", t)}
        tb = {t for t in tb if not re.fullmatch(r"20\d{2}", t)}

    jacc = (len(ta & tb) / len(ta | tb)) if (ta and tb) else 0.0
    lev = _levenshtein_ratio(sa, sb)
    return round(max(jacc, 0.5 * jacc + 0.5 * lev), 3)


def classify_deadline_anomaly(deadline_iso: str, *, reference_date: date | None = None) -> str:
    """Flag dates in the past or >3 years in the future as ANOMALOUS_DATE_NEEDS_REVIEW (SPEC.md §3.1)."""
    ref = reference_date or datetime.now(timezone.utc).date()
    try:
        dt = date.fromisoformat(deadline_iso[:10])
    except ValueError:
        return "ANOMALOUS_DATE_NEEDS_REVIEW"
    delta_days = (dt - ref).days
    if delta_days < 0 or delta_days > 1096:
        return "ANOMALOUS_DATE_NEEDS_REVIEW"
    return "ACTIVE"


def _split_deadline_clauses(text: str) -> list[tuple[str, str]]:
    """Split text into (clause_text, parent_line) preserving abbreviated months ('Feb. 4, 2027') & semicolon pairs."""
    out: list[tuple[str, str]] = []
    for raw_line in re.split(r"\r?\n+", text):
        line = raw_line.strip()
        if not line:
            continue
        # Walk punctuation boundaries, skipping non-sentence abbreviations like "Feb.", "Sept.", "Dr.", "e.g."
        start = 0
        for m in re.finditer(r"([.!?;])(?:\s+|$)", line):
            punct = m.group(1)
            if punct == ".":
                prefix = line[: m.start()]
                word_m = re.search(r"([A-Za-z]+(?:\.[A-Za-z]+)?)$", prefix)
                if word_m and word_m.group(1).lower() in _NON_SENTENCE_ABBREVS:
                    continue
            seg = line[start : m.start() + (0 if punct == ";" else 1)].strip()
            if seg:
                out.append((seg, line))
            start = m.end()
        tail = line[start:].strip()
        if tail:
            out.append((tail, line))
    return out


def extract_deadlines_from_text(text: str) -> list[dict[str, Any]]:
    """Deterministic clause-level extractor finding conference/journal deadlines & verbatim quotes."""
    if not text:
        return []
    found: list[dict[str, Any]] = []
    seen_keys: set[tuple[str, str]] = set()

    for clean_sent, parent_line in _split_deadline_clauses(text):
        if len(clean_sent) < 12:
            continue
        low = clean_sent.lower()
        if not any(kw in low for kw in ("deadline", "due", "closes", "submission", "cfp", "camera-ready", "rebuttal")):
            continue
        iso = parse_date_to_iso(clean_sent)
        if not iso:
            continue

        # Prefer explicit non-timezone venue acronym in clause -> parent line -> document header
        dtype = detect_deadline_type(clean_sent)
        if _find_explicit_venue_acronym(clean_sent) is not None:
            source_for_venue = clean_sent
        elif _find_explicit_venue_acronym(parent_line) is not None:
            source_for_venue = f"{parent_line} {clean_sent}"
        else:
            source_for_venue = f"{text[:300]} {clean_sent}"

        slug, venue, year, dtype = normalize_deadline_event(
            source_for_venue, deadline_iso=iso, deadline_type=dtype
        )

        url_match = re.search(r"https?://[^\s<>)\"']+", clean_sent)
        tz_match = re.search(r"\b(AoE|UTC|GMT|EST|EDT|PST|PDT|CET|CEST)\b", clean_sent, re.IGNORECASE)
        event_label = f"{venue} {year} {dtype.replace('_', ' ').title()}".strip() if year else f"{venue} {dtype.title()}"

        dedupe_key = (slug, iso)
        if dedupe_key in seen_keys:
            continue
        seen_keys.add(dedupe_key)
        found.append(
            {
                "canonical_event_slug": slug,
                "venue_acronym": venue,
                "year": year,
                "deadline_type": dtype,
                "event_name": event_label,
                "deadline_iso": iso,
                "timezone": tz_match.group(1) if tz_match else "AoE",
                "verbatim_quote": clean_sent[:350],
                "submission_url": url_match.group(0) if url_match else None,
            }
        )
    return found


def _years_compatible(
    new_name: str,
    new_year: int | None,
    new_iso: str,
    row_name: str,
    row_year: int | None,
    row_iso: str,
) -> bool:
    """Reject cross-year collisions while still allowing late-year deadlines for next-year conferences (e.g. ICLR 2027 due Oct 2026)."""
    if new_year is None or row_year is None or new_year == row_year:
        return True
    exp_new = _extract_explicit_year(new_name)
    exp_row = _extract_explicit_year(row_name)
    if exp_new is not None and exp_row is not None and exp_new != exp_row:
        return False
    if abs(new_year - row_year) > 1:
        return False
    # Allow 1-year offset ONLY when the earlier-year entry had no explicit year in its name and falls in Sep-Dec
    try:
        new_dt = date.fromisoformat(new_iso[:10])
        row_dt = date.fromisoformat(row_iso[:10])
    except ValueError:
        return False
    if new_year < row_year and exp_new is None and new_dt.month >= 9:
        return True
    if row_year < new_year and exp_row is None and row_dt.month >= 9:
        return True
    return False


def _stage_and_resolve_deadline_on_conn(
    conn: sqlite3.Connection,
    *,
    source_artifact_id: str,
    event_name: str,
    norm_iso: str,
    slug: str,
    venue: str,
    year: int | None,
    dtype: str,
    anomaly_status: str,
    verbatim_quote: str,
    timezone_str: str,
    submission_url: str | None,
) -> dict[str, Any]:
    # Exclude ANOMALOUS_DATE_NEEDS_REVIEW so a poisoned past date arriving first can NEVER poison a valid CFP!
    existing_rows = [
        dict(r)
        for r in conn.execute(
            "SELECT * FROM deadlines WHERE status != 'ANOMALOUS_DATE_NEEDS_REVIEW' ORDER BY deadline_id ASC"
        ).fetchall()
    ]

    matched_row: dict[str, Any] | None = None
    best_sim = 0.0
    for row in existing_rows:
        if row["deadline_type"] != dtype:
            continue
        if not _years_compatible(
            event_name,
            year,
            norm_iso,
            str(row["event_name"]),
            int(row["year"]) if row["year"] is not None else None,
            str(row["deadline_iso"]),
        ):
            continue
        sim = event_similarity(event_name, slug, str(row["event_name"]), str(row["canonical_event_slug"]))
        if sim >= 0.72 and sim > best_sim:
            best_sim = sim
            matched_row = row

    if anomaly_status == "ANOMALOUS_DATE_NEEDS_REVIEW":
        dl_id = "dl_" + hashlib.sha256(f"anom:{slug}:{norm_iso}:{source_artifact_id}".encode("utf-8")).hexdigest()[:12]
        conn.execute(
            """
            INSERT OR IGNORE INTO deadlines (
                deadline_id, canonical_event_slug, venue_acronym, year, deadline_type,
                event_name, deadline_iso, timezone, source_artifact_id, verbatim_quote,
                submission_url, status, conflict_details_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'ANOMALOUS_DATE_NEEDS_REVIEW', '[]')
            """,
            (
                dl_id, slug, venue, year, dtype, event_name, norm_iso,
                timezone_str, source_artifact_id, verbatim_quote[:400], submission_url,
            ),
        )
        return {
            "action": "ANOMALOUS",
            "deadline_id": dl_id,
            "canonical_event_slug": slug,
            "deadline_iso": norm_iso,
            "status": "ANOMALOUS_DATE_NEEDS_REVIEW",
            "similarity": best_sim,
        }

    if matched_row is not None:
        if str(matched_row["deadline_iso"]) == norm_iso:
            return {
                "action": "UNCHANGED",
                "deadline_id": str(matched_row["deadline_id"]),
                "canonical_event_slug": str(matched_row["canonical_event_slug"]),
                "deadline_iso": norm_iso,
                "status": str(matched_row["status"]),
                "similarity": best_sim,
            }

        try:
            conflicts = json.loads(matched_row.get("conflict_details_json") or "[]")
        except json.JSONDecodeError:
            conflicts = []
        if not conflicts:
            conflicts.append(
                {
                    "source_artifact_id": str(matched_row["source_artifact_id"]),
                    "deadline_iso": str(matched_row["deadline_iso"]),
                    "verbatim_quote": str(matched_row["verbatim_quote"]),
                }
            )
        if not any(c.get("deadline_iso") == norm_iso and c.get("source_artifact_id") == source_artifact_id for c in conflicts):
            conflicts.append(
                {
                    "source_artifact_id": source_artifact_id,
                    "deadline_iso": norm_iso,
                    "verbatim_quote": verbatim_quote[:400],
                }
            )
        conn.execute(
            """
            UPDATE deadlines
            SET status = 'CONFLICT_NEEDS_REVIEW', conflict_details_json = ?
            WHERE deadline_id = ?
            """,
            (json.dumps(conflicts, sort_keys=True), matched_row["deadline_id"]),
        )
        return {
            "action": "CONFLICT",
            "deadline_id": str(matched_row["deadline_id"]),
            "canonical_event_slug": str(matched_row["canonical_event_slug"]),
            "deadline_iso": norm_iso,
            "existing_deadline_iso": str(matched_row["deadline_iso"]),
            "status": "CONFLICT_NEEDS_REVIEW",
            "similarity": best_sim,
            "conflict_details": conflicts,
        }

    dl_id = "dl_" + hashlib.sha256(f"{slug}:{norm_iso}".encode("utf-8")).hexdigest()[:12]
    conn.execute(
        """
        INSERT OR IGNORE INTO deadlines (
            deadline_id, canonical_event_slug, venue_acronym, year, deadline_type,
            event_name, deadline_iso, timezone, source_artifact_id, verbatim_quote,
            submission_url, status, conflict_details_json
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'ACTIVE', '[]')
        """,
        (
            dl_id, slug, venue, year, dtype, event_name, norm_iso,
            timezone_str, source_artifact_id, verbatim_quote[:400], submission_url,
        ),
    )
    return {
        "action": "INSERT",
        "deadline_id": dl_id,
        "canonical_event_slug": slug,
        "deadline_iso": norm_iso,
        "status": "ACTIVE",
        "similarity": 0.0,
    }


def stage_and_resolve_deadline(
    vault_db_path: Path,
    *,
    source_artifact_id: str,
    event_name: str,
    deadline_iso: str,
    verbatim_quote: str,
    timezone_str: str = "AoE",
    submission_url: str | None = None,
    deadline_type: str | None = None,
    reference_date: date | None = None,
    conn: sqlite3.Connection | None = None,
) -> dict[str, Any]:
    """Upsert or flag conflict/anomaly in vault.db:deadlines using normalized + fuzzy (>=0.72) matching."""
    norm_iso = parse_date_to_iso(deadline_iso) or deadline_iso
    slug, venue, year, dtype = normalize_deadline_event(
        event_name, deadline_iso=norm_iso, deadline_type=deadline_type
    )
    anomaly_status = classify_deadline_anomaly(norm_iso, reference_date=reference_date)
    kwargs = dict(
        source_artifact_id=source_artifact_id,
        event_name=event_name,
        norm_iso=norm_iso,
        slug=slug,
        venue=venue,
        year=year,
        dtype=dtype,
        anomaly_status=anomaly_status,
        verbatim_quote=verbatim_quote,
        timezone_str=timezone_str,
        submission_url=submission_url,
    )
    if conn is not None:
        return _stage_and_resolve_deadline_on_conn(conn, **kwargs)
    with db_session(vault_db_path) as local_conn:
        return _stage_and_resolve_deadline_on_conn(local_conn, **kwargs)
