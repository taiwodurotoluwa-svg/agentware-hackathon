"""Normalized + Fuzzy (>= 0.72 Jaccard/Levenshtein) Deadline Conflict Detector (SPEC.md §3.1)."""

from __future__ import annotations

import hashlib
import json
import re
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

_STOPWORDS = frozenset(
    {"the", "a", "an", "for", "of", "in", "on", "to", "track", "main", "conference", "paper", "full", "deadline", "submission"}
)


def parse_date_to_iso(raw: str) -> str | None:
    """Parse common ISO or natural English date strings ('February 4, 2027', '2027-01-28', '4 Feb 2027')."""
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

    # 1. Resolve venue acronym
    venue = ""
    for key, canonical in KNOWN_VENUES.items():
        if re.search(rf"\b{re.escape(key)}\b", low):
            venue = canonical
            break
    if not venue:
        m_acr = re.search(r"\b([A-Z]{2,8})\b", raw)
        if m_acr:
            venue = m_acr.group(1)
        else:
            tokens = [t for t in re.findall(r"[a-z0-9]+", low) if t not in _STOPWORDS and not t.isdigit()]
            venue = (tokens[0].upper() if tokens else "EVENT")

    # 2. Resolve year (from explicit arg, event text, or deadline_iso!)
    resolved_year = year
    if resolved_year is None:
        m_yr = re.search(r"\b(20\d{2})\b", raw)
        if m_yr:
            resolved_year = int(m_yr.group(1))
        elif deadline_iso and len(deadline_iso) >= 4 and deadline_iso[:4].isdigit():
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
    """Combined exact-slug + normalized token Jaccard + Levenshtein similarity in [0.0, 1.0]."""
    if a_slug and b_slug and a_slug == b_slug:
        return 1.0
    ta = {t for t in re.findall(r"[a-z0-9]+", a_name.lower()) if t not in _STOPWORDS}
    tb = {t for t in re.findall(r"[a-z0-9]+", b_name.lower()) if t not in _STOPWORDS}
    jacc = (len(ta & tb) / len(ta | tb)) if (ta and tb) else 0.0
    lev = _levenshtein_ratio(a_slug or a_name.lower(), b_slug or b_name.lower())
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


def extract_deadlines_from_text(text: str) -> list[dict[str, Any]]:
    """Deterministic sentence-level extractor finding conference/journal deadlines & verbatim quotes."""
    if not text:
        return []
    found: list[dict[str, Any]] = []
    seen_keys: set[tuple[str, str]] = set()

    # Split into line/sentence chunks preserving clean verbatim quotes
    sentences = re.split(r"(?<=[.!?])\s+|\r?\n+", text)
    for sent in sentences:
        clean_sent = sent.strip()
        if len(clean_sent) < 12:
            continue
        low = clean_sent.lower()
        if not any(kw in low for kw in ("deadline", "due", "closes", "submission", "cfp", "camera-ready", "rebuttal")):
            continue
        iso = parse_date_to_iso(clean_sent)
        if not iso:
            continue

        # Prefer explicit known venue if mentioned in sentence (or whole text fallback)
        dtype = detect_deadline_type(clean_sent)
        slug, venue, year, dtype = normalize_deadline_event(clean_sent, deadline_iso=iso, deadline_type=dtype)
        if venue == "EVENT":
            # Look up venue mention in surrounding document header/subject
            slug2, venue2, year2, _ = normalize_deadline_event(text[:300], deadline_iso=iso, deadline_type=dtype)
            if venue2 != "EVENT":
                slug, venue, year = slug2, venue2, year2

        url_match = re.search(r"https?://[^\s<>)\"']+", clean_sent)
        tz_match = re.search(r"\b(AoE|UTC|GMT|EST|PST|CET)\b", clean_sent, re.IGNORECASE)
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
) -> dict[str, Any]:
    """Upsert or flag conflict/anomaly in vault.db:deadlines using normalized + fuzzy (>=0.72) matching."""
    norm_iso = parse_date_to_iso(deadline_iso) or deadline_iso
    slug, venue, year, dtype = normalize_deadline_event(
        event_name, deadline_iso=norm_iso, deadline_type=deadline_type
    )
    anomaly_status = classify_deadline_anomaly(norm_iso, reference_date=reference_date)

    with db_session(vault_db_path) as conn:
        existing_rows = [
            dict(r)
            for r in conn.execute("SELECT * FROM deadlines ORDER BY deadline_id ASC").fetchall()
        ]

        matched_row: dict[str, Any] | None = None
        best_sim = 0.0
        for row in existing_rows:
            if row["deadline_type"] != dtype:
                continue
            sim = event_similarity(event_name, slug, str(row["event_name"]), str(row["canonical_event_slug"]))
            if sim >= 0.72 and sim > best_sim:
                best_sim = sim
                matched_row = row

        # Anomalous date NEVER silently overwrites an existing ACTIVE deadline!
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

            # CONFLICT_NEEDS_REVIEW: preserve BOTH dates and BOTH verbatim quotes!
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

        # Brand new active deadline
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
