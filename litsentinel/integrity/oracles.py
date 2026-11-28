"""Zero-Trust Retraction & Metadata Oracles (Offline SQLite + Live Crossref & OpenAlex).

Hard invariants (F-04, SPEC.md §3.1 & §8.1):
- Bundled `data/retraction_index.db` (<500 KB) indexes `(doi)`, `(title_norm, first_author_norm)`,
  AND `(first_author_norm)` so offline resolution works cleanly even at 5,000+ synced rows.
- Zero-Trust Oracle Provenance: `papers.retraction_status` may ONLY be mutated by an authentic
  `OracleVerdict` minted inside this module with the unexported `_ORACLE_TOKEN` sentinel and
  `provenance_verified=True`. LLM text or forged constructors can NEVER set retraction status!
- Graceful API degradation: Crossref 429/5xx/timeout pivots automatically to OpenAlex + local index
  and marks `verification_confidence="partial_fallback"`.
"""

from __future__ import annotations

import asyncio
import csv
import io
import json
import re
import sqlite3
import unicodedata
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import quote, quote_plus

import httpx

from litsentinel.security.policy import PolicyDeniedError
from litsentinel.security.ssrf import SafeHttpFetcher
from litsentinel.vault.db import db_session

TRUSTED_ORACLE_SOURCES = frozenset({"crossref", "openalex", "retraction_watch_local"})
VALID_RETRACTION_STATUSES = frozenset(
    {"CLEAN", "RETRACTED", "CORRECTION", "EXPRESSION_OF_CONCERN", "UNKNOWN"}
)
RETRACTION_SEVERITY: dict[str, int] = {
    "UNKNOWN": 0,
    "CLEAN": 1,
    "CORRECTION": 2,
    "EXPRESSION_OF_CONCERN": 3,
    "RETRACTED": 4,
}

# Unexported module-private sentinel preventing external callers from forging trusted OracleVerdicts
_ORACLE_TOKEN = object()

RETRACTION_INDEX_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS retractions (
    doi TEXT PRIMARY KEY,
    title TEXT NOT NULL,
    title_norm TEXT NOT NULL,
    first_author TEXT NOT NULL,
    first_author_norm TEXT NOT NULL,
    year INTEGER,
    status TEXT NOT NULL DEFAULT 'RETRACTED',
    retraction_date TEXT,
    retraction_reason TEXT,
    source TEXT NOT NULL DEFAULT 'retraction_watch_local'
);
CREATE INDEX IF NOT EXISTS idx_retractions_title_author
    ON retractions(title_norm, first_author_norm);
CREATE INDEX IF NOT EXISTS idx_retractions_author
    ON retractions(first_author_norm);
"""

_DOI_PREFIX_RE = re.compile(r"^(?:https?://(?:dx\.)?doi\.org/|doi:\s*)", re.IGNORECASE)
_TITLE_PREFIX_RE = re.compile(r"^(?:retracted|withdrawn)\s*:\s*", re.IGNORECASE)
_NON_ALNUM_RE = re.compile(r"[^a-z0-9\s]+")
_MULTI_SPACE_RE = re.compile(r"\s+")
_AUTHOR_NOISE_RE = re.compile(r"\b(?:et\s+al\.?|jr\.?|sr\.?|ii|iii|iv|phd|md|prof\.?|dr\.?)\b", re.IGNORECASE)
_SURNAME_PARTICLES = frozenset(
    {"van", "von", "de", "del", "della", "da", "di", "la", "le", "der", "den", "du", "st", "saint", "al", "el", "bin", "ben"}
)


class UntrustedProvenanceError(PermissionError):
    """Raised when non-oracle/LLM-derived data attempts to mutate papers.retraction_status (F-04)."""


def _strip_diacritics(text: str) -> str:
    """Decompose Unicode via NFKD and strip combining marks ('Schön' -> 'Schon', 'Lesné' -> 'Lesne')."""
    return "".join(ch for ch in unicodedata.normalize("NFKD", text) if not unicodedata.combining(ch))


def normalize_doi(doi: str | None) -> str | None:
    """Normalize DOI and reject unsafe whitespace, traversal segments ('..'), query/fragment chars (Audit P2 #6)."""
    if not doi:
        return None
    cleaned = _DOI_PREFIX_RE.sub("", doi.strip()).strip().rstrip(".,;)]}")
    cleaned = cleaned.lower()
    if not cleaned.startswith("10.") or "/" not in cleaned:
        return None
    if any(ch.isspace() or ord(ch) < 32 or ch in "?#\\" for ch in cleaned):
        return None
    if any(seg in ("", ".", "..") for seg in cleaned.split("/")):
        return None
    return cleaned


def normalize_title(title: str | None) -> str:
    if not title:
        return ""
    norm = _strip_diacritics(title).lower()
    norm = _NON_ALNUM_RE.sub(" ", norm)
    return _MULTI_SPACE_RE.sub(" ", norm).strip()


def _extract_compound_surname(tokens: list[str]) -> str:
    """Walk backwards from the last token including preceding nobiliary particles ('Jan van der Waals' -> 'vanderwaals')."""
    if not tokens:
        return ""
    idx = len(tokens) - 1
    parts = [tokens[idx]]
    idx -= 1
    while idx >= 0 and tokens[idx].lower() in _SURNAME_PARTICLES:
        parts.insert(0, tokens[idx])
        idx -= 1
    return "".join(parts)


def normalize_first_author(author: str | None) -> str:
    """Extract normalized lowercase ASCII surname symmetrically across citation formats:
    'R. Patel et al.', 'Patel, R.', 'R. Patel, E. Smith', 'R. Patel, Jr.', 'Jan Hendrik Schön',
    'Jan van der Waals' == 'van der Waals, J.' (Audit P2 #1)."""
    if not author:
        return ""
    text = _strip_diacritics(author).strip()
    first = re.split(r";|\band\b|&", text, maxsplit=1, flags=re.IGNORECASE)[0].strip()
    first = re.sub(r"\(\d{4}\)", " ", first)
    first = _AUTHOR_NOISE_RE.sub(" ", first)
    first = re.sub(r"\s+", " ", first).strip(" ,.;:")

    if "," in first:
        left, _right = [p.strip() for p in first.split(",", 1)]
        left_tokens = re.findall(r"[A-Za-z][A-Za-z\-']*", left)
        if len(left_tokens) == 1:
            surname_part = left_tokens[0]
        elif len(left_tokens) >= 2 and all(t.lower() in _SURNAME_PARTICLES for t in left_tokens[:-1]):
            surname_part = "".join(left_tokens)
        else:
            long_tokens = [t for t in left_tokens if len(t) > 1]
            surname_part = _extract_compound_surname(long_tokens or left_tokens)
    else:
        tokens = [t for t in re.findall(r"[A-Za-z][A-Za-z\-']*", first) if len(t) > 1]
        if not tokens:
            tokens = re.findall(r"[A-Za-z][A-Za-z\-']*", first)
        surname_part = _extract_compound_surname(tokens) if tokens else first
    return _NON_ALNUM_RE.sub("", surname_part.lower()).strip()


def _title_token_jaccard(a: str, b: str, *, min_tokens: int = 3) -> float:
    """Token Jaccard over significant tokens (>=3 chars) requiring a minimum token count to prevent short-title FPs."""
    ta = {t for t in a.split() if len(t) >= 3}
    tb = {t for t in b.split() if len(t) >= 3}
    if len(ta) < min_tokens or len(tb) < min_tokens:
        return 0.0
    return len(ta & tb) / len(ta | tb)


@dataclass(frozen=True)
class OracleVerdict:
    """Immutable deterministic Tier-0 oracle result enforcing Zero-Trust Oracle Provenance."""

    status: str  # CLEAN | RETRACTED | CORRECTION | EXPRESSION_OF_CONCERN | UNKNOWN
    source: str  # crossref | openalex | retraction_watch_local
    doi: str | None = None
    title: str = ""
    first_author: str = ""
    year: int | None = None
    retraction_date: str | None = None
    retraction_reason: str | None = None
    verification_confidence: str = "unverified"  # verified | partial_fallback | unverified
    provenance_verified: bool = False
    fallback_used: bool = False
    raw_signals: dict[str, Any] = field(default_factory=dict)
    _oracle_token: object | None = field(default=None, repr=False, compare=False)

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "source": self.source,
            "doi": self.doi,
            "title": self.title,
            "first_author": self.first_author,
            "year": self.year,
            "retraction_date": self.retraction_date,
            "retraction_reason": self.retraction_reason,
            "verification_confidence": self.verification_confidence,
            "provenance_verified": self.provenance_verified,
            "fallback_used": self.fallback_used,
        }


def _mint_trusted_verdict(**kwargs: Any) -> OracleVerdict:
    """Internal factory stamping an OracleVerdict with the unexported _ORACLE_TOKEN sentinel."""
    kwargs["provenance_verified"] = True
    kwargs["_oracle_token"] = _ORACLE_TOKEN
    if "doi" in kwargs and kwargs["doi"] is not None:
        kwargs["doi"] = normalize_doi(str(kwargs["doi"])) or kwargs["doi"]
    return OracleVerdict(**kwargs)


def assert_trusted_oracle_verdict(verdict: Any) -> OracleVerdict:
    """F-04 guard: ONLY authentic Tier-0 OracleVerdicts minted by this module may mutate papers.retraction_status."""
    if not isinstance(verdict, OracleVerdict):
        raise UntrustedProvenanceError(
            "Zero-Trust Oracle Provenance violation: retraction status requires a Tier-0 OracleVerdict"
        )
    if (
        not verdict.provenance_verified
        or verdict._oracle_token is not _ORACLE_TOKEN
        or verdict.source not in TRUSTED_ORACLE_SOURCES
    ):
        raise UntrustedProvenanceError(
            f"Zero-Trust Oracle Provenance violation: untrusted or forged verdict source '{verdict.source}'"
        )
    if verdict.status not in VALID_RETRACTION_STATUSES:
        raise UntrustedProvenanceError(f"Invalid retraction status: {verdict.status!r}")
    return verdict


def titles_match(title_a: str | None, title_b: str | None) -> bool:
    """Return True iff two paper titles match after RETRACTED/WITHDRAWN prefix stripping & normalization."""
    norm_a = normalize_title(_TITLE_PREFIX_RE.sub("", title_a or ""))
    norm_b = normalize_title(_TITLE_PREFIX_RE.sub("", title_b or ""))
    if not norm_a or not norm_b:
        return False
    return norm_a == norm_b or _title_token_jaccard(norm_a, norm_b, min_tokens=3) >= 0.72


def verdict_matches_paper(
    verdict: OracleVerdict,
    *,
    paper_doi: str | None,
    paper_title: str | None,
) -> bool:
    """F-04 confused-deputy guard: confirm an OracleVerdict actually identifies the target paper."""
    p_doi = normalize_doi(paper_doi)
    v_doi = normalize_doi(verdict.doi)
    if p_doi and v_doi:
        return p_doi == v_doi

    return titles_match(paper_title, verdict.title)


def _apply_oracle_retraction_status_on_conn(
    conn: sqlite3.Connection,
    paper_id: str,
    trusted: OracleVerdict,
) -> bool:
    norm_doi = normalize_doi(trusted.doi)
    row = conn.execute(
        "SELECT doi, title, retraction_status, verification_confidence FROM papers WHERE paper_id = ?",
        (paper_id,),
    ).fetchone()
    if row is None:
        return False

    if not verdict_matches_paper(trusted, paper_doi=row["doi"], paper_title=row["title"]):
        raise UntrustedProvenanceError(
            f"Zero-Trust Oracle Provenance violation: verdict ({trusted.doi or trusted.title!r}) "
            f"does not match target paper '{paper_id}' ({row['doi'] or row['title']!r})"
        )

    cur_status = str(row["retraction_status"] or "UNKNOWN")
    cur_conf = str(row["verification_confidence"] or "unverified")
    cur_rank = RETRACTION_SEVERITY.get(cur_status, 0)
    new_rank = RETRACTION_SEVERITY.get(trusted.status, 0)

    if new_rank < cur_rank:
        if norm_doi:
            conn.execute(
                "UPDATE papers SET doi = COALESCE(NULLIF(doi, ''), ?) WHERE paper_id = ?",
                (norm_doi, paper_id),
            )
        return False

    final_conf = trusted.verification_confidence
    if new_rank == cur_rank and cur_conf == "verified" and final_conf != "verified":
        final_conf = "verified"

    cur = conn.execute(
        """
        UPDATE papers
        SET retraction_status = ?, verification_confidence = ?,
            doi = COALESCE(NULLIF(doi, ''), ?)
        WHERE paper_id = ?
        """,
        (trusted.status, final_conf, norm_doi, paper_id),
    )
    return cur.rowcount > 0


def apply_oracle_retraction_status(
    vault_db_path: Path,
    paper_id: str,
    verdict: OracleVerdict,
    *,
    conn: sqlite3.Connection | None = None,
) -> bool:
    """Mutate vault.db:papers.retraction_status strictly from a verified Tier-0 OracleVerdict.

    Returns True iff `retraction_status`/`verification_confidence` was applied (False when the paper
    row does not exist or when a lower-severity downgrade was blocked, even if an empty DOI was backfilled).
    Supports an optional caller-owned SQLite `conn` for single-transaction atomic commits.
    """
    trusted = assert_trusted_oracle_verdict(verdict)
    if conn is not None:
        return _apply_oracle_retraction_status_on_conn(conn, paper_id, trusted)
    with db_session(vault_db_path) as local_conn:
        return _apply_oracle_retraction_status_on_conn(local_conn, paper_id, trusted)


def init_retraction_index(db_path: Path) -> None:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path), timeout=10.0)
    try:
        conn.executescript(RETRACTION_INDEX_SCHEMA_SQL)
        conn.commit()
    finally:
        conn.close()


def upsert_retraction_records(db_path: Path, records: list[dict[str, Any]]) -> int:
    """Insert or update normalized retraction entries into data/retraction_index.db."""
    init_retraction_index(db_path)
    count = 0
    conn = sqlite3.connect(str(db_path), timeout=10.0)
    try:
        for rec in records:
            doi = normalize_doi(rec.get("doi"))
            title = str(rec.get("title") or "").strip()
            if not doi or not title:
                continue
            first_author = str(rec.get("first_author") or "Unknown").strip()
            status = str(rec.get("status") or "RETRACTED").upper()
            if status not in {"RETRACTED", "CORRECTION", "EXPRESSION_OF_CONCERN"}:
                status = "RETRACTED"

            year_val: int | None = None
            raw_year = rec.get("year")
            if raw_year not in (None, ""):
                try:
                    year_val = int(raw_year)
                except (TypeError, ValueError):
                    year_val = None

            conn.execute(
                """
                INSERT OR REPLACE INTO retractions (
                    doi, title, title_norm, first_author, first_author_norm,
                    year, status, retraction_date, retraction_reason, source
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    doi,
                    title,
                    normalize_title(title),
                    first_author,
                    normalize_first_author(first_author),
                    year_val,
                    status,
                    rec.get("retraction_date"),
                    rec.get("retraction_reason"),
                    str(rec.get("source") or "retraction_watch_local"),
                ),
            )
            count += 1
        conn.commit()
    finally:
        conn.close()
    return count


def sync_retraction_index_from_csv(csv_text: str, db_path: Path, *, max_rows: int = 5000) -> int:
    """Import Retraction Watch CSV rows (stripping UTF-8 BOM, removing Reinstatements & skipping invalid DOIs)."""
    cleaned_csv = (csv_text or "").lstrip("\ufeff")
    reader = csv.DictReader(io.StringIO(cleaned_csv))
    batch: list[dict[str, Any]] = []
    reinstated_dois: list[str] = []

    for row in reader:
        nature = (row.get("RetractionNature") or row.get("status") or "Retraction").lower()
        doi = normalize_doi(row.get("OriginalPaperDOI") or row.get("doi") or row.get("DOI"))
        # Explicitly skip Reinstatements AND remove any stale RETRACTED entry for reinstated DOIs! (Audit P2 #6)
        if "reinstat" in nature:
            if doi:
                reinstated_dois.append(doi)
            continue
        if len(batch) >= max_rows:
            continue
        title = str(row.get("Title") or row.get("title") or "").strip()
        if not doi or not title:
            continue
        author = row.get("Author") or row.get("first_author") or row.get("Authors") or "Unknown"
        if "expression" in nature:
            status = "EXPRESSION_OF_CONCERN"
        elif "correction" in nature or "erratum" in nature or "corrigendum" in nature:
            status = "CORRECTION"
        else:
            status = "RETRACTED"
        raw_date = row.get("RetractionDate") or row.get("retraction_date") or ""
        reason = row.get("Reason") or row.get("retraction_reason") or "Retraction Watch record"
        year_raw = row.get("OriginalPaperDate") or row.get("year") or ""
        year_match = re.search(r"\b(19|20)\d{2}\b", str(year_raw))
        batch.append(
            {
                "doi": doi,
                "title": title,
                "first_author": author.split(";")[0].strip(),
                "year": int(year_match.group(0)) if year_match else None,
                "status": status,
                "retraction_date": str(raw_date)[:32] or None,
                "retraction_reason": str(reason)[:400],
                "source": "retraction_watch_local",
            }
        )

    added = upsert_retraction_records(db_path, batch)
    if reinstated_dois and db_path.exists():
        conn = sqlite3.connect(str(db_path), timeout=10.0)
        try:
            conn.executemany("DELETE FROM retractions WHERE doi = ?", [(d,) for d in set(reinstated_dois)])
            conn.commit()
        finally:
            conn.close()
    return added


class OracleClient:
    """Air-gapped + live Crossref/OpenAlex retraction & metadata resolver."""

    def __init__(
        self,
        *,
        local_index_path: Path,
        fetcher: SafeHttpFetcher | None = None,
        online: bool = False,
    ) -> None:
        self.local_index_path = local_index_path
        self.fetcher = fetcher
        self.online = online

    def lookup_local_index(
        self,
        *,
        doi: str | None = None,
        title: str | None = None,
        author: str | None = None,
    ) -> OracleVerdict | None:
        """Query compact data/retraction_index.db by (doi) OR indexed (title_norm, first_author_norm)."""
        if not self.local_index_path.exists():
            return None

        norm_doi = normalize_doi(doi)
        norm_title = normalize_title(title)
        norm_author = normalize_first_author(author)

        conn = sqlite3.connect(str(self.local_index_path), timeout=5.0)
        conn.row_factory = sqlite3.Row
        try:
            row: sqlite3.Row | None = None
            if norm_doi:
                row = conn.execute(
                    "SELECT * FROM retractions WHERE doi = ?", (norm_doi,)
                ).fetchone()

            if row is None and norm_title and norm_author:
                row = conn.execute(
                    "SELECT * FROM retractions WHERE title_norm = ? AND first_author_norm = ? LIMIT 1",
                    (norm_title, norm_author),
                ).fetchone()

            if row is None and norm_title and not norm_author:
                row = conn.execute(
                    "SELECT * FROM retractions WHERE title_norm = ? LIMIT 1",
                    (norm_title,),
                ).fetchone()

            if row is None and norm_title:
                sig_tokens = [t for t in norm_title.split() if len(t) >= 3]
                if len(sig_tokens) >= 3:
                    if norm_author:
                        candidates = conn.execute(
                            "SELECT * FROM retractions WHERE first_author_norm = ?", (norm_author,)
                        ).fetchall()
                    else:
                        anchor = max(sig_tokens, key=len)
                        candidates = conn.execute(
                            "SELECT * FROM retractions WHERE title_norm LIKE ?", (f"%{anchor}%",)
                        ).fetchall()
                    best_row: sqlite3.Row | None = None
                    best_sim = 0.0
                    for cand in candidates:
                        sim = _title_token_jaccard(norm_title, str(cand["title_norm"]), min_tokens=3)
                        if sim > best_sim:
                            best_sim = sim
                            best_row = cand
                    if best_row is not None and best_sim >= 0.72:
                        row = best_row

            if row is None:
                return None

            return _mint_trusted_verdict(
                status=str(row["status"]),
                source="retraction_watch_local",
                doi=str(row["doi"]),
                title=str(row["title"]),
                first_author=str(row["first_author"]),
                year=int(row["year"]) if row["year"] is not None else None,
                retraction_date=row["retraction_date"],
                retraction_reason=row["retraction_reason"],
                verification_confidence="verified",
                fallback_used=False,
            )
        finally:
            conn.close()

    async def resolve_paper_metadata(
        self,
        *,
        title: str | None = None,
        author: str | None = None,
        doi: str | None = None,
    ) -> dict[str, Any]:
        """Resolve canonical DOI & metadata offline first, then Crossref -> OpenAlex when online."""
        local = await asyncio.to_thread(self.lookup_local_index, doi=doi, title=title, author=author)
        if local is not None:
            return {
                "resolved": True,
                "doi": local.doi,
                "title": local.title,
                "first_author": local.first_author,
                "year": local.year,
                "source": local.source,
                "retraction_status_hint": local.status,
                "verification_confidence": "verified",
                "fallback_used": False,
            }

        norm_doi = normalize_doi(doi)
        if not self.online or self.fetcher is None:
            return {
                "resolved": bool(norm_doi),
                "doi": norm_doi,
                "title": (title or "").strip(),
                "first_author": (author or "").strip(),
                "year": None,
                "source": "offline_unresolved",
                "verification_confidence": "unverified",
                "fallback_used": False,
            }

        crossref_failed = False
        query_parts = [p for p in (title, author) if p and p.strip()]
        query_str = " ".join(query_parts).strip()

        if norm_doi:
            cr = await self._fetch_crossref_work(norm_doi)
            if cr is not None:
                return cr
            crossref_failed = True
        elif query_str:
            cr = await self._search_crossref(query_str, title=title, author=author)
            if cr is not None:
                return cr
            crossref_failed = True

        oa = await self._search_openalex(doi=norm_doi, title=title, author=author)
        if oa is not None:
            oa["fallback_used"] = crossref_failed
            if crossref_failed:
                oa["verification_confidence"] = "partial_fallback"
            return oa

        return {
            "resolved": bool(norm_doi),
            "doi": norm_doi,
            "title": (title or "").strip(),
            "first_author": (author or "").strip(),
            "year": None,
            "source": "unresolved",
            "verification_confidence": "partial_fallback" if crossref_failed else "unverified",
            "fallback_used": crossref_failed,
        }

    async def check_retraction_oracle(
        self,
        *,
        doi: str | None = None,
        title: str | None = None,
        author: str | None = None,
    ) -> OracleVerdict:
        """Deterministic Tier-0 retraction verification (local RW SQLite + Crossref + OpenAlex cross-check/failover)."""
        local = await asyncio.to_thread(self.lookup_local_index, doi=doi, title=title, author=author)
        if local is not None:
            return local

        norm_doi = normalize_doi(doi)
        if not self.online or self.fetcher is None:
            return _mint_trusted_verdict(
                status="UNKNOWN",
                source="retraction_watch_local",
                doi=norm_doi,
                title=(title or "").strip(),
                first_author=(author or "").strip(),
                verification_confidence="unverified",
                fallback_used=False,
            )

        if not norm_doi and title:
            meta = await self.resolve_paper_metadata(title=title, author=author)
            norm_doi = normalize_doi(meta.get("doi"))
            if norm_doi:
                local_after = await asyncio.to_thread(self.lookup_local_index, doi=norm_doi)
                if local_after is not None:
                    return local_after

        if not norm_doi:
            return _mint_trusted_verdict(
                status="UNKNOWN",
                source="retraction_watch_local",
                doi=None,
                title=(title or "").strip(),
                first_author=(author or "").strip(),
                verification_confidence="unverified",
                fallback_used=False,
            )

        # 2. Live Crossref check (propagate PolicyDeniedError — never mask allowlist violations!)
        crossref_failed = False
        crossref_clean_verdict: OracleVerdict | None = None
        try:
            url = f"https://api.crossref.org/works/{quote(norm_doi, safe='/')}"
            status_code, _final, body, _hdrs = await self.fetcher.fetch_bytes(url, max_retries=1)
            if status_code == 200:
                data = json.loads(body.decode("utf-8", errors="replace"))
                msg = data.get("message") or {}
                verdict = _parse_crossref_retraction(norm_doi, msg)
                if verdict.status != "CLEAN":
                    return verdict
                crossref_clean_verdict = verdict
            elif status_code in {429, 500, 502, 503, 504}:
                crossref_failed = True
        except PolicyDeniedError:
            raise
        except (httpx.HTTPError, json.JSONDecodeError, OSError, ValueError, TypeError):
            crossref_failed = True

        # 3. OpenAlex cross-check / graceful failover
        openalex_failed = False
        try:
            oa_url = f"https://api.openalex.org/works/https://doi.org/{quote(norm_doi, safe='/')}"
            status_code, _final, body, _hdrs = await self.fetcher.fetch_bytes(oa_url, max_retries=1)
            if status_code == 200:
                work = json.loads(body.decode("utf-8", errors="replace"))
                is_retracted = bool(work.get("is_retracted"))
                oa_title = str(work.get("title") or (crossref_clean_verdict.title if crossref_clean_verdict else title) or "").strip()
                authorships = work.get("authorships") or []
                oa_first_author = (
                    str((authorships[0].get("author") or {}).get("display_name") or "").strip()
                    if authorships and isinstance(authorships[0], dict)
                    else ""
                )
                resolved_author = (
                    (author or "").strip()
                    or (crossref_clean_verdict.first_author if crossref_clean_verdict else "").strip()
                    or oa_first_author
                )
                if is_retracted:
                    return _mint_trusted_verdict(
                        status="RETRACTED",
                        source="openalex",
                        doi=norm_doi,
                        title=oa_title,
                        first_author=resolved_author,
                        year=work.get("publication_year"),
                        retraction_reason="Flagged retracted in OpenAlex",
                        verification_confidence="partial_fallback" if crossref_failed else "verified",
                        fallback_used=crossref_failed,
                    )
                if crossref_clean_verdict is not None:
                    return crossref_clean_verdict
                return _mint_trusted_verdict(
                    status="CLEAN",
                    source="openalex",
                    doi=norm_doi,
                    title=oa_title,
                    first_author=resolved_author,
                    year=work.get("publication_year"),
                    verification_confidence="partial_fallback" if crossref_failed else "verified",
                    fallback_used=crossref_failed,
                )
            elif status_code in {429, 500, 502, 503, 504}:
                openalex_failed = True
        except PolicyDeniedError:
            raise
        except (httpx.HTTPError, json.JSONDecodeError, OSError, ValueError, TypeError):
            openalex_failed = True

        if crossref_clean_verdict is not None:
            return crossref_clean_verdict

        # Distinguish clean 404 (unindexed new preprint -> unverified, fallback_used=False) from upstream failure! (Audit P2 #3)
        any_upstream_error = crossref_failed or openalex_failed
        return _mint_trusted_verdict(
            status="UNKNOWN",
            source="retraction_watch_local",
            doi=norm_doi,
            title=(title or "").strip(),
            first_author=(author or "").strip(),
            verification_confidence="partial_fallback" if any_upstream_error else "unverified",
            fallback_used=any_upstream_error,
        )

    async def _fetch_crossref_work(self, norm_doi: str) -> dict[str, Any] | None:
        assert self.fetcher is not None
        try:
            url = f"https://api.crossref.org/works/{quote(norm_doi, safe='/')}"
            code, _, body, _ = await self.fetcher.fetch_bytes(url, max_retries=1)
            if code != 200:
                return None
            msg = (json.loads(body.decode("utf-8", errors="replace"))).get("message") or {}
            titles = msg.get("title") or []
            authors = msg.get("author") or []
            first_auth = (
                f"{authors[0].get('given', '')} {authors[0].get('family', '')}".strip()
                if authors
                else ""
            )
            year = _extract_crossref_year(msg)
            return {
                "resolved": True,
                "doi": normalize_doi(msg.get("DOI")) or norm_doi,
                "title": str(titles[0]) if titles else "",
                "first_author": first_auth,
                "year": year,
                "source": "crossref",
                "verification_confidence": "verified",
                "fallback_used": False,
            }
        except PolicyDeniedError:
            raise
        except (httpx.HTTPError, json.JSONDecodeError, OSError, ValueError, TypeError):
            return None

    async def _search_crossref(
        self, query_str: str, *, title: str | None, author: str | None
    ) -> dict[str, Any] | None:
        assert self.fetcher is not None
        try:
            url = f"https://api.crossref.org/works?query.bibliographic={quote_plus(query_str)}&rows=5"
            code, _, body, _ = await self.fetcher.fetch_bytes(url, max_retries=1)
            if code != 200:
                return None
            items = ((json.loads(body.decode("utf-8", errors="replace"))).get("message") or {}).get("items") or []
            want_title = normalize_title(title)
            want_author = normalize_first_author(author)
            for item in items:
                cand_title = str((item.get("title") or [""])[0])
                if want_title:
                    cand_norm = normalize_title(cand_title)
                    if cand_norm != want_title and _title_token_jaccard(want_title, cand_norm, min_tokens=3) < 0.60:
                        continue
                cand_doi = normalize_doi(item.get("DOI"))
                if not cand_doi:
                    continue
                authors = item.get("author") or []
                cand_author_norms = {
                    normalize_first_author(f"{a.get('given', '')} {a.get('family', '')}".strip())
                    for a in authors
                    if isinstance(a, dict)
                }
                if want_author and cand_author_norms and want_author not in cand_author_norms:
                    continue
                first_auth = (
                    f"{authors[0].get('given', '')} {authors[0].get('family', '')}".strip()
                    if authors
                    else (author or "")
                )
                return {
                    "resolved": True,
                    "doi": cand_doi,
                    "title": cand_title,
                    "first_author": first_auth,
                    "year": _extract_crossref_year(item),
                    "source": "crossref",
                    "verification_confidence": "verified",
                    "fallback_used": False,
                }
        except PolicyDeniedError:
            raise
        except (httpx.HTTPError, json.JSONDecodeError, OSError, ValueError, TypeError):
            return None
        return None

    async def _search_openalex(
        self, *, doi: str | None, title: str | None, author: str | None
    ) -> dict[str, Any] | None:
        assert self.fetcher is not None
        try:
            if doi:
                url = f"https://api.openalex.org/works/https://doi.org/{quote(doi, safe='/')}"
                code, _, body, _ = await self.fetcher.fetch_bytes(url, max_retries=1)
                if code != 200:
                    return None
                work = json.loads(body.decode("utf-8", errors="replace"))
                works = [work]
            elif title:
                search_q = " ".join(p.strip() for p in (title, author) if p and p.strip())
                url = f"https://api.openalex.org/works?search={quote_plus(search_q)}&per-page=5"
                code, _, body, _ = await self.fetcher.fetch_bytes(url, max_retries=1)
                if code != 200:
                    return None
                works = (json.loads(body.decode("utf-8", errors="replace"))).get("results") or []
            else:
                return None

            want_title = normalize_title(title)
            want_author = normalize_first_author(author)
            for w in works:
                cand_title = str(w.get("title") or "")
                if want_title:
                    cand_norm = normalize_title(cand_title)
                    if cand_norm != want_title and _title_token_jaccard(want_title, cand_norm, min_tokens=3) < 0.60:
                        continue
                cand_doi = normalize_doi(w.get("doi")) or doi
                if not cand_doi:
                    continue
                authorships = w.get("authorships") or []
                cand_author_norms = {
                    normalize_first_author(str((au.get("author") or {}).get("display_name") or ""))
                    for au in authorships
                    if isinstance(au, dict)
                }
                if want_author and cand_author_norms and want_author not in cand_author_norms:
                    continue
                first_auth = (
                    str((authorships[0].get("author") or {}).get("display_name") or "")
                    if authorships
                    else (author or "")
                )
                return {
                    "resolved": True,
                    "doi": cand_doi,
                    "title": cand_title,
                    "first_author": first_auth,
                    "year": w.get("publication_year"),
                    "source": "openalex",
                    "verification_confidence": "verified",
                    "fallback_used": False,
                }
        except PolicyDeniedError:
            raise
        except (httpx.HTTPError, json.JSONDecodeError, OSError, ValueError, TypeError):
            return None
        return None


def _extract_crossref_year(msg: dict[str, Any]) -> int | None:
    for key in ("published-print", "published-online", "issued", "created"):
        parts = (msg.get(key) or {}).get("date-parts") or []
        if parts and isinstance(parts[0], list) and parts[0] and isinstance(parts[0][0], int) and not isinstance(parts[0][0], bool):
            return int(parts[0][0])
    return None


def _format_crossref_date_parts(date_obj: Any) -> str | None:
    """Safely format Crossref {'date-parts': [[Y, M, D]]}, tolerating [[None]] without raising TypeError (Audit P1 #4)."""
    if not isinstance(date_obj, dict):
        return None
    dparts = date_obj.get("date-parts")
    if not isinstance(dparts, list) or not dparts or not isinstance(dparts[0], list) or not dparts[0]:
        return None
    nums = dparts[0][:3]
    if not all(isinstance(x, int) and not isinstance(x, bool) for x in nums):
        return None
    return "-".join(f"{x:02d}" for x in nums)


def _parse_crossref_retraction(norm_doi: str, msg: dict[str, Any]) -> OracleVerdict:
    titles = msg.get("title") or []
    title = str(titles[0]) if titles else ""
    authors = msg.get("author") or []
    first_auth = (
        f"{authors[0].get('given', '')} {authors[0].get('family', '')}".strip()
        if authors
        else ""
    )

    retraction_status = "CLEAN"
    reason: str | None = None
    ret_date: str | None = None

    def _upgrade(new_status: str, new_reason: str, new_date: str | None = None) -> None:
        nonlocal retraction_status, reason, ret_date
        if RETRACTION_SEVERITY[new_status] > RETRACTION_SEVERITY[retraction_status]:
            retraction_status = new_status
            reason = new_reason
            ret_date = new_date
        elif new_status == retraction_status and new_date and not ret_date:
            ret_date = new_date

    # 1. Explicit Crossref relation.is-retracted-by
    rel = msg.get("relation") or {}
    if rel.get("is-retracted-by"):
        _upgrade("RETRACTED", "Crossref relation.is-retracted-by")

    # 2. Inspect `updated-by` (notices pointing TO this original paper) + self-targeted `update-to`
    updates: list[dict[str, Any]] = []
    for entry in msg.get("updated-by") or []:
        if isinstance(entry, dict):
            updates.append(entry)
    for entry in msg.get("update-to") or []:
        if isinstance(entry, dict) and normalize_doi(entry.get("DOI")) == norm_doi:
            updates.append(entry)

    for upd in updates:
        u_type = str(upd.get("type") or upd.get("label") or "").lower()
        u_label = upd.get("label") or upd.get("type")
        parsed_date = _format_crossref_date_parts(upd.get("updated"))

        if "retract" in u_type or "withdraw" in u_type:
            _upgrade("RETRACTED", f"Crossref update: {u_label}", parsed_date)
        elif "expression" in u_type:
            _upgrade("EXPRESSION_OF_CONCERN", f"Crossref update: {u_label}", parsed_date)
        elif "correction" in u_type or "erratum" in u_type or "corrigendum" in u_type:
            _upgrade("CORRECTION", f"Crossref update: {u_label}", parsed_date)

    # 3. Title explicitly prefixed with "RETRACTED:" or "WITHDRAWN:"
    low_title = title.lower()
    if low_title.startswith("retracted:") or low_title.startswith("withdrawn:"):
        _upgrade("RETRACTED", "Crossref title marked RETRACTED/WITHDRAWN")

    return _mint_trusted_verdict(
        status=retraction_status,
        source="crossref",
        doi=norm_doi,
        title=title,
        first_author=first_auth,
        year=_extract_crossref_year(msg),
        retraction_date=ret_date,
        retraction_reason=reason,
        verification_confidence="verified",
        fallback_used=False,
    )
