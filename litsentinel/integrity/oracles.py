"""Zero-Trust Retraction & Metadata Oracles (Offline SQLite + Live Crossref & OpenAlex).

Hard invariants (F-04, SPEC.md §3.1 & §8.1):
- Bundled `data/retraction_index.db` (<500 KB) indexes BOTH `(doi)` AND `(title_norm, first_author_norm)`
  so `resolve_paper_metadata(title, author)` works 100% air-gapped offline AND online.
- Zero-Trust Oracle Provenance: `papers.retraction_status` may ONLY be mutated by an authentic
  `OracleVerdict` produced by a deterministic Tier-0 oracle (`crossref`, `openalex`, or
  `retraction_watch_local`) with `provenance_verified=True`. LLM text can NEVER set retraction status!
- Graceful API degradation: Crossref 429/5xx/timeout pivots automatically to OpenAlex + local index
  and marks `verification_confidence="partial_fallback"`.
"""

from __future__ import annotations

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
CREATE INDEX IF NOT EXISTS idx_retractions_title
    ON retractions(title_norm);
"""

_DOI_PREFIX_RE = re.compile(r"^(?:https?://(?:dx\.)?doi\.org/|doi:\s*)", re.IGNORECASE)
_NON_ALNUM_RE = re.compile(r"[^a-z0-9\s]+")
_MULTI_SPACE_RE = re.compile(r"\s+")
_AUTHOR_NOISE_RE = re.compile(r"\b(?:et\s+al\.?|jr\.?|sr\.?|phd|md|prof\.?|dr\.?)\b", re.IGNORECASE)


class UntrustedProvenanceError(PermissionError):
    """Raised when non-oracle/LLM-derived data attempts to mutate papers.retraction_status (F-04)."""


def normalize_doi(doi: str | None) -> str | None:
    if not doi:
        return None
    cleaned = _DOI_PREFIX_RE.sub("", doi.strip()).strip().rstrip(".,;)]}")
    cleaned = cleaned.lower()
    if not cleaned.startswith("10.") or "/" not in cleaned:
        return None
    return cleaned


def normalize_title(title: str | None) -> str:
    if not title:
        return ""
    norm = unicodedata.normalize("NFKC", title).lower()
    norm = _NON_ALNUM_RE.sub(" ", norm)
    return _MULTI_SPACE_RE.sub(" ", norm).strip()


def normalize_first_author(author: str | None) -> str:
    """Extract normalized lowercase surname from varied citation formats ('R. Patel et al.', 'Patel, R.')."""
    if not author:
        return ""
    text = unicodedata.normalize("NFKC", author).strip()
    # Keep first author if separated by ';', ' and ', or '&'
    first = re.split(r";|\band\b|&", text, maxsplit=1, flags=re.IGNORECASE)[0].strip()
    first = _AUTHOR_NOISE_RE.sub(" ", first)
    first = re.sub(r"\(\d{4}\)", " ", first).strip()
    if "," in first:
        # "Patel, R." -> take surname before comma
        surname_part = first.split(",", 1)[0].strip()
    else:
        tokens = [t for t in re.findall(r"[A-Za-z][A-Za-z\-']*", first) if len(t) > 1]
        surname_part = tokens[-1] if tokens else first
    return _NON_ALNUM_RE.sub("", surname_part.lower()).strip()


def _title_token_jaccard(a: str, b: str) -> float:
    ta = {t for t in a.split() if len(t) >= 3}
    tb = {t for t in b.split() if len(t) >= 3}
    if not ta or not tb:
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
    verification_confidence: str = "verified"  # verified | partial_fallback | unverified
    provenance_verified: bool = True
    fallback_used: bool = False
    raw_signals: dict[str, Any] = field(default_factory=dict)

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


def assert_trusted_oracle_verdict(verdict: Any) -> OracleVerdict:
    """F-04 guard: ONLY deterministic Tier-0 OracleVerdicts may mutate papers.retraction_status."""
    if not isinstance(verdict, OracleVerdict):
        raise UntrustedProvenanceError(
            "Zero-Trust Oracle Provenance violation: retraction status requires a Tier-0 OracleVerdict"
        )
    if not verdict.provenance_verified or verdict.source not in TRUSTED_ORACLE_SOURCES:
        raise UntrustedProvenanceError(
            f"Zero-Trust Oracle Provenance violation: untrusted source '{verdict.source}'"
        )
    if verdict.status not in VALID_RETRACTION_STATUSES:
        raise UntrustedProvenanceError(f"Invalid retraction status: {verdict.status!r}")
    return verdict


def apply_oracle_retraction_status(
    vault_db_path: Path,
    paper_id: str,
    verdict: OracleVerdict,
) -> bool:
    """Mutate vault.db:papers.retraction_status strictly from a verified Tier-0 OracleVerdict."""
    trusted = assert_trusted_oracle_verdict(verdict)
    with db_session(vault_db_path) as conn:
        cur = conn.execute(
            """
            UPDATE papers
            SET retraction_status = ?, verification_confidence = ?,
                doi = COALESCE(doi, ?)
            WHERE paper_id = ?
            """,
            (trusted.status, trusted.verification_confidence, trusted.doi, paper_id),
        )
        return cur.rowcount > 0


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
                    int(rec["year"]) if rec.get("year") else None,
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
    """Import Retraction Watch CSV rows (or compact CSV) into data/retraction_index.db."""
    reader = csv.DictReader(io.StringIO(csv_text))
    batch: list[dict[str, Any]] = []
    for row in reader:
        if len(batch) >= max_rows:
            break
        doi = row.get("OriginalPaperDOI") or row.get("doi") or row.get("DOI")
        title = row.get("Title") or row.get("title")
        author = row.get("Author") or row.get("first_author") or row.get("Authors") or "Unknown"
        nature = (row.get("RetractionNature") or row.get("status") or "Retraction").lower()
        if "expression" in nature:
            status = "EXPRESSION_OF_CONCERN"
        elif "correction" in nature or "erratum" in nature:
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
    return upsert_retraction_records(db_path, batch)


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

            if row is None and norm_title:
                row = conn.execute(
                    "SELECT * FROM retractions WHERE title_norm = ? LIMIT 1",
                    (norm_title,),
                ).fetchone()

            # Fuzzy token overlap fallback for slightly shortened/paraphrased titles in alerts
            if row is None and norm_title:
                candidates = (
                    conn.execute(
                        "SELECT * FROM retractions WHERE first_author_norm = ?", (norm_author,)
                    ).fetchall()
                    if norm_author
                    else conn.execute("SELECT * FROM retractions").fetchall()
                )
                best_row: sqlite3.Row | None = None
                best_sim = 0.0
                for cand in candidates:
                    sim = _title_token_jaccard(norm_title, str(cand["title_norm"]))
                    if sim > best_sim:
                        best_sim = sim
                        best_row = cand
                if best_row is not None and best_sim >= 0.72:
                    row = best_row

            if row is None:
                return None

            return OracleVerdict(
                status=str(row["status"]),
                source="retraction_watch_local",
                doi=str(row["doi"]),
                title=str(row["title"]),
                first_author=str(row["first_author"]),
                year=int(row["year"]) if row["year"] is not None else None,
                retraction_date=row["retraction_date"],
                retraction_reason=row["retraction_reason"],
                verification_confidence="verified",
                provenance_verified=True,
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
        # 1. Air-gapped local index lookup first (instant, 0 network required!)
        local = self.lookup_local_index(doi=doi, title=title, author=author)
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

        # 2. Online Crossref bibliographic query -> graceful OpenAlex failover on 429/5xx/timeout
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

        # 3. Graceful fallback to OpenAlex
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
        """Deterministic Tier-0 retraction verification (local RW SQLite + Crossref + OpenAlex failover)."""
        # 1. Check bundled local Retraction Watch SQLite index first (100% air-gapped safe)
        local = self.lookup_local_index(doi=doi, title=title, author=author)
        if local is not None:
            return local

        norm_doi = normalize_doi(doi)
        if not self.online or self.fetcher is None:
            return OracleVerdict(
                status="CLEAN" if norm_doi else "UNKNOWN",
                source="retraction_watch_local",
                doi=norm_doi,
                title=(title or "").strip(),
                first_author=(author or "").strip(),
                verification_confidence="verified" if norm_doi else "unverified",
                provenance_verified=True,
                fallback_used=False,
            )

        # Resolve missing DOI online if only title/author was provided
        if not norm_doi and title:
            meta = await self.resolve_paper_metadata(title=title, author=author)
            norm_doi = normalize_doi(meta.get("doi"))
            # Re-check local index once DOI is resolved
            if norm_doi:
                local_after = self.lookup_local_index(doi=norm_doi)
                if local_after is not None:
                    return local_after

        if not norm_doi:
            return OracleVerdict(
                status="UNKNOWN",
                source="retraction_watch_local",
                doi=None,
                title=(title or "").strip(),
                first_author=(author or "").strip(),
                verification_confidence="unverified",
                provenance_verified=True,
                fallback_used=False,
            )

        # 2. Live Crossref check
        crossref_failed = False
        try:
            url = f"https://api.crossref.org/works/{quote(norm_doi, safe='/')}"
            status_code, _final, body, _hdrs = await self.fetcher.fetch_bytes(url, max_retries=1)
            if status_code == 200:
                data = json.loads(body.decode("utf-8", errors="replace"))
                msg = data.get("message") or {}
                verdict = _parse_crossref_retraction(norm_doi, msg)
                if verdict.status != "CLEAN":
                    return verdict
                # Crossref returned CLEAN; also cross-check OpenAlex if needed? Crossref 200 is authoritative!
                return verdict
            if status_code in {429, 500, 502, 503, 504}:
                crossref_failed = True
        except (httpx.HTTPError, PolicyDeniedError, json.JSONDecodeError, OSError):
            crossref_failed = True

        # 3. Graceful OpenAlex fallback (annotates verification_confidence="partial_fallback"!)
        try:
            oa_url = f"https://api.openalex.org/works/https://doi.org/{quote(norm_doi, safe='/')}"
            status_code, _final, body, _hdrs = await self.fetcher.fetch_bytes(oa_url, max_retries=1)
            if status_code == 200:
                work = json.loads(body.decode("utf-8", errors="replace"))
                is_retracted = bool(work.get("is_retracted"))
                oa_title = str(work.get("title") or title or "").strip()
                return OracleVerdict(
                    status="RETRACTED" if is_retracted else "CLEAN",
                    source="openalex",
                    doi=norm_doi,
                    title=oa_title,
                    first_author=(author or "").strip(),
                    year=work.get("publication_year"),
                    retraction_reason="Flagged retracted in OpenAlex" if is_retracted else None,
                    verification_confidence="partial_fallback" if crossref_failed else "verified",
                    provenance_verified=True,
                    fallback_used=crossref_failed,
                )
        except (httpx.HTTPError, PolicyDeniedError, json.JSONDecodeError, OSError):
            pass

        # Both remote oracles failed transiently -> honest local-index fallback
        return OracleVerdict(
            status="UNKNOWN",
            source="retraction_watch_local",
            doi=norm_doi,
            title=(title or "").strip(),
            first_author=(author or "").strip(),
            verification_confidence="partial_fallback",
            provenance_verified=True,
            fallback_used=True,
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
        except Exception:
            return None

    async def _search_crossref(
        self, query_str: str, *, title: str | None, author: str | None
    ) -> dict[str, Any] | None:
        assert self.fetcher is not None
        try:
            url = f"https://api.crossref.org/works?query.bibliographic={quote_plus(query_str)}&rows=3"
            code, _, body, _ = await self.fetcher.fetch_bytes(url, max_retries=1)
            if code != 200:
                return None
            items = ((json.loads(body.decode("utf-8", errors="replace"))).get("message") or {}).get("items") or []
            want_title = normalize_title(title)
            for item in items:
                cand_title = str((item.get("title") or [""])[0])
                if want_title and _title_token_jaccard(want_title, normalize_title(cand_title)) < 0.55:
                    continue
                cand_doi = normalize_doi(item.get("DOI"))
                if not cand_doi:
                    continue
                authors = item.get("author") or []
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
        except Exception:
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
                url = f"https://api.openalex.org/works?search={quote_plus(title)}&per-page=3"
                code, _, body, _ = await self.fetcher.fetch_bytes(url, max_retries=1)
                if code != 200:
                    return None
                works = (json.loads(body.decode("utf-8", errors="replace"))).get("results") or []
            else:
                return None

            want_title = normalize_title(title)
            for w in works:
                cand_title = str(w.get("title") or "")
                if want_title and _title_token_jaccard(want_title, normalize_title(cand_title)) < 0.55:
                    continue
                cand_doi = normalize_doi(w.get("doi")) or doi
                if not cand_doi:
                    continue
                authorships = w.get("authorships") or []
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
        except Exception:
            return None
        return None


def _extract_crossref_year(msg: dict[str, Any]) -> int | None:
    for key in ("published-print", "published-online", "issued", "created"):
        parts = (msg.get(key) or {}).get("date-parts") or []
        if parts and parts[0] and isinstance(parts[0][0], int):
            return int(parts[0][0])
    return None


def _parse_crossref_retraction(norm_doi: str, msg: dict[str, Any]) -> OracleVerdict:
    titles = msg.get("title") or []
    title = str(titles[0]) if titles else ""
    authors = msg.get("author") or []
    first_auth = (
        f"{authors[0].get('given', '')} {authors[0].get('family', '')}".strip()
        if authors
        else ""
    )

    # Check Crossref `update-to`, `updated-by`, and `relation.is-retracted-by`
    retraction_status = "CLEAN"
    reason: str | None = None
    ret_date: str | None = None

    rel = msg.get("relation") or {}
    if rel.get("is-retracted-by"):
        retraction_status = "RETRACTED"
        reason = "Crossref relation.is-retracted-by"

    for upd in msg.get("updated-by") or msg.get("update-to") or []:
        u_type = str(upd.get("type") or upd.get("label") or "").lower()
        if "retract" in u_type:
            retraction_status = "RETRACTED"
            reason = f"Crossref update: {upd.get('label') or upd.get('type')}"
            dparts = (upd.get("updated") or {}).get("date-parts") or []
            if dparts and dparts[0]:
                ret_date = "-".join(f"{int(x):02d}" for x in dparts[0][:3])
            break
        if "expression" in u_type and retraction_status == "CLEAN":
            retraction_status = "EXPRESSION_OF_CONCERN"
            reason = f"Crossref update: {upd.get('label') or upd.get('type')}"
        if ("correction" in u_type or "erratum" in u_type) and retraction_status == "CLEAN":
            retraction_status = "CORRECTION"
            reason = f"Crossref update: {upd.get('label') or upd.get('type')}"

    if retraction_status == "CLEAN" and title.lower().startswith("retracted:"):
        retraction_status = "RETRACTED"
        reason = "Crossref title marked RETRACTED"

    return OracleVerdict(
        status=retraction_status,
        source="crossref",
        doi=norm_doi,
        title=title,
        first_author=first_auth,
        year=_extract_crossref_year(msg),
        retraction_date=ret_date,
        retraction_reason=reason,
        verification_confidence="verified",
        provenance_verified=True,
        fallback_used=False,
    )
