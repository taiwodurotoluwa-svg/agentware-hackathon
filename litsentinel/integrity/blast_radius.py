"""Retroactive Vault Citation Sweeper & Blast Radius Impact Engine (SPEC.md §4.2, §6.1–§6.2)."""

from __future__ import annotations

import hashlib
import sqlite3
from pathlib import Path
from typing import Any

from litsentinel.integrity.oracles import (
    OracleVerdict,
    _title_token_jaccard,
    assert_trusted_oracle_verdict,
    normalize_doi,
    normalize_first_author,
    normalize_title,
)
from litsentinel.vault.db import compute_blast_radius_on_conn, db_session, utc_now_iso

# Minor errata (CORRECTION) are NOT zombie retractions; only RETRACTED & EXPRESSION_OF_CONCERN trigger zombie sweeps
ZOMBIE_TRIGGER_STATUSES = frozenset({"RETRACTED", "EXPRESSION_OF_CONCERN"})


def _is_preprint_doi(doi: str | None) -> bool:
    return bool(doi and doi.startswith("10.48550/arxiv."))


def _query_vault_citations_on_conn(
    conn: sqlite3.Connection,
    *,
    norm_doi: str | None,
    norm_title: str,
    norm_author: str,
) -> list[dict[str, Any]]:
    best_by_paper: dict[str, tuple[float, dict[str, Any]]] = {}
    rows = conn.execute(
        """
        SELECT pr.ref_id, pr.paper_id, pr.cited_doi, pr.cited_title_norm,
               pr.cited_first_author_norm, pr.raw_citation_text,
               p.citekey, p.title AS paper_title
        FROM paper_references pr
        JOIN papers p ON p.paper_id = pr.paper_id
        ORDER BY p.paper_id ASC, pr.ref_id ASC
        """
    ).fetchall()

    for row in rows:
        r_doi = normalize_doi(row["cited_doi"])
        r_title = normalize_title(row["cited_title_norm"])
        r_author = normalize_first_author(row["cited_first_author_norm"])

        rank_score = 0.0
        match_reason: str | None = None
        if norm_doi and r_doi and norm_doi == r_doi:
            rank_score = 3.0
            match_reason = "doi_exact"
        elif norm_doi and r_doi and norm_doi != r_doi and not (_is_preprint_doi(norm_doi) or _is_preprint_doi(r_doi)):
            continue
        elif norm_title and r_title:
            author_ok = not norm_author or not r_author or norm_author == r_author
            if author_ok:
                if norm_title == r_title:
                    rank_score = 2.0
                    match_reason = "title_author_exact"
                else:
                    sim = _title_token_jaccard(norm_title, r_title, min_tokens=3)
                    if sim >= 0.72:
                        rank_score = 1.0 + sim
                        match_reason = f"title_fuzzy_{sim:.2f}"

        if match_reason is None:
            continue

        paper_id = str(row["paper_id"])
        prev = best_by_paper.get(paper_id)
        if prev is None or rank_score > prev[0]:
            best_by_paper[paper_id] = (
                rank_score,
                {
                    "ref_id": str(row["ref_id"]),
                    "paper_id": paper_id,
                    "citekey": str(row["citekey"]),
                    "paper_title": str(row["paper_title"]),
                    "cited_doi": r_doi,
                    "raw_citation_text": str(row["raw_citation_text"]),
                    "match_reason": match_reason,
                },
            )
    return [entry[1] for entry in best_by_paper.values()]


def query_vault_citations(
    vault_db_path: Path,
    *,
    doi: str | None = None,
    title: str | None = None,
    author: str | None = None,
    conn: sqlite3.Connection | None = None,
) -> list[dict[str, Any]]:
    """Find every paper in vault.db whose paper_references cite (doi) OR (title_norm, author_norm).

    Ranks matches per paper_id by strength (doi_exact > title_author_exact > title_fuzzy) and
    never falls back to fuzzy title matching when both sides carry conflicting publisher DOIs.
    """
    norm_doi = normalize_doi(doi)
    norm_title = normalize_title(title)
    norm_author = normalize_first_author(author)

    if not norm_doi and not norm_title:
        return []

    if conn is not None:
        return _query_vault_citations_on_conn(
            conn, norm_doi=norm_doi, norm_title=norm_title, norm_author=norm_author
        )
    with db_session(vault_db_path) as local_conn:
        return _query_vault_citations_on_conn(
            local_conn, norm_doi=norm_doi, norm_title=norm_title, norm_author=norm_author
        )


def _apply_retroactive_zombie_sweep_on_conn(
    conn: sqlite3.Connection,
    *,
    trusted: OracleVerdict,
    norm_doi: str,
    detected_via: str,
) -> list[dict[str, Any]]:
    affected = _query_vault_citations_on_conn(
        conn,
        norm_doi=norm_doi,
        norm_title=normalize_title(trusted.title),
        norm_author=normalize_first_author(trusted.first_author),
    )
    if not affected:
        return []

    now = utc_now_iso()
    flagged: list[dict[str, Any]] = []
    for hit in affected:
        paper_id = hit["paper_id"]
        alert_id = "alrt_" + hashlib.sha256(f"{paper_id}:{norm_doi}".encode("utf-8")).hexdigest()[:12]

        # Backfill missing DOI on the best-matching paper_references row
        if not hit.get("cited_doi"):
            conn.execute(
                "UPDATE paper_references SET cited_doi = ? WHERE ref_id = ?",
                (norm_doi, hit["ref_id"]),
            )

        cur = conn.execute(
            """
            INSERT OR IGNORE INTO cited_retraction_alerts (
                alert_id, paper_id, cited_doi, cited_title, retraction_source,
                retraction_date, retraction_reason, detected_via, detected_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                alert_id,
                paper_id,
                norm_doi,
                trusted.title or "Retracted Work",
                trusted.source,
                trusted.retraction_date,
                trusted.retraction_reason,
                detected_via,
                now,
            ),
        )
        z_count = int(
            conn.execute(
                "SELECT COUNT(DISTINCT cited_doi) FROM cited_retraction_alerts WHERE paper_id = ?",
                (paper_id,),
            ).fetchone()[0]
        )
        conn.execute(
            "UPDATE papers SET zombie_citations_count = ? WHERE paper_id = ?",
            (z_count, paper_id),
        )
        if cur.rowcount > 0:
            flagged.append(
                {
                    "alert_id": alert_id,
                    "paper_id": paper_id,
                    "citekey": hit["citekey"],
                    "cited_doi": norm_doi,
                    "cited_title": trusted.title,
                    "retraction_source": trusted.source,
                    "detected_via": detected_via,
                    "match_reason": hit["match_reason"],
                    "zombie_citations_count": z_count,
                }
            )
    return flagged


def apply_retroactive_zombie_sweep(
    vault_db_path: Path,
    *,
    verdict: OracleVerdict,
    detected_via: str = "retroactive_sweep",
    conn: sqlite3.Connection | None = None,
) -> list[dict[str, Any]]:
    """Back-flag every vault paper citing an oracle-confirmed RETRACTED/EXPRESSION_OF_CONCERN work.

    Strictly idempotent: returns only newly inserted alerts (`cur.rowcount > 0`) and normalizes DOIs
    before hashing alert_ids or persisting to SQLite. Accepts an optional caller-owned `conn`.
    """
    trusted = assert_trusted_oracle_verdict(verdict)
    if trusted.status not in ZOMBIE_TRIGGER_STATUSES:
        return []
    norm_doi = normalize_doi(trusted.doi)
    if not norm_doi:
        return []

    if conn is not None:
        return _apply_retroactive_zombie_sweep_on_conn(
            conn, trusted=trusted, norm_doi=norm_doi, detected_via=detected_via
        )
    with db_session(vault_db_path) as local_conn:
        return _apply_retroactive_zombie_sweep_on_conn(
            local_conn, trusted=trusted, norm_doi=norm_doi, detected_via=detected_via
        )


def compute_blast_radius(vault_db_path: Path, *, conn: sqlite3.Connection | None = None) -> list[dict[str, Any]]:
    """Compute Blast Radius using the single canonical aggregator shared with VaultStore.get_overview() (Audit P1 #8)."""
    if conn is not None:
        return compute_blast_radius_on_conn(conn)
    with db_session(vault_db_path) as local_conn:
        return compute_blast_radius_on_conn(local_conn)
