"""Retroactive Vault Citation Sweeper & Blast Radius Impact Engine (SPEC.md §4.2, §6.1–§6.2)."""

from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Any

from litsentinel.integrity.oracles import (
    OracleVerdict,
    assert_trusted_oracle_verdict,
    normalize_doi,
    normalize_first_author,
    normalize_title,
)
from litsentinel.vault.db import db_session, utc_now_iso


def _token_jaccard(a: str, b: str) -> float:
    ta = {t for t in a.split() if len(t) >= 3}
    tb = {t for t in b.split() if len(t) >= 3}
    if not ta or not tb:
        return 0.0
    return len(ta & tb) / len(ta | tb)


def query_vault_citations(
    vault_db_path: Path,
    *,
    doi: str | None = None,
    title: str | None = None,
    author: str | None = None,
) -> list[dict[str, Any]]:
    """Find every paper in vault.db whose paper_references cite (doi) OR (title_norm, author_norm)."""
    norm_doi = normalize_doi(doi)
    norm_title = normalize_title(title)
    norm_author = normalize_first_author(author)

    if not norm_doi and not norm_title:
        return []

    matches: dict[str, dict[str, Any]] = {}
    with db_session(vault_db_path) as conn:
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

            match_reason: str | None = None
            if norm_doi and r_doi and norm_doi == r_doi:
                match_reason = "doi_exact"
            elif norm_title and r_title:
                if norm_title == r_title and (not norm_author or not r_author or norm_author == r_author):
                    match_reason = "title_author_exact"
                else:
                    sim = _token_jaccard(norm_title, r_title)
                    author_ok = not norm_author or not r_author or norm_author == r_author
                    if sim >= 0.72 and author_ok:
                        match_reason = f"title_fuzzy_{sim:.2f}"

            if match_reason is not None and str(row["paper_id"]) not in matches:
                matches[str(row["paper_id"])] = {
                    "ref_id": str(row["ref_id"]),
                    "paper_id": str(row["paper_id"]),
                    "citekey": str(row["citekey"]),
                    "paper_title": str(row["paper_title"]),
                    "cited_doi": r_doi,
                    "raw_citation_text": str(row["raw_citation_text"]),
                    "match_reason": match_reason,
                }

    return list(matches.values())


def apply_retroactive_zombie_sweep(
    vault_db_path: Path,
    *,
    verdict: OracleVerdict,
    detected_via: str = "retroactive_sweep",
) -> list[dict[str, Any]]:
    """Back-flag every vault paper citing an oracle-confirmed retracted work & update zombie counts."""
    trusted = assert_trusted_oracle_verdict(verdict)
    if trusted.status not in {"RETRACTED", "CORRECTION", "EXPRESSION_OF_CONCERN"}:
        return []
    if not trusted.doi:
        return []

    affected = query_vault_citations(
        vault_db_path,
        doi=trusted.doi,
        title=trusted.title,
        author=trusted.first_author,
    )
    if not affected:
        return []

    now = utc_now_iso()
    flagged: list[dict[str, Any]] = []
    with db_session(vault_db_path) as conn:
        for hit in affected:
            paper_id = hit["paper_id"]
            alert_id = "alrt_" + hashlib.sha256(f"{paper_id}:{trusted.doi}".encode("utf-8")).hexdigest()[:12]

            # Backfill missing DOI on paper_references row if it was previously title+author only
            if not hit.get("cited_doi"):
                conn.execute(
                    "UPDATE paper_references SET cited_doi = ? WHERE ref_id = ?",
                    (trusted.doi, hit["ref_id"]),
                )

            conn.execute(
                """
                INSERT OR IGNORE INTO cited_retraction_alerts (
                    alert_id, paper_id, cited_doi, cited_title, retraction_source,
                    retraction_date, retraction_reason, detected_via, detected_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    alert_id,
                    paper_id,
                    trusted.doi,
                    trusted.title or "Retracted Work",
                    trusted.source,
                    trusted.retraction_date,
                    trusted.retraction_reason,
                    detected_via,
                    now,
                ),
            )
            # Recompute exact distinct retracted citations for this paper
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
            flagged.append(
                {
                    "alert_id": alert_id,
                    "paper_id": paper_id,
                    "citekey": hit["citekey"],
                    "cited_doi": trusted.doi,
                    "cited_title": trusted.title,
                    "retraction_source": trusted.source,
                    "detected_via": detected_via,
                    "match_reason": hit["match_reason"],
                    "zombie_citations_count": z_count,
                }
            )
    return flagged


def compute_blast_radius(vault_db_path: Path) -> list[dict[str, Any]]:
    """Compute Blast Radius join: cited_retraction_alerts -> papers -> verified claims."""
    with db_session(vault_db_path) as conn:
        rows = conn.execute(
            """
            SELECT a.cited_doi, a.cited_title,
                   GROUP_CONCAT(DISTINCT p.citekey) AS citekeys,
                   COUNT(DISTINCT c.claim_id) AS claims_count
            FROM cited_retraction_alerts a
            JOIN papers p ON p.paper_id = a.paper_id
            LEFT JOIN claims c ON c.paper_id = p.paper_id AND c.verified = 1
            GROUP BY a.cited_doi, a.cited_title
            ORDER BY a.cited_doi ASC
            """
        ).fetchall()
        return [
            {
                "retracted_doi": str(r["cited_doi"]),
                "retracted_title": str(r["cited_title"]),
                "affected_papers": sorted(k for k in (r["citekeys"] or "").split(",") if k),
                "affected_claims_count": int(r["claims_count"] or 0),
            }
            for r in rows
        ]
