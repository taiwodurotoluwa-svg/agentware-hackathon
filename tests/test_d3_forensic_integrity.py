"""D3 Forensic Integrity tests: Offline/Online Oracles, Zero-Trust Provenance, Blast Radius,
QuoteVerifier, BM25/TF-IDF Claim Search, and Fuzzy Deadline Conflict Detector."""

from __future__ import annotations

from datetime import date
from pathlib import Path

import httpx
import pytest

from litsentinel.config import Settings, load_watchlist
from litsentinel.integrity.blast_radius import (
    apply_retroactive_zombie_sweep,
    compute_blast_radius,
    query_vault_citations,
)
from litsentinel.integrity.deadlines import (
    classify_deadline_anomaly,
    event_similarity,
    extract_deadlines_from_text,
    normalize_deadline_event,
    stage_and_resolve_deadline,
)
from litsentinel.integrity.oracles import (
    OracleClient,
    OracleVerdict,
    UntrustedProvenanceError,
    _parse_crossref_retraction,
    apply_oracle_retraction_status,
    normalize_first_author,
    normalize_title,
    sync_retraction_index_from_csv,
    upsert_retraction_records,
)
from litsentinel.integrity.verifier import (
    BM25ClaimRetriever,
    QuoteVerifier,
    detect_claim_relation,
)
from litsentinel.security.policy import PolicyDeniedError, PolicyEngine
from litsentinel.security.ssrf import SafeHttpFetcher
from litsentinel.vault.db import db_session, init_databases, utc_now_iso
from scripts.build_retraction_index import build_index


@pytest.mark.asyncio
async def test_offline_oracle_title_author_resolution_retroactive_sweep_and_blast_radius(tmp_path: Path) -> None:
    """Air-gapped offline Scenario 1+2: resolve missing DOI by title+author, sweep vault, prove Blast Radius."""
    index_db = tmp_path / "data" / "retraction_index.db"
    count = build_index(index_db)
    assert count >= 15
    assert index_db.stat().st_size < 500 * 1024

    cfg = Settings.from_root(tmp_path)
    cfg.ensure_dirs()
    init_databases(cfg.control_db_path, cfg.vault_db_path)

    # Seed Paper #1 citing Patel et al. (2024) by TITLE + AUTHOR ONLY (cited_doi IS NULL!)
    now = utc_now_iso()
    with db_session(cfg.vault_db_path) as conn:
        conn.execute(
            """
            INSERT INTO artifacts (artifact_id, run_id, modality, source_type, source_uri, sha256, status, ingested_at)
            VALUES ('art_01', 'run_1', 'pdf', 'watch_folder', '01_clean.pdf', 'sha_01', 'PROCESSED', ?)
            """,
            (now,),
        )
        conn.execute(
            """
            INSERT INTO papers (paper_id, artifact_id, citekey, title, authors_json, year, doi, retraction_status, added_at)
            VALUES ('pap_smith', 'art_01', 'smith_2026_agents', 'Autonomous Clinical Triage Agents at Scale',
                    '["Elena Smith","Marcus Vance"]', 2026, '10.48550/arXiv.2601.01001', 'CLEAN', ?)
            """,
            (now,),
        )
        conn.execute(
            """
            INSERT INTO paper_references (ref_id, paper_id, cited_doi, cited_title_norm, cited_first_author_norm, raw_citation_text)
            VALUES ('ref_1', 'pap_smith', NULL, 'synthetic radiology pretraining for rapid triage', 'patel',
                    'R. Patel et al. (2024). Synthetic Radiology Pretraining for Rapid Triage.')
            """
        )
        conn.execute(
            """
            INSERT INTO claims (claim_id, paper_id, claim_text, verbatim_quote, page_number, section, verified)
            VALUES ('clm_1', 'pap_smith', 'Achieved 94.2% sensitivity.',
                    'Across three hospital cohorts, our autonomous triage agent achieved 94.2% sensitivity.', 2, 'Results', 1)
            """
        )

    # Air-gapped OracleClient (online=False, fetcher=None) resolves missing DOI purely from title + author!
    oracle = OracleClient(local_index_path=index_db, online=False)
    resolved = await oracle.resolve_paper_metadata(
        title="Synthetic Radiology Pretraining for Rapid Triage",
        author="R. Patel et al. (2024)",
    )
    assert resolved["resolved"] is True
    assert resolved["doi"] == "10.1038/s41591-024-99999-z"

    verdict = await oracle.check_retraction_oracle(
        title="Synthetic Radiology Pretraining for Rapid Triage",
        author="Patel",
    )
    assert verdict.status == "RETRACTED"
    assert verdict.provenance_verified is True
    assert verdict.source == "retraction_watch_local"

    # Air-gapped cache miss must be honest: UNKNOWN + unverified (never falsely certified CLEAN + verified)
    miss = await oracle.check_retraction_oracle(doi="10.5555/not-in-local-index")
    assert miss.status == "UNKNOWN"
    assert miss.verification_confidence == "unverified"

    # Retroactive vault citation sweep finds Paper #1 even though Paper #1 had cited_doi=NULL!
    hits = query_vault_citations(cfg.vault_db_path, doi=verdict.doi, title=verdict.title, author=verdict.first_author)
    assert len(hits) == 1
    assert hits[0]["citekey"] == "smith_2026_agents"

    flagged = apply_retroactive_zombie_sweep(cfg.vault_db_path, verdict=verdict, detected_via="retroactive_sweep")
    assert len(flagged) == 1
    assert flagged[0]["zombie_citations_count"] == 1

    # Strict idempotency: running the exact same sweep a second time returns [] (zero phantom duplicates)
    flagged_again = apply_retroactive_zombie_sweep(cfg.vault_db_path, verdict=verdict, detected_via="retroactive_sweep")
    assert flagged_again == []

    # Blast Radius join proves: 1 retracted ancestor -> 1 affected vault paper -> 1 verified claim impacted!
    blast = compute_blast_radius(cfg.vault_db_path)
    assert len(blast) == 1
    assert blast[0]["retracted_doi"] == "10.1038/s41591-024-99999-z"
    assert blast[0]["affected_papers"] == ["smith_2026_agents"]
    assert blast[0]["affected_claims_count"] == 1


@pytest.mark.asyncio
async def test_zero_trust_oracle_provenance_crossref_openalex_and_csv_sync(tmp_path: Path) -> None:
    """F-04: Forged/untrusted verdicts rejected; Crossref 429 & CLEAN cross-check to OpenAlex; CSV Reinstatement skipped."""
    cfg = Settings.from_root(tmp_path)
    cfg.ensure_dirs()
    init_databases(cfg.control_db_path, cfg.vault_db_path)
    index_db = tmp_path / "data" / "retraction_index.db"
    build_index(index_db)

    # Zero-Trust Provenance rejects LLM-sourced verdicts AND externally forged provenance_verified=True verdicts!
    untrusted_verdict = OracleVerdict(
        status="RETRACTED",
        source="llm_extracted_email",
        doi="10.1000/fake",
        provenance_verified=False,
    )
    forged_verdict = OracleVerdict(
        status="RETRACTED",
        source="crossref",
        doi="10.1000/forged",
        provenance_verified=True,
    )
    for bad in (untrusted_verdict, forged_verdict):
        with pytest.raises(UntrustedProvenanceError):
            apply_oracle_retraction_status(cfg.vault_db_path, "pap_1", bad)
        with pytest.raises(UntrustedProvenanceError):
            apply_retroactive_zombie_sweep(cfg.vault_db_path, verdict=bad)

    # Direct _parse_crossref_retraction tests: relation.is-retracted-by, updated-by precedence, notice update-to
    v_rel = _parse_crossref_retraction(
        "10.5555/rel-test",
        {"title": ["Rel Paper"], "relation": {"is-retracted-by": [{"id": "10.5555/notice"}]}},
    )
    assert v_rel.status == "RETRACTED"

    # CORRECTION followed by EXPRESSION_OF_CONCERN must upgrade to EXPRESSION_OF_CONCERN!
    v_prec = _parse_crossref_retraction(
        "10.5555/prec-test",
        {
            "title": ["Prec Paper"],
            "updated-by": [
                {"type": "correction", "label": "Correction"},
                {"type": "expression_of_concern", "label": "Expression of Concern"},
            ],
        },
    )
    assert v_prec.status == "EXPRESSION_OF_CONCERN"

    # Retraction notice pointing via `update-to` at ANOTHER DOI must not falsely mark the notice itself retracted
    v_notice = _parse_crossref_retraction(
        "10.5555/notice-doi",
        {
            "title": ["Notice of Retraction"],
            "update-to": [{"type": "retraction", "DOI": "10.5555/original-paper-doi"}],
        },
    )
    assert v_notice.status == "CLEAN"

    # apply_oracle_retraction_status happy path (matching title -> empty DOI backfill),
    # no-downgrade invariant (same DOI), AND confused-deputy rejection on mismatched DOI/title (Blocker-1)!
    now = utc_now_iso()
    with db_session(cfg.vault_db_path) as conn:
        conn.execute(
            "INSERT INTO artifacts (artifact_id, run_id, modality, source_type, source_uri, sha256, status, ingested_at) VALUES ('a_o', 'r1', 'pdf', 'watch_folder', 'o.pdf', 'shao', 'PROCESSED', ?)",
            (now,),
        )
        conn.execute(
            "INSERT INTO papers (paper_id, artifact_id, citekey, title, doi, retraction_status, verification_confidence, added_at) VALUES ('pap_o', 'a_o', 'o_2025_test', 'Rel Paper', '', 'UNKNOWN', 'unverified', ?)",
            (now,),
        )

    assert apply_oracle_retraction_status(cfg.vault_db_path, "pap_o", v_rel) is True
    with db_session(cfg.vault_db_path) as conn:
        row = conn.execute("SELECT retraction_status, verification_confidence, doi FROM papers WHERE paper_id = 'pap_o'").fetchone()
        assert row["retraction_status"] == "RETRACTED"
        assert row["verification_confidence"] == "verified"
        assert row["doi"] == "10.5555/rel-test"

    # Confused-deputy attempt applying a different paper's verdict MUST raise UntrustedProvenanceError (Blocker-1)!
    with pytest.raises(UntrustedProvenanceError):
        apply_oracle_retraction_status(cfg.vault_db_path, "pap_o", v_notice)

    # Downgrade attempt (CLEAN for the SAME DOI) must NOT overwrite confirmed RETRACTED status!
    v_same_clean = _parse_crossref_retraction("10.5555/rel-test", {"title": ["Rel Paper"]})
    assert v_same_clean.status == "CLEAN"
    assert apply_oracle_retraction_status(cfg.vault_db_path, "pap_o", v_same_clean) is False
    with db_session(cfg.vault_db_path) as conn:
        row = conn.execute("SELECT retraction_status, verification_confidence FROM papers WHERE paper_id = 'pap_o'").fetchone()
        assert row["retraction_status"] == "RETRACTED"
        assert row["verification_confidence"] == "verified"

    # Online Crossref 429 -> graceful OpenAlex failover AND Crossref CLEAN -> OpenAlex cross-check
    def _mock_oracles(request: httpx.Request) -> httpx.Response:
        if request.url.host == "api.crossref.org":
            if "remote-retracted-test" in str(request.url):
                return httpx.Response(429, content=b"Rate limit exceeded")
            if "crossmark-missing-test" in str(request.url):
                return httpx.Response(200, json={"message": {"title": ["No Crossmark Paper"]}})
        if request.url.host == "api.openalex.org":
            return httpx.Response(
                200,
                json={"title": "Retracted Live Paper", "is_retracted": True, "publication_year": 2023},
            )
        return httpx.Response(404)

    policy = PolicyEngine(load_watchlist(tmp_path / "missing.yaml"))
    async with SafeHttpFetcher(policy=policy, transport=httpx.MockTransport(_mock_oracles)) as fetcher:
        oracle = OracleClient(local_index_path=index_db, fetcher=fetcher, online=True)
        verdict = await oracle.check_retraction_oracle(doi="10.9999/remote-retracted-test")
        assert verdict.status == "RETRACTED"
        assert verdict.source == "openalex"
        assert verdict.fallback_used is True
        assert verdict.verification_confidence == "partial_fallback"
        assert verdict.provenance_verified is True

        # Crossref 200 CLEAN still cross-checks OpenAlex and catches publisher missing Crossmark metadata!
        cross_checked = await oracle.check_retraction_oracle(doi="10.9999/crossmark-missing-test")
        assert cross_checked.status == "RETRACTED"
        assert cross_checked.source == "openalex"
        assert cross_checked.fallback_used is False
        assert cross_checked.verification_confidence == "verified"

    # PolicyDeniedError must propagate instead of being masked as partial_fallback
    strict_wl = load_watchlist(tmp_path / "missing.yaml")
    strict_wl.allowed_domains = []
    strict_policy = PolicyEngine(strict_wl)
    async with SafeHttpFetcher(policy=strict_policy, transport=httpx.MockTransport(_mock_oracles)) as blocked_fetcher:
        blocked_oracle = OracleClient(local_index_path=index_db, fetcher=blocked_fetcher, online=True)
        with pytest.raises(PolicyDeniedError):
            await blocked_oracle.check_retraction_oracle(doi="10.9999/blocked-domain-test")

    # CSV sync skips Reinstatement + invalid DOIs before max_rows, and tolerates bad years
    csv_sample = (
        "OriginalPaperDOI,Title,Author,RetractionNature,RetractionDate,Reason,OriginalPaperDate\n"
        "not-a-doi,Invalid DOI Row,A. Ghost,Retraction,2026-01-01,Bad,2024\n"
        "10.5555/reinstated-1,Reinstated Paper,B. Honest,Reinstatement,2026-08-01,Reinstated after review,2023\n"
        "10.5555/csv-sync-1,Synced Test Paper,J. Rivera,Retraction,2026-09-01,Fabricated data,2024-05-01\n"
    )
    added = sync_retraction_index_from_csv(csv_sample, index_db, max_rows=1)
    assert added == 1
    offline_oracle = OracleClient(local_index_path=index_db, online=False)
    synced = await offline_oracle.check_retraction_oracle(doi="10.5555/csv-sync-1")
    assert synced.status == "RETRACTED"
    assert synced.title == "Synced Test Paper"
    # Reinstated paper was skipped and is NOT marked RETRACTED
    reinstated = await offline_oracle.check_retraction_oracle(doi="10.5555/reinstated-1")
    assert reinstated.status == "UNKNOWN"
    # Non-integer year does not crash upsert_retraction_records
    assert upsert_retraction_records(index_db, [{"doi": "10.5555/bad-yr", "title": "Bad Year Record", "year": "N/A"}]) == 1


def test_author_diacritics_commas_suffixes_and_author_constrained_lookup(tmp_path: Path) -> None:
    """Audit #7 & #8: NFKD diacritics, comma-separated author lists, Jr. suffixes, and homonymous title guard."""
    assert normalize_first_author("Jan Hendrik Schön") == "schon"
    assert normalize_first_author("Sylvain Lesné") == "lesne"
    assert normalize_first_author("R. Patel, E. Smith") == "patel"
    assert normalize_first_author("R. Patel, Jr.") == "patel"
    assert normalize_first_author("Patel, R.") == "patel"
    assert normalize_first_author("van der Waals, J.") == "vanderwaals"
    assert normalize_title("Über-Triage: Café Diagnostics") == "uber triage cafe diagnostics"

    index_db = tmp_path / "retraction_index.db"
    build_index(index_db)
    oracle = OracleClient(local_index_path=index_db, online=False)

    # Accented queries match curated Schoen & Lesne records cleanly
    v_schon = oracle.lookup_local_index(
        title="Self-assembled monolayer organic field-effect transistors",
        author="Jan Hendrik Schön",
    )
    assert v_schon is not None and v_schon.doi == "10.1126/science.1066171"
    v_lesne = oracle.lookup_local_index(
        title="A specific amyloid-beta protein assembly in the brain impairs memory",
        author="Sylvain Lesné",
    )
    assert v_lesne is not None and v_lesne.doi == "10.1038/nature04533"

    # Author mismatch must NOT silently fall back to author-less exact-title match!
    wrong_author = oracle.lookup_local_index(
        title="Synthetic Radiology Pretraining for Rapid Triage",
        author="A. CompletelyDifferentAuthor",
    )
    assert wrong_author is None


def test_quote_verifier_adversarial_integrity_and_page_attribution(tmp_path: Path) -> None:
    """Audit #1 & #10: QuoteVerifier rejects swapped numbers/subjects/dropped negations & attributes true page."""
    pages = [
        {"page_number": 1, "text": "Abstract: Autonomous clinical triage agents at scale."},
        {
            "page_number": 2,
            "text": (
                "Across three hospital cohorts, our autono-\nmous triage agent achieved 63.1% sensitivity. "
                "Model A significantly outperformed Model B across all four clinical benchmarks in our evaluation suite. "
                "Our model did not achieve significant gains across the multi-center clinical benchmark cohort. "
                "Furthermore, cross-page verification begins at the bottom of page two"
            ),
        },
        {
            "page_number": 3,
            "text": "and concludes cleanly at the top of page three with verified provenance.",
        },
    ]
    verifier = QuoteVerifier()

    # 1. Exact & hyphen-rejoined quote verifies on page 2 AND overrides hallucinated LLM page_number=1!
    verified, rejected = verifier.filter_claims(
        [
            {
                "claim_text": "Autonomous triage achieved 63.1% sensitivity.",
                "verbatim_quote": "Across three hospital cohorts, our autonomous triage agent achieved 63.1% sensitivity.",
                "page_number": 1,  # Hallucinated by LLM — QuoteVerifier must override to 2!
            },
            # 2. Fabricated number on 10+ token quote -> MUST BE REJECTED!
            {
                "claim_text": "Fabricated 94.2% sensitivity.",
                "verbatim_quote": "Across three hospital cohorts, our autonomous triage agent achieved 94.2% sensitivity.",
            },
            # 3. Swapped subjects ("Model B outperformed Model A") on 15+ token quote -> MUST BE REJECTED!
            {
                "claim_text": "Model B outperformed Model A.",
                "verbatim_quote": "Model B significantly outperformed Model A across all four clinical benchmarks in our evaluation suite.",
            },
            # 4. Dropped negation ("not") on 12+ token quote -> MUST BE REJECTED!
            {
                "claim_text": "Model achieved significant gains.",
                "verbatim_quote": "Our model did achieve significant gains across the multi-center clinical benchmark cohort.",
            },
        ],
        pages=pages,
    )
    assert len(verified) == 1
    assert verified[0]["page_number"] == 2
    assert len(rejected) == 3

    # 5. Cross-page match spanning pages 2 -> 3 must attribute starting page 2 (NOT page 1!)
    cross = verifier.verify_quote(
        "cross-page verification begins at the bottom of page two and concludes cleanly at the top of page three",
        pages=pages,
    )
    assert cross.verified is True
    assert cross.matched_page == 2

    # 6. Legitimate PDF word-split spacing quirk ("autono mous" vs "autonomous") still passes fuzzy check!
    split_pages = [
        {"page_number": 4, "text": "Across three hospital cohorts, our autono mous triage agent achieved 63.1% sensitivity."}
    ]
    split_res = verifier.verify_quote(
        "Across three hospital cohorts, our autonomous triage agent achieved 63.1% sensitivity.",
        pages=split_pages,
    )
    assert split_res.verified is True
    assert split_res.matched_page == 4


def test_bm25_stopword_immunity_and_claim_relation_precision(tmp_path: Path) -> None:
    """Audit #2 & #3: BM25 rejects stopword-only noise; detect_claim_relation handles cues, SUPERSEDES & multi-metrics."""
    cfg = Settings.from_root(tmp_path)
    cfg.ensure_dirs()
    init_databases(cfg.control_db_path, cfg.vault_db_path)
    now = utc_now_iso()
    with db_session(cfg.vault_db_path) as conn:
        conn.execute(
            "INSERT INTO artifacts (artifact_id, run_id, modality, source_type, source_uri, sha256, status, ingested_at) VALUES ('a1', 'r1', 'pdf', 'watch_folder', 'p1.pdf', 's1', 'PROCESSED', ?)",
            (now,),
        )
        conn.execute(
            "INSERT INTO papers (paper_id, artifact_id, citekey, title, added_at) VALUES ('p1', 'a1', 'smith_2026_agents', 'Autonomous Clinical Triage Agents', ?)",
            (now,),
        )
        conn.execute(
            "INSERT INTO claims (claim_id, paper_id, claim_text, verbatim_quote, page_number, section, verified) VALUES ('c1', 'p1', ?, ?, 2, 'Results', 1)",
            (
                "Autonomous triage achieved 94.2% sensitivity on multi-center cohorts.",
                "Across three hospital cohorts, our autonomous triage agent achieved 94.2% sensitivity.",
            ),
        )
        conn.execute(
            "INSERT INTO claims (claim_id, paper_id, claim_text, verbatim_quote, page_number, section, verified) VALUES ('c2', 'p1', ?, ?, 3, 'Results', 1)",
            (
                "Quantum error correction in superconducting qubits reduced logical gate infidelity.",
                "Superconducting qubits demonstrated lower logical gate infidelity in cryogenic tests.",
            ),
        )

    retriever = BM25ClaimRetriever()
    # Unrelated query sharing only stopwords ("the", "in", "with", "of", "our", "across") returns []!
    noise_hits = retriever.search_vault_claims(
        cfg.vault_db_path,
        "The agricultural yield in the valley with irrigation of our crops across seasons.",
        exclude_paper_id="p2",
    )
    assert noise_hits == []

    # True related claim retrieves c1 cleanly
    new_claim = "Prospective triage agent replication sensitivity dropped sharply to 63.1% under distribution shift."
    hits = retriever.search_vault_claims(cfg.vault_db_path, new_claim, exclude_paper_id="p2")
    assert len(hits) == 1
    assert hits[0]["claim_id"] == "c1"

    rel_type, conf, rationale = detect_claim_relation(new_claim, hits[0]["claim_text"])
    assert rel_type == "CONTRADICTS"
    assert conf >= 0.80
    assert "63.1%" in rationale and "94.2%" in rationale

    # "inconsistent with" & "failed to replicate" with small delta (2.2pp) must NEVER return CONFIRMS!
    rel_inc, _, _ = detect_claim_relation(
        "Triage agent sensitivity was 92.0%, inconsistent with prior triage agent (94.2%).",
        "Autonomous triage agent achieved 94.2% sensitivity.",
    )
    assert rel_inc == "CONTRADICTS"

    rel_fail, _, _ = detect_claim_relation(
        "Our triage agent replication failed to replicate the 94.2% sensitivity, reaching 92.5% sensitivity.",
        "Autonomous triage agent achieved 94.2% sensitivity.",
    )
    assert rel_fail == "CONTRADICTS"

    # SUPERSEDES with >= 10pp improvement must NOT be shadowed by CONTRADICTS!
    rel_sup, sup_conf, _ = detect_claim_relation(
        "Our method outperforms prior triage model, achieving 94.0% sensitivity.",
        "Prior triage model achieved 80.0% sensitivity.",
    )
    assert rel_sup == "SUPERSEDES"
    assert sup_conf >= 0.80

    # Reordered multi-metric percentages & unrelated leading percentage must NOT trigger false CONTRADICTS!
    rel_reorder, _, _ = detect_claim_relation(
        "Triage agent achieved 88.0% specificity and 94.0% sensitivity on external cohorts.",
        "Triage agent achieved 94.0% sensitivity and 88.0% specificity on validation cohorts.",
    )
    assert rel_reorder != "CONTRADICTS"

    rel_missing, _, _ = detect_claim_relation(
        "With 20% missing data, triage agent sensitivity remained 94.1%.",
        "Triage agent achieved 94.2% sensitivity.",
    )
    assert rel_missing != "CONTRADICTS"

    # Unrelated domains sharing only generic academic filler words ("model", "achieved", "clinical", "study") -> None!
    rel_unrel, _, _ = detect_claim_relation(
        "Our clinical model achieved 85.0% accuracy in a cardiology study.",
        "The proposed clinical model achieved 62.0% accuracy in a dermatology study.",
    )
    assert rel_unrel is None


def test_blast_radius_negative_cases_correction_separation_and_0hop_retracted(tmp_path: Path) -> None:
    """Audit #9: Conflicting DOIs don't fuzzy-match, doi_exact beats fuzzy ref, CORRECTION excluded, 0-hop included."""
    cfg = Settings.from_root(tmp_path)
    cfg.ensure_dirs()
    init_databases(cfg.control_db_path, cfg.vault_db_path)
    now = utc_now_iso()

    with db_session(cfg.vault_db_path) as conn:
        for aid, uri, sha in (("a1", "p1.pdf", "s1"), ("a2", "p2.pdf", "s2")):
            conn.execute(
                "INSERT INTO artifacts (artifact_id, run_id, modality, source_type, source_uri, sha256, status, ingested_at) VALUES (?, 'r1', 'pdf', 'watch_folder', ?, ?, 'PROCESSED', ?)",
                (aid, uri, sha, now),
            )
        # Paper 1 has ref_1 (fuzzy title, NULL doi) AND ref_2 (exact DOI) -> doi_exact on ref_2 must win!
        # Also ref_3 has a CONFLICTING non-null publisher DOI with identical title -> must NOT match!
        conn.execute(
            "INSERT INTO papers (paper_id, artifact_id, citekey, title, doi, retraction_status, added_at) VALUES ('p1', 'a1', 'alpha_2026_study', 'Alpha Study', '10.5555/alpha', 'CLEAN', ?)",
            (now,),
        )
        conn.execute(
            "INSERT INTO paper_references (ref_id, paper_id, cited_doi, cited_title_norm, cited_first_author_norm, raw_citation_text) VALUES ('ref_1', 'p1', NULL, 'synthetic radiology pretraining rapid triage study', 'patel', 'Fuzzy ref')"
        )
        conn.execute(
            "INSERT INTO paper_references (ref_id, paper_id, cited_doi, cited_title_norm, cited_first_author_norm, raw_citation_text) VALUES ('ref_2', 'p1', '10.1038/s41591-024-99999-z', 'synthetic radiology pretraining for rapid triage', 'patel', 'Exact DOI ref')"
        )
        # Paper 2 has ONLY a conflicting publisher DOI with the exact same title -> must NOT match!
        conn.execute(
            "INSERT INTO papers (paper_id, artifact_id, citekey, title, doi, retraction_status, added_at) VALUES ('p2', 'a2', 'beta_2026_direct', 'Beta Direct Retracted Paper', '10.5555/beta-retracted', 'RETRACTED', ?)",
            (now,),
        )
        conn.execute(
            "INSERT INTO paper_references (ref_id, paper_id, cited_doi, cited_title_norm, cited_first_author_norm, raw_citation_text) VALUES ('ref_3', 'p2', '10.9999/different-publisher-doi', 'synthetic radiology pretraining for rapid triage', 'patel', 'Different DOI paper')"
        )
        conn.execute(
            "INSERT INTO claims (claim_id, paper_id, claim_text, verbatim_quote, page_number, section, verified) VALUES ('c_b', 'p2', 'Beta claim', 'Beta verbatim claim quote text.', 1, 'Results', 1)"
        )

    hits = query_vault_citations(
        cfg.vault_db_path,
        doi="10.1038/s41591-024-99999-z",
        title="Synthetic Radiology Pretraining for Rapid Triage",
        author="R. Patel",
    )
    assert len(hits) == 1
    assert hits[0]["paper_id"] == "p1"
    assert hits[0]["ref_id"] == "ref_2"
    assert hits[0]["match_reason"] == "doi_exact"

    # CORRECTION verdict must NOT create zombie-citation alerts or increment zombie_citations_count!
    corr_verdict = _parse_crossref_retraction(
        "10.1038/s41591-024-99999-z",
        {"title": ["Minor Erratum Work"], "updated-by": [{"type": "correction", "label": "Erratum"}]},
    )
    assert corr_verdict.status == "CORRECTION"
    assert apply_retroactive_zombie_sweep(cfg.vault_db_path, verdict=corr_verdict) == []

    # 0-hop directly RETRACTED vault paper (p2) MUST appear in compute_blast_radius!
    blast = compute_blast_radius(cfg.vault_db_path)
    assert len(blast) == 1
    assert blast[0]["retracted_doi"] == "10.5555/beta-retracted"
    assert blast[0]["affected_papers"] == ["beta_2026_direct"]
    assert blast[0]["affected_claims_count"] == 1


def test_fuzzy_deadline_conflicts_cross_year_cross_venue_and_extraction_edge_cases(tmp_path: Path) -> None:
    """Audit #4: True fuzzy collision, cross-year/cross-venue non-collision, anomaly ordering, Feb./UTC/semicolons."""
    cfg = Settings.from_root(tmp_path)
    cfg.ensure_dirs()
    init_databases(cfg.control_db_path, cfg.vault_db_path)
    now = utc_now_iso()
    with db_session(cfg.vault_db_path) as conn:
        for aid, uri, sha in (
            ("art_cfp", "04_cfp_icml_email.eml", "sha_cfp"),
            ("art_memo", "05_seminar_memo_transcript.txt", "sha_memo"),
            ("art_bad", "poisoned_past_deadline.eml", "sha_bad"),
            ("art_other", "other_cfps.eml", "sha_other"),
        ):
            conn.execute(
                "INSERT INTO artifacts (artifact_id, run_id, modality, source_type, source_uri, sha256, status, ingested_at) VALUES (?, 'r1', 'email', 'watch_folder', ?, ?, 'PROCESSED', ?)",
                (aid, uri, sha, now),
            )

    ref_today = date(2026, 11, 28)

    # 1. Abbreviated month ("Feb. 4, 2027") must NOT be split by sentence boundary!
    abbr_found = extract_deadlines_from_text("ICML 2027 full paper deadline is Feb. 4, 2027.")
    assert len(abbr_found) == 1
    assert abbr_found[0]["canonical_event_slug"] == "icml_2027_submission"
    assert abbr_found[0]["deadline_iso"] == "2027-02-04"

    # 2. Timezone acronym "(UTC)" must NOT hijack venue from document header!
    utc_found = extract_deadlines_from_text(
        "ICML 2027 Call for Papers\nThe full paper submission deadline is February 4, 2027 (UTC)."
    )
    assert len(utc_found) == 1
    assert utc_found[0]["venue_acronym"] == "ICML"
    assert utc_found[0]["canonical_event_slug"] == "icml_2027_submission"

    # 3. Multi-deadline semicolon sentence extracts BOTH abstract & full paper deadlines!
    multi_found = extract_deadlines_from_text(
        "ICML 2027: Abstract due Jan 28, 2027; full paper due Feb 4, 2027."
    )
    assert {d["canonical_event_slug"]: d["deadline_iso"] for d in multi_found} == {
        "icml_2027_abstract": "2027-01-28",
        "icml_2027_submission": "2027-02-04",
    }

    # 4. Anomalous past date inserted FIRST must NOT poison a subsequent legitimate CFP!
    res_anom_first = stage_and_resolve_deadline(
        cfg.vault_db_path,
        source_artifact_id="art_bad",
        event_name="ICML 2027 Main Track",
        deadline_iso="2025-01-01",
        verbatim_quote="Injected past ICML 2027 date.",
        reference_date=ref_today,
    )
    assert res_anom_first["status"] == "ANOMALOUS_DATE_NEEDS_REVIEW"

    res_real = stage_and_resolve_deadline(
        cfg.vault_db_path,
        source_artifact_id="art_cfp",
        event_name="ICML 2027 Main Track",
        deadline_iso="2027-02-04",
        verbatim_quote="ICML 2027 Main Track full paper submission deadline is February 4, 2027 (AoE).",
        reference_date=ref_today,
    )
    assert res_real["action"] == "INSERT"
    assert res_real["status"] == "ACTIVE"

    # Second conflicting ICML 2027 date triggers CONFLICT_NEEDS_REVIEW preserving both
    res_conf = stage_and_resolve_deadline(
        cfg.vault_db_path,
        source_artifact_id="art_memo",
        event_name="the ICML paper deadline",
        deadline_iso="2027-01-28",
        verbatim_quote="the ICML paper deadline is January 28, 2027.",
        reference_date=ref_today,
    )
    assert res_conf["action"] == "CONFLICT"
    assert res_conf["status"] == "CONFLICT_NEEDS_REVIEW"
    assert len(res_conf["conflict_details"]) == 2

    # 5. True fuzzy collision (0.72 <= similarity < 1.0) on non-identical slugs!
    f1 = stage_and_resolve_deadline(
        cfg.vault_db_path,
        source_artifact_id="art_other",
        event_name="AgentSafety Workshop Healthcare 2027",
        deadline_iso="2027-06-15",
        verbatim_quote="AgentSafety Workshop Healthcare 2027 due June 15, 2027.",
        reference_date=ref_today,
    )
    assert f1["action"] == "INSERT"
    f2 = stage_and_resolve_deadline(
        cfg.vault_db_path,
        source_artifact_id="art_memo",
        event_name="AgentSafe Workshop Healthcare 2027",
        deadline_iso="2027-06-22",
        verbatim_quote="AgentSafe Workshop Healthcare 2027 due June 22, 2027.",
        reference_date=ref_today,
    )
    assert f2["action"] == "CONFLICT"
    assert 0.72 <= f2["similarity"] < 1.0

    # 6. Non-collision of distinct years (NeurIPS 2027 vs NeurIPS 2028) and distinct venues (ICML vs ICLR)!
    assert event_similarity(
        "NeurIPS 2027 Datasets Benchmark", "neurips_2027_submission",
        "NeurIPS 2028 Datasets Benchmark", "neurips_2028_submission",
    ) == 0.0
    assert event_similarity(
        "ICML 2027 Workshop Healthcare", "icml_2027_submission",
        "ICLR 2027 Workshop Healthcare", "iclr_2027_submission",
    ) == 0.0

    n27 = stage_and_resolve_deadline(
        cfg.vault_db_path,
        source_artifact_id="art_other",
        event_name="NeurIPS 2027 Datasets Benchmark",
        deadline_iso="2027-05-15",
        verbatim_quote="NeurIPS 2027 Datasets Benchmark due May 15, 2027.",
        reference_date=ref_today,
    )
    n28 = stage_and_resolve_deadline(
        cfg.vault_db_path,
        source_artifact_id="art_other",
        event_name="NeurIPS 2028 Datasets Benchmark",
        deadline_iso="2028-05-15",
        verbatim_quote="NeurIPS 2028 Datasets Benchmark due May 15, 2028.",
        reference_date=ref_today,
    )
    assert n27["action"] == "INSERT" and n28["action"] == "INSERT"

    iclr_ws = stage_and_resolve_deadline(
        cfg.vault_db_path,
        source_artifact_id="art_other",
        event_name="ICLR 2027 Workshop Healthcare",
        deadline_iso="2027-03-01",
        verbatim_quote="ICLR 2027 Workshop Healthcare due March 1, 2027.",
        reference_date=ref_today,
    )
    assert iclr_ws["action"] == "INSERT" and iclr_ws["status"] == "ACTIVE"

    assert classify_deadline_anomaly("2025-01-01", reference_date=ref_today) == "ANOMALOUS_DATE_NEEDS_REVIEW"
    assert classify_deadline_anomaly("2032-05-01", reference_date=ref_today) == "ANOMALOUS_DATE_NEEDS_REVIEW"
    slug, venue, yr, dtype = normalize_deadline_event("NeurIPS 2027 Abstract Registration", deadline_iso="2027-05-10")
    assert (slug, venue, yr, dtype) == ("neurips_2027_abstract", "NeurIPS", 2027, "abstract")


@pytest.mark.asyncio
async def test_pass2_p0_p1_p2_p3_forensic_integrity_regressions(tmp_path: Path) -> None:
    """Pass-2 audit regressions covering P0 #1-#3, P1 #4-#9, P2 #1-#6, and P3 #1-#3."""
    from litsentinel.integrity.deadlines import detect_deadline_type, parse_date_to_iso
    from litsentinel.integrity.oracles import normalize_doi
    from litsentinel.vault.db import VaultStore, restore_vault_db, snapshot_vault_db

    # --- P0 #1: QuoteVerifier rejects sign flips, inequality flips, antonyms, prefix drops & ResNetA/ResNetB ---
    verifier = QuoteVerifier()
    adversarial_pairs = [
        (
            "The treatment showed a -5.2% change (p > 0.05) across all four clinical benchmarks in our study.",
            "The treatment showed a +5.2% change (p > 0.05) across all four clinical benchmarks in our study.",
        ),
        (
            "The treatment showed a -5.2% change (p > 0.05) across all four clinical benchmarks in our study.",
            "The treatment showed a -5.2% change (p < 0.05) across all four clinical benchmarks in our study.",
        ),
        (
            "The intervention had a non-significant effect across all four multi-center clinical benchmark cohorts.",
            "The intervention had a significant effect across all four multi-center clinical benchmark cohorts.",
        ),
        (
            "The intervention produced insignificant gains across all four multi-center clinical benchmark cohorts.",
            "The intervention produced significant gains across all four multi-center clinical benchmark cohorts.",
        ),
        (
            "Diagnostic sensitivity decreased markedly across all four multi-center hospital validation cohorts.",
            "Diagnostic sensitivity increased markedly across all four multi-center hospital validation cohorts.",
        ),
        (
            "The protocol proved ineffective across all four multi-center hospital validation cohorts in practice.",
            "The protocol proved effective across all four multi-center hospital validation cohorts in practice.",
        ),
        (
            "Biomarker levels were uncorrelated with survival across all four multi-center clinical cohorts.",
            "Biomarker levels were correlated with survival across all four multi-center clinical cohorts.",
        ),
        (
            "Published results were irreproducible across all four independent multi-center validation cohorts.",
            "Published results were reproducible across all four independent multi-center validation cohorts.",
        ),
        (
            "Evaluation showed ResNetA achieved consistent calibration across all four hospital validation cohorts.",
            "Evaluation showed ResNetB achieved consistent calibration across all four hospital validation cohorts.",
        ),
    ]
    for source_txt, forged_quote in adversarial_pairs:
        res = verifier.verify_quote(forged_quote, pages=[{"page_number": 1, "text": source_txt}])
        assert res.verified is False, f"QuoteVerifier falsely approved: {forged_quote!r}"

    # Unicode minus (\u2212) + soft hyphen (\u00ad) & 2-split shift (-2) still pass cleanly!
    unicode_src = "The treat\u00adment showed a \u22125.2% change (p > 0.05) across all four cohorts."
    assert verifier.verify_quote(
        "The treatment showed a -5.2% change (p > 0.05) across all four cohorts.",
        pages=[{"page_number": 1, "text": unicode_src}],
    ).verified is True
    double_split_src = "Across three hos pital co horts, our triage agent achieved 94.2% sensitivity."
    assert verifier.verify_quote(
        "Across three hospital cohorts, our triage agent achieved 94.2% sensitivity.",
        pages=[{"page_number": 2, "text": double_split_src}],
    ).verified is True

    # --- P0 #2: detect_claim_relation baseline-first phrasing & [0,1] decimal metrics ---
    rel_drop, _, _ = detect_claim_relation(
        "Triage agent sensitivity dropped from 94.2% to 63.1% on external cohorts.",
        "Autonomous triage agent achieved 94.2% sensitivity.",
    )
    assert rel_drop == "CONTRADICTS"

    rel_sup_base, _, _ = detect_claim_relation(
        "Our method outperforms prior triage model (80.0% sensitivity), reaching 94.0% sensitivity.",
        "Prior triage model achieved 80.0% sensitivity.",
    )
    assert rel_sup_base == "SUPERSEDES"

    rel_dec, _, _ = detect_claim_relation(
        "External triage cohort AUROC dropped to 0.72 under domain shift.",
        "Triage cohort achieved 0.94 AUROC during validation.",
    )
    assert rel_dec == "CONTRADICTS"

    # --- P1 #7: N=1 single-claim vault BM25 retrieval succeeds cleanly ---
    cfg = Settings.from_root(tmp_path)
    cfg.ensure_dirs()
    init_databases(cfg.control_db_path, cfg.vault_db_path)
    now = utc_now_iso()
    with db_session(cfg.vault_db_path) as conn:
        conn.execute(
            "INSERT INTO artifacts (artifact_id, run_id, modality, source_type, source_uri, sha256, status, ingested_at) VALUES ('a1', 'r1', 'pdf', 'watch_folder', 'p1.pdf', 's1', 'PROCESSED', ?)",
            (now,),
        )
        conn.execute(
            "INSERT INTO papers (paper_id, artifact_id, citekey, title, doi, retraction_status, added_at) VALUES ('p1', 'a1', 'smith_2026_agents', 'Triage Agents', 'https://doi.org/10.5555/retracted-url', 'RETRACTED', ?)",
            (now,),
        )
        conn.execute(
            "INSERT INTO claims (claim_id, paper_id, claim_text, verbatim_quote, page_number, section, verified) VALUES ('c1', 'p1', 'Triage classifier achieved 94.2% sensitivity on radiology scans.', 'Triage classifier achieved 94.2% sensitivity on radiology scans.', 1, 'Results', 1)"
        )
        conn.execute(
            "INSERT INTO cited_retraction_alerts (alert_id, paper_id, cited_doi, cited_title, retraction_source, detected_via, detected_at) VALUES ('al_1', 'p1', '10.5555/retracted-url', 'Triage Agents', 'crossref', 'ingestion', ?)",
            (now,),
        )
    retriever = BM25ClaimRetriever()
    n1_hits = retriever.search_vault_claims(
        cfg.vault_db_path,
        "Prospective triage sensitivity under hospital shift dropped sharply across new clinics.",
        exclude_paper_id="p2",
    )
    assert len(n1_hits) == 1 and n1_hits[0]["claim_id"] == "c1"

    # --- P1 #8: Single Blast Radius aggregator deduplicates URL vs bare DOI across get_overview & compute_blast_radius ---
    v_store = VaultStore(cfg.vault_db_path)
    ov_blast = v_store.get_overview(cfg.vault_root)["blast_radius"]
    fn_blast = compute_blast_radius(cfg.vault_db_path)
    assert ov_blast == fn_blast
    assert len(ov_blast) == 1
    assert ov_blast[0]["retracted_doi"] == "10.5555/retracted-url"

    # --- P1 #9: restore_vault_db preserves PRAGMA journal_mode == 'wal' ---
    snap_path = cfg.snapshots_root / "wal_check.db"
    snapshot_vault_db(cfg.vault_db_path, snap_path)
    restore_vault_db(snap_path, cfg.vault_db_path)
    with db_session(cfg.vault_db_path) as conn:
        jmode = str(conn.execute("PRAGMA journal_mode;").fetchone()[0]).lower()
    assert jmode == "wal"

    # --- P0 #3, P1 #5, P1 #6, P3 #3: Deadlines date parsing, email Date/CMT hijack & Workshop vs Main Track ---
    assert parse_date_to_iso("Track 1 2027 full paper deadline is February 4, 2027.") == "2027-02-04"
    assert parse_date_to_iso("12 papers 2027 due 4 Feb 2027") == "2027-02-04"
    assert detect_deadline_type("Full paper submission (following abstract registration) is due Feb 4, 2027") == "submission"

    eml_text = (
        "Date: Sat, 28 Nov 2026 09:00:00 +0000\n"
        "Subject: ICML 2027 Call for Papers\n\n"
        "Submit camera-ready PDF via CMT by March 1, 2027."
    )
    eml_dls = extract_deadlines_from_text(eml_text)
    assert len(eml_dls) == 1
    assert eml_dls[0]["venue_acronym"] == "ICML"
    assert eml_dls[0]["year"] == 2027
    assert eml_dls[0]["canonical_event_slug"] == "icml_2027_camera_ready"

    ref_today = date(2026, 11, 28)
    main_dl = stage_and_resolve_deadline(
        cfg.vault_db_path,
        source_artifact_id="a1",
        event_name="ICML 2027 Main Track",
        deadline_iso="2027-02-04",
        verbatim_quote="ICML 2027 Main Track due Feb 4, 2027.",
        reference_date=ref_today,
    )
    ws_dl = stage_and_resolve_deadline(
        cfg.vault_db_path,
        source_artifact_id="a1",
        event_name="ICML 2027 Workshop on Clinical Agents",
        deadline_iso="2027-04-15",
        verbatim_quote="ICML 2027 Workshop on Clinical Agents due Apr 15, 2027.",
        reference_date=ref_today,
    )
    assert main_dl["action"] == "INSERT" and main_dl["status"] == "ACTIVE"
    assert ws_dl["action"] == "INSERT" and ws_dl["status"] == "ACTIVE"

    # --- P1 #4 & P2 #1, #3, #6: Crossref [[None]] date-parts, withdrawal/corrigendum, clean 404, particles, BOM/Reinstatement, DOI hygiene ---
    v_none_dt = _parse_crossref_retraction(
        "10.5555/withdraw-none-dt",
        {
            "title": ["Withdrawn Paper"],
            "updated-by": [{"type": "withdrawal", "label": "Withdrawal", "updated": {"date-parts": [[None]]}}],
        },
    )
    assert v_none_dt.status == "RETRACTED"
    assert v_none_dt.retraction_date is None

    v_corrig = _parse_crossref_retraction(
        "10.5555/corrig-test",
        {"title": ["Corrig Paper"], "updated-by": [{"type": "corrigendum", "label": "Corrigendum"}]},
    )
    assert v_corrig.status == "CORRECTION"

    # Symmetric nobiliary particle parsing & DOI path-segment hygiene
    assert normalize_first_author("Jan van der Waals") == normalize_first_author("van der Waals, J.") == "vanderwaals"
    assert normalize_doi("10.1000/../etc/passwd") is None
    assert normalize_doi("10.1000/bad doi") is None

    # Clean 404 from both Crossref & OpenAlex -> unverified, fallback_used=False!
    index_db = tmp_path / "rw.db"
    build_index(index_db)
    policy = PolicyEngine(load_watchlist(tmp_path / "missing.yaml"))
    async with SafeHttpFetcher(policy=policy, transport=httpx.MockTransport(lambda _req: httpx.Response(404))) as fetcher:
        online_oracle = OracleClient(local_index_path=index_db, fetcher=fetcher, online=True)
        unindexed = await online_oracle.check_retraction_oracle(doi="10.5555/brand-new-unindexed")
        assert unindexed.status == "UNKNOWN"
        assert unindexed.verification_confidence == "unverified"
        assert unindexed.fallback_used is False

    # UTF-8 BOM CSV sync + Reinstatement deletes stale previously-indexed retraction row!
    bom_csv_add = (
        "\ufeffOriginalPaperDOI,Title,Author,RetractionNature,RetractionDate,Reason,OriginalPaperDate\n"
        "10.5555/bom-reinstated,Temporary Retraction,A. Tester,Retraction,2026-01-01,Review,2025\n"
    )
    assert sync_retraction_index_from_csv(bom_csv_add, index_db) == 1
    offline_oracle = OracleClient(local_index_path=index_db, online=False)
    assert offline_oracle.lookup_local_index(doi="10.5555/bom-reinstated") is not None

    bom_csv_reinstate = (
        "\ufeffOriginalPaperDOI,Title,Author,RetractionNature,RetractionDate,Reason,OriginalPaperDate\n"
        "10.5555/bom-reinstated,Temporary Retraction,A. Tester,Reinstatement,2026-06-01,Reinstated,2025\n"
    )
    sync_retraction_index_from_csv(bom_csv_reinstate, index_db)
    assert offline_oracle.lookup_local_index(doi="10.5555/bom-reinstated") is None


@pytest.mark.asyncio
async def test_cross_module_openalex_first_author_deadline_url_xss_and_polarity(tmp_path: Path) -> None:
    """Blocker #6, Major #2 & Low #4: OpenAlex authorships[0] failover, javascript: URL stripped, extra polarity guards."""
    # Low #4: Crossref 503 -> OpenAlex failover extracts authorships[0].author.display_name when caller omits author
    index_db = tmp_path / "rw_oa.db"
    build_index(index_db)
    policy = PolicyEngine(load_watchlist(tmp_path / "missing.yaml"))

    def _oa_handler(req: httpx.Request) -> httpx.Response:
        if req.url.host == "api.crossref.org":
            return httpx.Response(503)
        return httpx.Response(
            200,
            json={
                "id": "https://openalex.org/W999",
                "title": "Retracted Multi-Center Study",
                "is_retracted": True,
                "publication_year": 2024,
                "authorships": [{"author": {"display_name": "Ada Lovelace"}}],
            },
        )

    async with SafeHttpFetcher(policy=policy, transport=httpx.MockTransport(_oa_handler)) as fetcher:
        oracle = OracleClient(local_index_path=index_db, fetcher=fetcher, online=True)
        verdict = await oracle.check_retraction_oracle(doi="10.5555/oa-failover-author")
        assert verdict.status == "RETRACTED"
        assert verdict.source == "openalex"
        assert verdict.first_author == "Ada Lovelace"
        assert verdict.fallback_used is True

    # Major #2: stage_and_resolve_deadline strips javascript: submission_url while keeping https:
    cfg = Settings.from_root(tmp_path)
    cfg.ensure_dirs()
    init_databases(cfg.control_db_path, cfg.vault_db_path)
    now = utc_now_iso()
    with db_session(cfg.vault_db_path) as conn:
        conn.execute(
            "INSERT INTO artifacts (artifact_id, run_id, modality, source_type, source_uri, sha256, status, ingested_at) VALUES ('a_xss', 'r1', 'email', 'watch_folder', 'cfp.eml', 'sha_xss', 'PROCESSED', ?)",
            (now,),
        )
    stage_and_resolve_deadline(
        cfg.vault_db_path,
        source_artifact_id="a_xss",
        event_name="ICML 2027 Main Track",
        deadline_iso="2027-02-04",
        verbatim_quote="ICML 2027 due February 4, 2027",
        submission_url="javascript:alert(1)",
        reference_date=date(2026, 11, 28),
    )
    stage_and_resolve_deadline(
        cfg.vault_db_path,
        source_artifact_id="a_xss",
        event_name="NeurIPS 2027 Main Track",
        deadline_iso="2027-05-15",
        verbatim_quote="NeurIPS 2027 due May 15, 2027",
        submission_url="https://openreview.net/group?id=NeurIPS.cc/2027",
        reference_date=date(2026, 11, 28),
    )
    with db_session(cfg.vault_db_path) as conn:
        urls = {r["canonical_event_slug"]: r["submission_url"] for r in conn.execute("SELECT canonical_event_slug, submission_url FROM deadlines").fetchall()}
    assert urls["icml_2027_submission"] is None
    assert urls["neurips_2027_submission"] == "https://openreview.net/group?id=NeurIPS.cc/2027"

    # Blocker #6: Additional scientific polarity reversals rejected
    qv = QuoteVerifier()
    assert qv.verify_quote(
        "The protocol yielded improved renal outcomes across all four clinical validation cohorts.",
        pages=[{"page_number": 1, "text": "The protocol yielded impaired renal outcomes across all four clinical validation cohorts."}],
    ).verified is False
    assert qv.verify_quote(
        "Adverse events were likely under standard dosing across all four clinical validation cohorts.",
        pages=[{"page_number": 1, "text": "Adverse events were unlikely under standard dosing across all four clinical validation cohorts."}],
    ).verified is False

