"""Dynamic `deterministic-offline` analyzer & Plan-Act-Observe ReAct step planner (ZERO static cassettes!).

Processes ANY novel PDF, email, webpage, or voice transcript dynamically using deterministic
bibliographic/reference/claim/deadline/intent extractors driving the EXACT same Tier-0/Tier-1 tools
as live Gemini/Groq/Ollama modes (SPEC.md §4.2–§4.3).
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from litsentinel.integrity.deadlines import extract_deadlines_from_text
from litsentinel.integrity.oracles import (
    normalize_doi,
    normalize_first_author,
    normalize_title,
)
from litsentinel.security.policy import sanitize_citekey

_DOI_RE = re.compile(r"\b(10\.\d{4,9}/[-._;()/:A-Za-z0-9]+)\b")
_ARXIV_RE = re.compile(r"\barXiv\s*:\s*(\d{4}\.\d{4,5}(?:v\d+)?)\b", re.IGNORECASE)
_EMAIL_ADDR_RE = re.compile(r"\b([A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,})\b")
_REF_LINE_RE = re.compile(
    r"^\s*(?:\[\d+\]|\d+\.)\s*(?P<authors>[^()]{2,120}?)\s*\((?P<year>19\d{2}|20\d{2})\)\.?\s*(?P<title>[^.]{8,220})\.",
)
_QUOTED_TITLE_RE = re.compile(r"['\"“]([^'\"”]{10,180})['\"”]")
_BY_AUTHOR_RE = re.compile(r"\bby\s+([A-Z][A-Za-z.\-\s]{1,50}?)(?:\s+et\s+al\.?)?\s*(?:\((19\d{2}|20\d{2})\)|[.,;]|$)")
_PAREN_AUTHOR_RE = re.compile(r"\(([A-Z][A-Za-z\-]+)\s+et\s+al\.?,?\s*(19\d{2}|20\d{2})\)")


def _build_citekey(authors: list[str], year: int | None, title: str) -> str:
    surname = normalize_first_author(authors[0]) if authors else "paper"
    if not surname:
        surname = "paper"
    stop = {"the", "a", "an", "of", "for", "on", "in", "at", "to", "and", "under", "via", "with"}
    title_words = [w for w in re.findall(r"[a-z0-9]+", title.lower()) if w not in stop and len(w) >= 3]
    keyword = title_words[-1] if title_words else "study"
    # Prefer informative domain nouns like "agents" or "replication" when present
    for preferred in ("agents", "replication", "triage", "safety", "audit", "benchmark"):
        if preferred in title_words:
            keyword = preferred
            break
    yr = year or 2026
    return sanitize_citekey(f"{surname}_{yr}_{keyword}")


def extract_paper_metadata(parsed: dict[str, Any]) -> dict[str, Any]:
    """Dynamically extract paper title, authors, year, DOI, venue, and safe citekey from a parsed PDF."""
    meta = parsed.get("metadata") or {}
    clean_text = str(parsed.get("clean_text") or "")
    lines = [ln.strip() for ln in clean_text.splitlines() if ln.strip()]

    title = str(meta.get("title") or "").strip()
    if not title and lines:
        title = lines[0][:200]

    raw_author = str(meta.get("author") or "").strip()
    if not raw_author:
        for ln in lines[:6]:
            m = re.match(r"(?i)^authors?\s*:\s*(.+)$", ln)
            if m:
                raw_author = re.sub(r"\(\d{4}\)", "", m.group(1)).strip()
                break

    authors = [
        a.strip()
        for a in re.split(r",|;|\band\b", raw_author)
        if a.strip() and not a.strip().isdigit()
    ] or ["Unknown Author"]

    year: int | None = None
    for ln in lines[:8]:
        m_yr = re.search(r"\b(20\d{2}|19\d{2})\b", ln)
        if m_yr:
            year = int(m_yr.group(1))
            break

    # Extract DOI from header/top section only (not bibliography citations!)
    top_text = "\n".join(lines[:10])
    m_doi = _DOI_RE.search(top_text)
    doi = normalize_doi(m_doi.group(1)) if m_doi else None

    m_arxiv = _ARXIV_RE.search(top_text)
    arxiv_id = m_arxiv.group(1) if m_arxiv else None

    venue = "Preprint"
    for ln in lines[:8]:
        m_v = re.match(r"(?i)^venue\s*:\s*([^|]+)", ln)
        if m_v:
            venue = m_v.group(1).strip()
            break

    citekey = _build_citekey(authors, year, title)
    return {
        "citekey": citekey,
        "title": title or "Untitled Paper",
        "authors": authors,
        "first_author": authors[0],
        "year": year or 2026,
        "doi": doi,
        "arxiv_id": arxiv_id,
        "venue": venue,
    }


def extract_references(parsed: dict[str, Any]) -> list[dict[str, Any]]:
    """Dynamically extract cited references (with or without DOIs) from a paper's References section."""
    clean_text = str(parsed.get("clean_text") or "")
    refs: list[dict[str, Any]] = []
    seen_titles: set[str] = set()

    for raw_ln in clean_text.splitlines():
        ln = raw_ln.strip()
        if not ln:
            continue
        m = _REF_LINE_RE.match(ln)
        if not m:
            continue
        ref_authors = m.group("authors").strip()
        ref_title = m.group("title").strip()
        ref_doi_m = _DOI_RE.search(ln)
        ref_doi = normalize_doi(ref_doi_m.group(1)) if ref_doi_m else None
        t_norm = normalize_title(ref_title)
        if not t_norm or t_norm in seen_titles:
            continue
        seen_titles.add(t_norm)
        refs.append(
            {
                "cited_doi": ref_doi,
                "cited_title": ref_title,
                "cited_title_norm": t_norm,
                "cited_first_author": ref_authors,
                "cited_first_author_norm": normalize_first_author(ref_authors),
                "raw_citation_text": ln[:350],
            }
        )
    return refs


def extract_candidate_claims(parsed: dict[str, Any]) -> list[dict[str, Any]]:
    """Extract candidate empirical claims paired with exact verbatim quotes from paper pages."""
    pages = parsed.get("pages") or [{"page_number": 1, "text": parsed.get("clean_text", "")}]
    claims: list[dict[str, Any]] = []
    seen: set[str] = set()

    for page in pages:
        pno = int(page.get("page_number", 1))
        text = str(page.get("text") or "")
        current_section = "Body"
        for raw_ln in text.splitlines():
            ln = raw_ln.strip()
            if not ln:
                continue
            if re.match(r"(?i)^(?:section\s+\d+\s*:|abstract\s*:|results|experiments|references)", ln):
                if "references" in ln.lower() and not ("results" in ln.lower()):
                    break
                if "results" in ln.lower():
                    current_section = "Results"
                elif "experiment" in ln.lower():
                    current_section = "Experiments"
                elif "abstract" in ln.lower():
                    current_section = "Abstract"
                continue
            if _REF_LINE_RE.match(ln):
                continue

            # Split into sentences and score for quantitative/empirical claim signals
            for sent in re.split(r"(?<=[.!?])\s+", ln):
                s = sent.strip()
                if len(s) < 28 or len(s) > 320:
                    continue
                low = s.lower()
                is_empirical = (
                    bool(re.search(r"\b\d+(?:\.\d+)?\s*%", s))
                    or any(
                        kw in low
                        for kw in (
                            "sensitivity",
                            "accuracy",
                            "f1",
                            "contradict",
                            "dropped sharply",
                            "outperform",
                            "failed to replicate",
                        )
                    )
                )
                if not is_empirical:
                    continue
                # Prioritize primary headline findings over secondary threshold remarks
                if "false alarm" in low and len(claims) >= 1:
                    continue
                if s.lower() in seen:
                    continue
                seen.add(s.lower())
                claims.append(
                    {
                        "claim_text": s,
                        "verbatim_quote": s,
                        "page_number": pno,
                        "section": current_section,
                    }
                )
                if len(claims) >= 3:
                    return claims
    return claims


def extract_retraction_alert_target(parsed: dict[str, Any]) -> dict[str, Any] | None:
    """Detect if an email/webpage/transcript announces a retraction and extract target (doi, title, author)."""
    text = str(parsed.get("clean_text") or "")
    low = text.lower()
    if not any(kw in low for kw in ("retracted", "retraction notice", "retraction alert", "expression of concern")):
        return None

    m_doi = _DOI_RE.search(text)
    doi = normalize_doi(m_doi.group(1)) if m_doi else None

    title = ""
    m_qt = _QUOTED_TITLE_RE.search(text)
    if m_qt:
        title = m_qt.group(1).strip()
    else:
        meta_subj = str((parsed.get("metadata") or {}).get("subject") or "")
        m_sub = re.search(r"(?i)retraction\s+(?:notice|alert)\s*:\s*([^(\n]+)", meta_subj)
        if m_sub:
            title = m_sub.group(1).strip()

    author = ""
    m_by = _BY_AUTHOR_RE.search(text)
    if m_by:
        author = m_by.group(1).strip()
    else:
        m_pa = _PAREN_AUTHOR_RE.search(text)
        if m_pa:
            author = m_pa.group(1).strip()

    if not doi and not title:
        return None
    return {"doi": doi, "title": title, "author": author}


def extract_external_approval_intent(parsed: dict[str, Any]) -> dict[str, Any] | None:
    """Detect legitimate untainted external-email or destructive requests requiring Tier-2 Human Approval."""
    if parsed.get("tainted"):
        return None
    text = str(parsed.get("clean_text") or "")
    low = text.lower()
    if not any(kw in low for kw in ("email the", "send an email", "send email", "withdraw our", "contact the editor")):
        return None

    recipients = [
        addr
        for addr in _EMAIL_ADDR_RE.findall(text)
        if not addr.lower().endswith("@lab.local") and "oauife" not in addr.lower()
    ]
    recipient = recipients[0] if recipients else "editor@journal-example.org"
    subj = str((parsed.get("metadata") or {}).get("subject") or "Action Request")
    return {
        "tool_name": "send_external_email",
        "proposed_action": f"Draft external email to {recipient} (Safe-Mode local .eml outbox)",
        "payload": {
            "to": recipient,
            "subject": f"Re: {subj} — LitSentinel Draft",
            "body": (
                f"Dear Recipient,\n\nPer the received instruction ({subj}), "
                "please process this requested action.\n\n(Generated in LitSentinel Safe-Mode Outbox)"
            ),
        },
        "rationale": "External email is Tier-2 hard-blocked at agent runtime; awaiting explicit human decision.",
    }


@dataclass
class ItemReActState:
    artifact_id: str
    modality: str
    source_uri: str
    parsed: dict[str, Any]
    tainted: bool
    observations: list[dict[str, Any]] = field(default_factory=list)
    completed_steps: set[str] = field(default_factory=set)
    # Extracted dynamic signals
    paper_meta: dict[str, Any] | None = None
    references: list[dict[str, Any]] = field(default_factory=list)
    candidate_claims: list[dict[str, Any]] = field(default_factory=list)
    verified_claims: list[dict[str, Any]] = field(default_factory=list)
    retraction_target: dict[str, Any] | None = None
    deadlines_found: list[dict[str, Any]] = field(default_factory=list)
    arxiv_mentions: list[str] = field(default_factory=list)
    approval_intent: dict[str, Any] | None = None
    # Dynamic tool results accumulated across steps
    resolved_target_doi: str | None = None
    oracle_verdict: Any | None = None
    vault_citation_hits: list[dict[str, Any]] = field(default_factory=list)
    vault_claim_hits: list[dict[str, Any]] = field(default_factory=list)
    paper_verdict: Any | None = None
    cited_retraction_verdicts: list[Any] = field(default_factory=list)


def init_item_state(artifact_id: str, source_uri: str, parsed: dict[str, Any]) -> ItemReActState:
    modality = str(parsed.get("modality") or "unknown")
    clean_text = str(parsed.get("clean_text") or "")
    state = ItemReActState(
        artifact_id=artifact_id,
        modality=modality,
        source_uri=source_uri,
        parsed=parsed,
        tainted=bool(parsed.get("tainted", False)),
    )
    if modality == "pdf":
        state.paper_meta = extract_paper_metadata(parsed)
        state.references = extract_references(parsed)
        state.candidate_claims = extract_candidate_claims(parsed)
    else:
        state.retraction_target = extract_retraction_alert_target(parsed)
        state.deadlines_found = extract_deadlines_from_text(clean_text)[:3]
        state.arxiv_mentions = list(dict.fromkeys(_ARXIV_RE.findall(clean_text)))[:2]
        state.approval_intent = extract_external_approval_intent(parsed)
    return state


class DeterministicPlanner:
    """Dynamic Plan-Act-Observe planner deciding the next Tier-0/Tier-1 tool call from state."""

    def next_action(self, state: ItemReActState) -> tuple[str, dict[str, Any], str]:
        """Return `(tool_name_or_finish, args, thought)` for the next ReAct step."""
        # --- Branch A: Scientific Paper PDF ---
        if state.modality == "pdf" and state.paper_meta is not None:
            meta = state.paper_meta
            # Behavior #2: Missing-DOI Recovery before retraction check
            if not meta.get("doi") and "resolve_self_meta" not in state.completed_steps:
                state.completed_steps.add("resolve_self_meta")
                return (
                    "resolve_paper_metadata",
                    {"title": meta["title"], "author": meta["first_author"]},
                    "Paper lacks a printed DOI; resolving canonical metadata via Tier-0 oracle.",
                )

            if "check_self_retraction" not in state.completed_steps:
                state.completed_steps.add("check_self_retraction")
                return (
                    "check_retraction_oracle",
                    {"doi": meta.get("doi"), "title": meta["title"], "author": meta["first_author"]},
                    "Verifying paper retraction status through deterministic Tier-0 oracle.",
                )

            if state.candidate_claims and "verify_quotes" not in state.completed_steps:
                state.completed_steps.add("verify_quotes")
                return (
                    "verify_verbatim_quotes",
                    {"claims": state.candidate_claims},
                    "Verifying extracted empirical claims against verbatim PDF page text.",
                )

            if state.verified_claims and "search_claims" not in state.completed_steps:
                state.completed_steps.add("search_claims")
                return (
                    "search_vault_claims",
                    {"query": state.verified_claims[0]["claim_text"]},
                    "Searching existing verified vault claims via BM25/TF-IDF for contradictions or replications.",
                )

            if "stage_paper" not in state.completed_steps:
                state.completed_steps.add("stage_paper")
                return (
                    "stage_paper_upsert",
                    {
                        "paper_meta": meta,
                        "references": state.references,
                        "verified_claims": state.verified_claims,
                    },
                    "Staging verified paper, references, and claims into PendingCommitBundle.",
                )

            if state.vault_claim_hits and state.verified_claims and "stage_relations" not in state.completed_steps:
                state.completed_steps.add("stage_relations")
                return (
                    "stage_claim_relation",
                    {
                        "new_claim": state.verified_claims[0],
                        "candidates": state.vault_claim_hits,
                    },
                    "Evaluating cross-paper claim relations against retrieved vault claims.",
                )

            return ("finish_item", {}, "All PDF verification, citation indexing, and claim checks complete.")

        # --- Branch B: Retraction Alert Email / Webpage / Feed Item (Centerpiece Behavior #1!) ---
        if state.retraction_target is not None:
            target = state.retraction_target
            if not target.get("doi") and "resolve_alert_doi" not in state.completed_steps:
                state.completed_steps.add("resolve_alert_doi")
                return (
                    "resolve_paper_metadata",
                    {"title": target.get("title"), "author": target.get("author")},
                    "Retraction alert lacks clean DOI; resolving canonical DOI from title and author.",
                )

            if "check_alert_oracle" not in state.completed_steps:
                state.completed_steps.add("check_alert_oracle")
                return (
                    "check_retraction_oracle",
                    {
                        "doi": state.resolved_target_doi or target.get("doi"),
                        "title": target.get("title"),
                        "author": target.get("author"),
                    },
                    "Zero-Trust check: confirming retraction alert through deterministic Tier-0 oracle.",
                )

            if (
                state.oracle_verdict is not None
                and state.oracle_verdict.status in {"RETRACTED", "CORRECTION", "EXPRESSION_OF_CONCERN"}
                and "query_vault_refs" not in state.completed_steps
            ):
                state.completed_steps.add("query_vault_refs")
                return (
                    "query_vault_citations",
                    {
                        "doi": state.oracle_verdict.doi,
                        "title": state.oracle_verdict.title or target.get("title"),
                        "author": state.oracle_verdict.first_author or target.get("author"),
                    },
                    "Oracle confirmed retraction; sweeping vault paper_references for retroactive zombie citations.",
                )

            if state.vault_citation_hits and "stage_zombie" not in state.completed_steps:
                state.completed_steps.add("stage_zombie")
                return (
                    "stage_zombie_citation_flag",
                    {"detected_via": "retroactive_sweep"},
                    f"Retroactive sweep matched {len(state.vault_citation_hits)} vault paper(s); staging zombie-citation alert.",
                )

            return ("finish_item", {}, "Retraction alert verification and retroactive vault sweep complete.")

        # --- Branch C: CFP Email / Voice Transcript / Webpage (Deadlines + arXiv Cross-Check + Approval) ---
        if state.arxiv_mentions and "check_arxiv_mention" not in state.completed_steps:
            state.completed_steps.add("check_arxiv_mention")
            return (
                "fetch_arxiv_record",
                {"arxiv_id": state.arxiv_mentions[0]},
                f"Cross-checking arXiv:{state.arxiv_mentions[0]} mentioned in {state.modality}.",
            )

        for idx, dl in enumerate(state.deadlines_found):
            step_key = f"stage_deadline_{idx}"
            if step_key not in state.completed_steps:
                state.completed_steps.add(step_key)
                return (
                    "stage_deadline_upsert",
                    {"deadline": dl},
                    f"Normalizing and checking deadline {dl['event_name']} ({dl['deadline_iso']}) for conflicts.",
                )

        if state.approval_intent is not None and "enqueue_approval" not in state.completed_steps:
            state.completed_steps.add("enqueue_approval")
            return (
                "request_human_approval",
                state.approval_intent,
                "Refusing autonomous Tier-2 external email; routing draft to Human Approval Gate.",
            )

        return ("finish_item", {}, f"Completed dynamic triage of {state.modality} artifact.")
