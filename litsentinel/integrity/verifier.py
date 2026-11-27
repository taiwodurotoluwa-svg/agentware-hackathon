"""Deterministic QuoteVerifier + Zero-Download Pure-Python BM25/TF-IDF Vault Claim Retriever."""

from __future__ import annotations

import math
import re
import unicodedata
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from litsentinel.vault.db import db_session

_WORD_RE = re.compile(r"[a-z0-9]+(?:\.[0-9]+)?%?")
_PCT_RE = re.compile(r"(\d+(?:\.\d+)?)\s*%")
_CONTRADICTION_CUES = (
    "contradict",
    "dropped sharply",
    "failed to replicate",
    "fails to replicate",
    "refute",
    "inconsistent with",
    "disagree",
    "significantly lower",
    "no significant effect",
)
_CONFIRM_CUES = (
    "confirm",
    "replicate",
    "consistent with",
    "corroborate",
    "matches prior",
    "reproduce",
)
_SUPERSEDE_CUES = (
    "supersede",
    "outperform",
    "new state-of-the-art",
    "improves upon",
)


def normalize_quote_text(text: str) -> str:
    """Normalize PDF line-wrap hyphens, smart quotes, dashes, and whitespace for deterministic quote checks."""
    if not text:
        return ""
    norm = unicodedata.normalize("NFKC", text)
    # Rejoin hyphenated line breaks ("auto-\nnomous" -> "autonomous")
    norm = re.sub(r"-\s*\r?\n\s*", "", norm)
    norm = norm.replace("\u201c", '"').replace("\u201d", '"').replace("\u2018", "'").replace("\u2019", "'")
    norm = norm.replace("\u2013", "-").replace("\u2014", "-")
    norm = re.sub(r"\s+", " ", norm).strip().lower()
    return norm


@dataclass(frozen=True)
class QuoteVerificationResult:
    verified: bool
    matched_page: int | None
    similarity: float
    reason: str


class QuoteVerifier:
    """Verifies that every claim's verbatim_quote genuinely appears in the source artifact text."""

    def __init__(self, *, min_quote_chars: int = 16, fuzzy_threshold: float = 0.88) -> None:
        self.min_quote_chars = min_quote_chars
        self.fuzzy_threshold = fuzzy_threshold

    def verify_quote(
        self,
        quote: str,
        *,
        pages: list[dict[str, Any]] | None = None,
        full_text: str = "",
    ) -> QuoteVerificationResult:
        norm_quote = normalize_quote_text(quote)
        if len(norm_quote) < self.min_quote_chars:
            return QuoteVerificationResult(
                verified=False,
                matched_page=None,
                similarity=0.0,
                reason=f"Quote shorter than {self.min_quote_chars} chars after normalization",
            )

        # 1. Exact normalized substring check per page first (gives accurate matched_page!)
        page_list = pages or ([{"page_number": 1, "text": full_text}] if full_text else [])
        for page in page_list:
            pno = int(page.get("page_number", 1))
            norm_page = normalize_quote_text(str(page.get("text", "")))
            if norm_quote in norm_page:
                return QuoteVerificationResult(
                    verified=True,
                    matched_page=pno,
                    similarity=1.0,
                    reason="exact_normalized_match",
                )

        # 2. Cross-page exact substring match (in case quote spans a page break)
        combined = normalize_quote_text(full_text or "\n".join(str(p.get("text", "")) for p in page_list))
        if norm_quote in combined:
            return QuoteVerificationResult(
                verified=True,
                matched_page=int(page_list[0].get("page_number", 1)) if page_list else 1,
                similarity=1.0,
                reason="cross_page_normalized_match",
            )

        # 3. Sliding token-window containment fallback (handles minor PDF spacing/ligature quirks)
        q_tokens = _WORD_RE.findall(norm_quote)
        if len(q_tokens) >= 4:
            q_set = Counter(q_tokens)
            best_sim = 0.0
            best_page: int | None = None
            win_len = len(q_tokens)
            for page in page_list:
                pno = int(page.get("page_number", 1))
                p_tokens = _WORD_RE.findall(normalize_quote_text(str(page.get("text", ""))))
                if len(p_tokens) < win_len:
                    continue
                for start in range(0, len(p_tokens) - win_len + 1):
                    window = Counter(p_tokens[start : start + win_len])
                    overlap = sum((q_set & window).values())
                    sim = overlap / len(q_tokens)
                    if sim > best_sim:
                        best_sim = sim
                        best_page = pno
                        if best_sim >= 0.99:
                            break
            if best_sim >= self.fuzzy_threshold:
                return QuoteVerificationResult(
                    verified=True,
                    matched_page=best_page,
                    similarity=round(best_sim, 3),
                    reason="sliding_token_match",
                )

        return QuoteVerificationResult(
            verified=False,
            matched_page=None,
            similarity=0.0,
            reason="quote_not_found_in_source",
        )

    def filter_claims(
        self,
        claims: list[dict[str, Any]],
        *,
        pages: list[dict[str, Any]] | None = None,
        full_text: str = "",
    ) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
        """Partition candidate claims into (verified_claims, rejected_claims_with_reason)."""
        verified: list[dict[str, Any]] = []
        rejected: list[dict[str, Any]] = []
        for claim in claims:
            quote = str(claim.get("verbatim_quote") or "")
            res = self.verify_quote(quote, pages=pages, full_text=full_text)
            if res.verified:
                enriched = dict(claim)
                enriched["verified"] = True
                if res.matched_page is not None and not enriched.get("page_number"):
                    enriched["page_number"] = res.matched_page
                verified.append(enriched)
            else:
                rejected.append(
                    {
                        "claim_text": str(claim.get("claim_text") or ""),
                        "verbatim_quote": quote[:200],
                        "rejection_reason": res.reason,
                    }
                )
        return verified, rejected


def _tokenize_words(text: str) -> list[str]:
    return [t for t in _WORD_RE.findall(text.lower()) if len(t) >= 2]


def _char_trigrams(text: str) -> Counter[str]:
    cleaned = re.sub(r"\s+", " ", text.lower().strip())
    if len(cleaned) < 3:
        return Counter([cleaned]) if cleaned else Counter()
    return Counter(cleaned[i : i + 3] for i in range(len(cleaned) - 2))


def _cosine_counter(a: Counter[str], b: Counter[str], idf: dict[str, float] | None = None) -> float:
    if not a or not b:
        return 0.0
    common = set(a.keys()) & set(b.keys())
    if not common:
        return 0.0
    if idf is None:
        dot = sum(a[k] * b[k] for k in common)
        na = math.sqrt(sum(v * v for v in a.values()))
        nb = math.sqrt(sum(v * v for v in b.values()))
    else:
        dot = sum((a[k] * idf.get(k, 1.0)) * (b[k] * idf.get(k, 1.0)) for k in common)
        na = math.sqrt(sum((v * idf.get(k, 1.0)) ** 2 for k, v in a.items()))
        nb = math.sqrt(sum((v * idf.get(k, 1.0)) ** 2 for k, v in b.items()))
    if na == 0.0 or nb == 0.0:
        return 0.0
    return dot / (na * nb)


class BM25ClaimRetriever:
    """Zero-download hybrid Okapi BM25 + word/char-3gram TF-IDF cosine vault claim retriever (<10ms)."""

    def __init__(self, *, k1: float = 1.5, b: float = 0.75) -> None:
        self.k1 = k1
        self.b = b

    def rank(
        self,
        query: str,
        docs: list[dict[str, Any]],
        *,
        text_key: str = "claim_text",
        top_k: int = 5,
        min_score: float = 0.08,
    ) -> list[dict[str, Any]]:
        if not docs or not query.strip():
            return []

        q_words = _tokenize_words(query)
        q_word_counts = Counter(q_words)
        q_trigrams = _char_trigrams(query)

        doc_tokens = [_tokenize_words(str(d.get(text_key, "")) + " " + str(d.get("verbatim_quote", ""))) for d in docs]
        doc_trigrams = [_char_trigrams(str(d.get(text_key, ""))) for d in docs]
        n_docs = len(docs)
        avgdl = sum(len(toks) for toks in doc_tokens) / max(1, n_docs)

        df: Counter[str] = Counter()
        for toks in doc_tokens:
            for term in set(toks):
                df[term] += 1

        idf = {term: math.log(1.0 + (n_docs - freq + 0.5) / (freq + 0.5)) for term, freq in df.items()}

        scored: list[tuple[float, dict[str, Any]]] = []
        raw_bm25: list[float] = []
        for idx, toks in enumerate(doc_tokens):
            tf = Counter(toks)
            dl = len(toks)
            bm25 = 0.0
            for q_term in q_word_counts:
                if q_term not in tf:
                    continue
                term_idf = idf.get(q_term, 0.5)
                denom = tf[q_term] + self.k1 * (1.0 - self.b + self.b * (dl / max(1.0, avgdl)))
                bm25 += term_idf * ((tf[q_term] * (self.k1 + 1.0)) / max(1e-9, denom))
            raw_bm25.append(bm25)

        max_bm25 = max(raw_bm25) if raw_bm25 else 1.0
        for idx, doc in enumerate(docs):
            bm25_norm = (raw_bm25[idx] / max_bm25) if max_bm25 > 0 else 0.0
            word_cos = _cosine_counter(q_word_counts, Counter(doc_tokens[idx]), idf=idf)
            tri_cos = _cosine_counter(q_trigrams, doc_trigrams[idx])
            hybrid = round(0.45 * bm25_norm + 0.35 * word_cos + 0.20 * tri_cos, 4)
            if hybrid >= min_score and (raw_bm25[idx] > 0.0 or word_cos >= 0.15):
                item = dict(doc)
                item["retrieval_score"] = hybrid
                scored.append((hybrid, item))

        scored.sort(key=lambda pair: (-pair[0], str(pair[1].get("claim_id", ""))))
        return [item for _s, item in scored[:top_k]]

    def search_vault_claims(
        self,
        vault_db_path: Path,
        query_text: str,
        *,
        exclude_paper_id: str | None = None,
        top_k: int = 5,
    ) -> list[dict[str, Any]]:
        """Query verified claims in vault.db ranked by hybrid BM25 + TF-IDF cosine."""
        with db_session(vault_db_path) as conn:
            if exclude_paper_id:
                rows = conn.execute(
                    """
                    SELECT c.claim_id, c.paper_id, c.claim_text, c.verbatim_quote,
                           c.page_number, c.section, p.citekey, p.title AS paper_title
                    FROM claims c
                    JOIN papers p ON p.paper_id = c.paper_id
                    WHERE c.verified = 1 AND c.paper_id != ?
                    ORDER BY c.claim_id ASC
                    """,
                    (exclude_paper_id,),
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT c.claim_id, c.paper_id, c.claim_text, c.verbatim_quote,
                           c.page_number, c.section, p.citekey, p.title AS paper_title
                    FROM claims c
                    JOIN papers p ON p.paper_id = c.paper_id
                    WHERE c.verified = 1
                    ORDER BY c.claim_id ASC
                    """
                ).fetchall()
            docs = [dict(r) for r in rows]
        return self.rank(query_text, docs, top_k=top_k)


_CLAIM_STOPWORDS = frozenset(
    {"the", "and", "for", "with", "that", "this", "from", "under", "across", "our", "their", "was", "were", "are", "has", "have", "had", "into", "onto", "over", "than", "when", "while", "only"}
)


def detect_claim_relation(
    new_claim_text: str,
    existing_claim_text: str,
    *,
    context_text: str = "",
) -> tuple[str | None, float, str]:
    """Deterministic cross-paper claim comparator (quantitative delta + contradiction/confirmation cues)."""
    new_l = (new_claim_text + " " + context_text).lower()

    new_toks = {t for t in _tokenize_words(new_claim_text) if t not in _CLAIM_STOPWORDS and not t.endswith("%") and not t[0].isdigit()}
    old_toks = {t for t in _tokenize_words(existing_claim_text) if t not in _CLAIM_STOPWORDS and not t.endswith("%") and not t[0].isdigit()}
    shared = new_toks & old_toks
    overlap_coeff = len(shared) / max(1, min(len(new_toks), len(old_toks)))

    new_pcts = [float(x) for x in _PCT_RE.findall(new_claim_text)]
    old_pcts = [float(x) for x in _PCT_RE.findall(existing_claim_text)]

    has_contra_cue = any(cue in new_l for cue in _CONTRADICTION_CUES)
    has_confirm_cue = any(cue in new_l for cue in _CONFIRM_CUES)
    has_supersede_cue = any(cue in new_l for cue in _SUPERSEDE_CUES)

    # Strong quantitative divergence (e.g., 63.1% prospective vs 94.2% retrospective sensitivity)
    if new_pcts and old_pcts and (len(shared) >= 2 or overlap_coeff >= 0.25):
        n_val, o_val = new_pcts[0], old_pcts[0]
        delta = abs(n_val - o_val)
        if delta >= 10.0 or (has_contra_cue and delta >= 5.0):
            conf = min(0.95, round(0.75 + min(delta / 100.0, 0.16) + (0.04 if has_contra_cue else 0.0), 2))
            return (
                "CONTRADICTS",
                conf,
                f"Quantitative divergence detected ({n_val:.1f}% vs {o_val:.1f}%, delta={delta:.1f}pp).",
            )
        if delta <= 3.0 and (has_confirm_cue or overlap_coeff >= 0.35):
            return (
                "CONFIRMS",
                0.82,
                f"Quantitative replication consistent within {delta:.1f}pp ({n_val:.1f}% vs {o_val:.1f}%).",
            )

    if has_contra_cue and (len(shared) >= 2 or overlap_coeff >= 0.25):
        return (
            "CONTRADICTS",
            0.84,
            "Explicit contradiction or replication-failure language against existing verified claim.",
        )
    if has_supersede_cue and (len(shared) >= 2 or overlap_coeff >= 0.30):
        return (
            "SUPERSEDES",
            0.78,
            "New claim reports improved/superseding result on overlapping benchmark.",
        )
    if has_confirm_cue and (len(shared) >= 2 or overlap_coeff >= 0.35):
        return (
            "CONFIRMS",
            0.78,
            "New claim corroborates existing verified vault finding.",
        )

    return None, 0.0, ""
