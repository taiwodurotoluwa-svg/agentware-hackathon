"""Deterministic QuoteVerifier + Zero-Download Pure-Python BM25/TF-IDF Vault Claim Retriever."""

from __future__ import annotations

import math
import re
import unicodedata
from collections import Counter
from dataclasses import dataclass
from difflib import SequenceMatcher
from pathlib import Path
from typing import Any

from litsentinel.vault.db import db_session

_WORD_RE = re.compile(r"[a-z0-9]+(?:\.[0-9]+)?%?")
_QUOTE_TOKEN_RE = re.compile(r"[a-z0-9]+(?:['’][a-z]+|\.[0-9]+)?%?")
_PCT_RE = re.compile(r"(\d+(?:\.\d+)?)\s*%")

_POLARITY_TOKENS = frozenset(
    {
        "not", "no", "never", "none", "neither", "nor", "nothing", "nowhere",
        "without", "cannot", "cant", "can't", "dont", "don't", "doesnt", "doesn't",
        "didnt", "didn't", "wont", "won't", "isnt", "isn't", "arent", "aren't",
        "wasnt", "wasn't", "werent", "weren't", "failed", "fails", "fail", "failing",
        "unable", "lack", "lacks", "lacking", "denied", "refuted", "contradicts",
        "contradicted", "inconsistent", "unconfirmed", "unreproducible", "zero",
    }
)

_CONTRADICTION_PATTERNS = tuple(
    re.compile(pat, re.IGNORECASE)
    for pat in (
        r"\bcontradict(?:s|ed|ing|ion)?\b",
        r"\bdropped\s+sharply\b",
        r"\bfail(?:s|ed|ing)?\s+to\s+(?:replicate|reproduce|confirm)\b",
        r"\bunable\s+to\s+(?:replicate|reproduce|confirm)\b",
        r"\bnot\s+(?:consistent|replicated|reproduced|confirmed)\b",
        r"\brefut(?:e|es|ed|ing)\b",
        r"\binconsistent\s+with\b",
        r"\bdisconfirm(?:s|ed|ing)?\b",
        r"\bunconfirmed\b",
        r"\bunreproducible\b",
        r"\bdisagree(?:s|d)?\b",
        r"\bsignificantly\s+lower\b",
        r"\bno\s+significant\s+effect\b",
    )
)

_CONFIRM_PATTERNS = tuple(
    re.compile(pat, re.IGNORECASE)
    for pat in (
        r"\bconfirm(?:s|ed|ing)?\b",
        r"\breplicat(?:e|es|ed|ing)\b",
        r"\bconsistent\s+with\b",
        r"\bcorroborat(?:e|es|ed|ing)\b",
        r"\bmatches\s+prior\b",
        r"\breproduc(?:e|es|ed|ing)\b",
    )
)

_SUPERSEDE_PATTERNS = tuple(
    re.compile(pat, re.IGNORECASE)
    for pat in (
        r"\bsupersed(?:e|es|ed|ing)\b",
        r"\boutperform(?:s|ed|ing)?\b",
        r"\bnew\s+state[- ]of[- ]the[- ]art\b",
        r"\bimproves\s+upon\b",
        r"\bsurpass(?:es|ed|ing)?\b",
    )
)

_METRIC_ALIASES: dict[str, str] = {
    "sensitivity": "sensitivity",
    "sens": "sensitivity",
    "recall": "recall",
    "specificity": "specificity",
    "spec": "specificity",
    "accuracy": "accuracy",
    "acc": "accuracy",
    "precision": "precision",
    "ppv": "precision",
    "f1": "f1",
    "auc": "auc",
    "auroc": "auroc",
    "auprc": "auprc",
    "error": "error",
    "loss": "loss",
    "fpr": "fpr",
    "fnr": "fnr",
    "bleu": "bleu",
    "rouge": "rouge",
}
_LOWER_IS_BETTER_METRICS = frozenset({"error", "loss", "fpr", "fnr"})
_METRIC_NAMES = frozenset(_METRIC_ALIASES.values())

_BM25_STOPWORDS = frozenset(
    {
        "the", "and", "for", "with", "that", "this", "from", "into", "onto", "over",
        "under", "across", "our", "their", "your", "its", "was", "were", "are", "is",
        "be", "been", "being", "has", "have", "had", "do", "does", "did", "can",
        "could", "will", "would", "shall", "should", "may", "might", "must", "of",
        "in", "on", "at", "to", "by", "as", "an", "or", "if", "so", "but", "not",
        "no", "nor", "than", "then", "when", "while", "where", "which", "who",
        "whom", "whose", "what", "how", "all", "any", "both", "each", "few", "more",
        "most", "other", "some", "such", "only", "own", "same", "too", "very",
        "also", "just", "about", "after", "before", "between", "through", "during",
        "above", "below", "up", "down", "out", "off", "again", "further", "here",
        "there", "these", "those", "we", "they", "he", "she", "it", "us", "them",
    }
)

_DOMAIN_GENERIC_STOPWORDS = frozenset(
    {
        "model", "models", "achieved", "achieve", "achieves", "achieving", "study",
        "studies", "results", "result", "clinical", "method", "methods", "paper",
        "papers", "approach", "system", "systems", "proposed", "evaluation",
        "evaluated", "data", "dataset", "datasets", "using", "based", "showed",
        "shows", "found", "prior", "existing", "benchmark", "benchmarks",
        "performance", "remained", "reported", "report", "reports",
    }
)

_CLAIM_STOPWORDS = _BM25_STOPWORDS | _DOMAIN_GENERIC_STOPWORDS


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


def _extract_numeric_tokens(tokens: list[str]) -> list[str]:
    return [t for t in tokens if any(ch.isdigit() for ch in t)]


def _extract_polarity_tokens(tokens: list[str]) -> list[str]:
    return [t for t in tokens if t in _POLARITY_TOKENS]


def _window_passes_integrity_guards(q_tokens: list[str], window: list[str]) -> tuple[bool, float]:
    """Order-preserving fuzzy check that rejects fabricated numbers, dropped negations, and swapped subjects."""
    if _extract_numeric_tokens(q_tokens) != _extract_numeric_tokens(window):
        return False, 0.0
    if _extract_polarity_tokens(q_tokens) != _extract_polarity_tokens(window):
        return False, 0.0

    matcher = SequenceMatcher(None, q_tokens, window, autojunk=False)
    ratio = matcher.ratio()
    if ratio < 0.80:
        return False, ratio

    deleted_tokens: list[str] = []
    inserted_tokens: list[str] = []
    substantive_edits = 0

    for tag, i1, i2, j1, j2 in matcher.get_opcodes():
        if tag == "equal":
            continue
        q_chunk = q_tokens[i1:i2]
        w_chunk = window[j1:j2]
        deleted_tokens.extend(q_chunk)
        inserted_tokens.extend(w_chunk)

        if tag == "replace":
            q_joined = "".join(q_chunk)
            w_joined = "".join(w_chunk)
            # Allow PDF split/merged tokens ("autono mous" <-> "autonomous") or minor single-char OCR quirks
            if q_joined == w_joined:
                continue
            # Reject replacing single-letter identifiers/entities ("model a" <-> "model b") or unrelated words
            if len(q_joined) <= 2 or len(w_joined) <= 2:
                return False, 0.0
            char_sim = SequenceMatcher(None, q_joined, w_joined, autojunk=False).ratio()
            if char_sim < 0.75:
                return False, 0.0
            substantive_edits += max(len(q_chunk), len(w_chunk))
        else:
            # Pure delete/insert: disallow dropping/adding single-char identifiers or many words
            changed = q_chunk if tag == "delete" else w_chunk
            if any(len(tok) == 1 for tok in changed):
                return False, 0.0
            substantive_edits += len(changed)

    # Reject token transpositions (e.g. "Model A ... Model B" swapped to "Model B ... Model A")
    if set(deleted_tokens) & set(inserted_tokens):
        return False, 0.0

    # Keep total non-concatenation token edits strictly bounded
    max_edits = max(1, len(q_tokens) // 10)
    if substantive_edits > max_edits:
        return False, 0.0

    # Boost ratio when all diffs were pure PDF word-split concatenations ("autono mous" == "autonomous")
    if substantive_edits == 0 and "".join(q_tokens) == "".join(window):
        return True, 0.99
    return True, ratio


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
        norm_pages: list[tuple[int, str]] = [
            (int(page.get("page_number", 1)), normalize_quote_text(str(page.get("text", ""))))
            for page in page_list
        ]
        for pno, norm_page in norm_pages:
            if norm_quote in norm_page:
                return QuoteVerificationResult(
                    verified=True,
                    matched_page=pno,
                    similarity=1.0,
                    reason="exact_normalized_match",
                )

        # 2. Cross-page exact substring match — check consecutive page pairs to attribute true starting page!
        for idx in range(len(norm_pages) - 1):
            pno_start, text_a = norm_pages[idx]
            _pno_next, text_b = norm_pages[idx + 1]
            # Handle hyphenated word split across page boundary too
            pair_raw = f"{page_list[idx].get('text', '')}\n{page_list[idx + 1].get('text', '')}"
            if norm_quote in normalize_quote_text(pair_raw) or norm_quote in f"{text_a} {text_b}":
                return QuoteVerificationResult(
                    verified=True,
                    matched_page=pno_start,
                    similarity=1.0,
                    reason="cross_page_normalized_match",
                )

        # Multi-page (>2 pages) or full_text fallback with offset-based starting page attribution
        if norm_pages:
            offsets: list[tuple[int, int, int]] = []
            pieces: list[str] = []
            cursor = 0
            for pno, txt in norm_pages:
                if pieces:
                    pieces.append(" ")
                    cursor += 1
                start_off = cursor
                pieces.append(txt)
                cursor += len(txt)
                offsets.append((start_off, cursor, pno))
            joined_pages = "".join(pieces)
            pos = joined_pages.find(norm_quote)
            if pos >= 0:
                matched_pno = norm_pages[0][0]
                for start_off, end_off, pno in offsets:
                    if start_off <= pos < end_off:
                        matched_pno = pno
                        break
                return QuoteVerificationResult(
                    verified=True,
                    matched_page=matched_pno,
                    similarity=1.0,
                    reason="cross_page_normalized_match",
                )

        if full_text:
            combined = normalize_quote_text(full_text)
            if norm_quote in combined:
                return QuoteVerificationResult(
                    verified=True,
                    matched_page=norm_pages[0][0] if norm_pages else 1,
                    similarity=1.0,
                    reason="cross_page_normalized_match",
                )

        # 3. Order-preserving anchor-indexed sliding-window fallback (strictly guards numbers/negation/entity order)
        q_tokens = _QUOTE_TOKEN_RE.findall(norm_quote)
        if len(q_tokens) >= 4:
            best_sim = 0.0
            best_page: int | None = None
            q_len = len(q_tokens)
            win_lengths = sorted({max(1, q_len - 1), q_len, q_len + 1, q_len + 2})

            for pno, norm_page in norm_pages:
                p_tokens = _QUOTE_TOKEN_RE.findall(norm_page)
                if len(p_tokens) < max(4, q_len - 1):
                    continue

                # Build inverted position index O(P) and pre-filter candidate start offsets via rare anchor tokens
                pos_index: dict[str, list[int]] = {}
                for pos, tok in enumerate(p_tokens):
                    pos_index.setdefault(tok, []).append(pos)

                anchors = [
                    (len(pos_index[tok]), q_idx, tok)
                    for q_idx, tok in enumerate(q_tokens)
                    if tok in pos_index
                ]
                if not anchors:
                    continue
                anchors.sort(key=lambda item: item[0])

                candidate_starts: set[int] = set()
                for _freq, q_idx, tok in anchors[:3]:
                    for p_pos in pos_index[tok]:
                        base = p_pos - q_idx
                        for shift in (-1, 0, 1):
                            st = base + shift
                            if 0 <= st < len(p_tokens):
                                candidate_starts.add(st)

                found_exact = False
                for start in sorted(candidate_starts):
                    for wlen in win_lengths:
                        end = start + wlen
                        if end > len(p_tokens):
                            continue
                        ok, sim = _window_passes_integrity_guards(q_tokens, p_tokens[start:end])
                        if ok and sim > best_sim:
                            best_sim = sim
                            best_page = pno
                            if best_sim >= 0.99:
                                found_exact = True
                                break
                    if found_exact:
                        break
                if found_exact:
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
                # Always prefer deterministic QuoteVerifier page attribution over LLM-supplied page_number
                if res.matched_page is not None:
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


def _tokenize_words(text: str, *, filter_stopwords: bool = True) -> list[str]:
    tokens = [t for t in _WORD_RE.findall(text.lower()) if len(t) >= 2]
    if filter_stopwords:
        return [t for t in tokens if t not in _BM25_STOPWORDS]
    return tokens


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

    def __init__(self, *, k1: float = 1.5, b: float = 0.75, bm25_saturation: float = 2.5) -> None:
        self.k1 = k1
        self.b = b
        self.bm25_saturation = bm25_saturation

    def rank(
        self,
        query: str,
        docs: list[dict[str, Any]],
        *,
        text_key: str = "claim_text",
        top_k: int = 5,
        min_score: float = 0.12,
    ) -> list[dict[str, Any]]:
        if not docs or not query.strip():
            return []

        q_words = _tokenize_words(query, filter_stopwords=True)
        if not q_words:
            return []
        q_word_counts = Counter(q_words)
        q_trigrams = _char_trigrams(" ".join(q_words))

        doc_tokens = [
            _tokenize_words(str(d.get(text_key, "")) + " " + str(d.get("verbatim_quote", "")), filter_stopwords=True)
            for d in docs
        ]
        doc_trigrams = [_char_trigrams(" ".join(_tokenize_words(str(d.get(text_key, "")), filter_stopwords=True))) for d in docs]
        n_docs = len(docs)
        avgdl = sum(len(toks) for toks in doc_tokens) / max(1, n_docs)

        df: Counter[str] = Counter()
        for toks in doc_tokens:
            for term in set(toks):
                df[term] += 1

        idf = {term: math.log(1.0 + (n_docs - freq + 0.5) / (freq + 0.5)) for term, freq in df.items()}

        scored: list[tuple[float, dict[str, Any]]] = []
        q_unique = set(q_word_counts.keys())
        min_shared = 1 if len(q_unique) <= 2 else 2

        for idx, doc in enumerate(docs):
            toks = doc_tokens[idx]
            tf = Counter(toks)
            dl = len(toks)
            shared_terms = q_unique & set(tf.keys())
            if not shared_terms:
                continue

            bm25 = 0.0
            for q_term in shared_terms:
                term_idf = idf.get(q_term, 0.5)
                denom = tf[q_term] + self.k1 * (1.0 - self.b + self.b * (dl / max(1.0, avgdl)))
                bm25 += term_idf * ((tf[q_term] * (self.k1 + 1.0)) / max(1e-9, denom))

            # Absolute saturating normalization so single weak matches can never self-normalize to 1.0
            bm25_norm = bm25 / (bm25 + self.bm25_saturation) if bm25 > 0.0 else 0.0
            word_cos = _cosine_counter(q_word_counts, tf, idf=idf)
            tri_cos = _cosine_counter(q_trigrams, doc_trigrams[idx])
            hybrid = round(0.45 * bm25_norm + 0.35 * word_cos + 0.20 * tri_cos, 4)

            if hybrid >= min_score and (len(shared_terms) >= min_shared or word_cos >= 0.22):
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


def _extract_metric_percentages(text: str) -> tuple[dict[str, float], list[float]]:
    """Pair each percentage with its nearest metric keyword inside the same clause."""
    named: dict[str, float] = {}
    all_pcts: list[float] = []
    # Split on clause punctuation or coordinating conjunctions so adjacent metrics stay bound to their own value
    clauses = re.split(r"[,;()]|\b(?:and|while|whereas|versus|vs\.?)\b", text.lower())
    for clause in clauses:
        pct_matches = list(_PCT_RE.finditer(clause))
        if not pct_matches:
            continue
        for m in pct_matches:
            val = float(m.group(1))
            all_pcts.append(val)
            # Search tightly right after, then before within the same clause
            after_tokens = re.findall(r"[a-z0-9]+", clause[m.end() :])[:3]
            before_tokens = re.findall(r"[a-z0-9]+", clause[: m.start()])[-4:]
            bound_metric: str | None = None
            for tok in after_tokens:
                if tok in _METRIC_ALIASES:
                    bound_metric = _METRIC_ALIASES[tok]
                    break
            if bound_metric is None:
                for tok in reversed(before_tokens):
                    if tok in _METRIC_ALIASES:
                        bound_metric = _METRIC_ALIASES[tok]
                        break
            if bound_metric is not None and bound_metric not in named:
                named[bound_metric] = val
    return named, all_pcts


def detect_claim_relation(
    new_claim_text: str,
    existing_claim_text: str,
    *,
    context_text: str = "",
) -> tuple[str | None, float, str]:
    """Deterministic cross-paper claim comparator (metric-aligned delta + word-boundary cues)."""
    new_l = (new_claim_text + " " + context_text).lower()

    new_toks = {
        t
        for t in _tokenize_words(new_claim_text, filter_stopwords=False)
        if t not in _CLAIM_STOPWORDS and not t.endswith("%") and not t[0].isdigit()
    }
    old_toks = {
        t
        for t in _tokenize_words(existing_claim_text, filter_stopwords=False)
        if t not in _CLAIM_STOPWORDS and not t.endswith("%") and not t[0].isdigit()
    }
    shared = new_toks & old_toks
    shared_non_metric = shared - _METRIC_NAMES
    overlap_coeff = len(shared) / max(1, min(len(new_toks), len(old_toks)))
    # Require at least 1 shared non-metric domain term (e.g. "triage") so unrelated papers never collide on "accuracy" alone
    topic_aligned = bool(shared_non_metric) and (len(shared) >= 2 or overlap_coeff >= 0.25)

    has_contra_cue = any(pat.search(new_l) for pat in _CONTRADICTION_PATTERNS)
    has_confirm_cue = (not has_contra_cue) and any(pat.search(new_l) for pat in _CONFIRM_PATTERNS)
    has_supersede_cue = (not has_contra_cue) and any(pat.search(new_l) for pat in _SUPERSEDE_PATTERNS)

    new_named, new_pcts = _extract_metric_percentages(new_claim_text)
    old_named, old_pcts = _extract_metric_percentages(existing_claim_text)

    # Align percentages strictly by metric name when named metrics exist
    metric_pairs: list[tuple[str | None, float, float]] = []
    common_metrics = sorted(set(new_named.keys()) & set(old_named.keys()))
    if common_metrics:
        for metric_name in common_metrics:
            metric_pairs.append((metric_name, new_named[metric_name], old_named[metric_name]))
    elif not new_named and not old_named and len(new_pcts) == 1 and len(old_pcts) == 1:
        metric_pairs.append((None, new_pcts[0], old_pcts[0]))

    if metric_pairs and topic_aligned:
        # Inspect the largest absolute delta among matched metrics
        metric_name, n_val, o_val = max(metric_pairs, key=lambda item: abs(item[1] - item[2]))
        delta = abs(n_val - o_val)
        improved = (n_val < o_val) if (metric_name in _LOWER_IS_BETTER_METRICS) else (n_val > o_val)
        metric_label = f"{metric_name} " if metric_name else ""

        # Check SUPERSEDES before CONTRADICTS when supersede language accompanies an improved metric!
        if has_supersede_cue and improved and delta >= 2.0:
            conf = min(0.92, round(0.78 + min(delta / 100.0, 0.14), 2))
            return (
                "SUPERSEDES",
                conf,
                f"Superseding {metric_label}improvement detected ({n_val:.1f}% vs {o_val:.1f}%, +{delta:.1f}pp).",
            )

        if delta >= 10.0 or (has_contra_cue and delta >= 5.0):
            conf = min(0.95, round(0.75 + min(delta / 100.0, 0.16) + (0.04 if has_contra_cue else 0.0), 2))
            return (
                "CONTRADICTS",
                conf,
                f"Quantitative {metric_label}divergence detected ({n_val:.1f}% vs {o_val:.1f}%, delta={delta:.1f}pp).",
            )

        if (not has_contra_cue) and delta <= 3.0 and (has_confirm_cue or overlap_coeff >= 0.35):
            return (
                "CONFIRMS",
                0.82,
                f"Quantitative {metric_label}replication consistent within {delta:.1f}pp ({n_val:.1f}% vs {o_val:.1f}%).",
            )

    if has_contra_cue and topic_aligned:
        return (
            "CONTRADICTS",
            0.84,
            "Explicit contradiction or replication-failure language against existing verified claim.",
        )
    if has_supersede_cue and bool(shared_non_metric) and (len(shared) >= 2 or overlap_coeff >= 0.30):
        return (
            "SUPERSEDES",
            0.78,
            "New claim reports improved/superseding result on overlapping benchmark.",
        )
    if has_confirm_cue and bool(shared_non_metric) and (len(shared) >= 2 or overlap_coeff >= 0.35):
        return (
            "CONFIRMS",
            0.78,
            "New claim corroborates existing verified vault finding.",
        )

    return None, 0.0, ""
