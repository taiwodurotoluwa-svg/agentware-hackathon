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
# Preserve comparison operators (<=, >=, !=, <, >, ≤, ≥, ≠, =) and signed numbers (-5.2%, +5.2%) as first-class tokens!
_QUOTE_TOKEN_RE = re.compile(
    r"(?:<=|>=|!=|[<>≤≥≠=])|(?<![a-z0-9])[+-]\d+(?:\.\d+)?%?|[a-z0-9]+(?:['’][a-z]+|\.[0-9]+)?%?"
)
_PCT_RE = re.compile(r"(\d+(?:\.\d+)?)\s*%")
_DECIMAL_METRIC_RE = re.compile(r"(?<![0-9.])(0\.\d{2,4}|1\.0{1,4})(?![0-9.%])")
_FROM_TO_PCT_RE = re.compile(r"\bfrom\s+(\d+(?:\.\d+)?)\s*%\s+to\s+(\d+(?:\.\d+)?)\s*%")
_FROM_TO_DEC_RE = re.compile(r"\bfrom\s+(0\.\d{2,4}|1\.0{1,4})\s+to\s+(0\.\d{2,4}|1\.0{1,4})\b")

_OPERATOR_NORM_MAP: dict[str, str] = {
    "<=": "≤",
    ">=": "≥",
    "!=": "≠",
    "<": "<",
    ">": ">",
    "≤": "≤",
    "≥": "≥",
    "≠": "≠",
    "=": "=",
}

_POLARITY_TOKENS = frozenset(
    {
        "not", "no", "non", "never", "none", "neither", "nor", "nothing", "nowhere",
        "without", "cannot", "cant", "can't", "dont", "don't", "doesnt", "doesn't",
        "didnt", "didn't", "wont", "won't", "isnt", "isn't", "arent", "aren't",
        "wasnt", "wasn't", "werent", "weren't", "failed", "fails", "fail", "failing",
        "unable", "lack", "lacks", "lacking", "absent", "absence", "denied", "refuted",
        "contradicts", "contradicted", "inconsistent", "unconfirmed", "unreproducible",
        "irreproducible", "reproducible", "insignificant", "significant", "ineffective",
        "effective", "uncorrelated", "correlated", "decreased", "decrease", "decreases",
        "increased", "increase", "increases", "negative", "positive", "lower", "higher",
        "less", "more", "worse", "better", "inferior", "superior", "unsafe", "safe",
        "invalid", "valid", "false", "true", "zero", "incorrect", "correct",
        "unlikely", "likely", "reduced", "improved", "impaired",
    }
)
_NEGATION_PREFIXES = ("non", "un", "in", "im", "ir", "dis", "de")
_HYPHEN_NEG_PREFIX_RE = re.compile(r"(?:^|[^a-z0-9])(?:non|un|in|im|ir|il|dis|anti)-$")
_NEGATION_POLARITY_TOKENS = frozenset(
    {
        "not", "no", "non", "never", "none", "neither", "nor", "nothing", "nowhere",
        "without", "cannot", "cant", "can't", "dont", "don't", "doesnt", "doesn't",
        "didnt", "didn't", "wont", "won't", "isnt", "isn't", "arent", "aren't",
        "wasnt", "wasn't", "werent", "weren't", "failed", "fails", "fail", "failing",
        "unable", "lack", "lacks", "lacking", "absent", "absence", "denied", "refuted",
        "contradicts", "contradicted", "inconsistent", "unconfirmed", "unreproducible",
        "irreproducible", "insignificant", "ineffective", "uncorrelated", "unsafe",
        "invalid", "false", "zero", "incorrect", "unlikely",
    }
)

_CONTRADICTION_PATTERNS = tuple(
    re.compile(pat, re.IGNORECASE)
    for pat in (
        r"\bcontradict(?:s|ed|ing|ion)?\b",
        r"\bdropped\s+(?:sharply|from)\b",
        r"\bfell\s+(?:sharply|from)\b",
        r"\bdeclined\s+(?:sharply|from)\b",
        r"\bfail(?:s|ed|ing)?\s+to\s+(?:replicate|reproduce|confirm)\b",
        r"\bunable\s+to\s+(?:replicate|reproduce|confirm)\b",
        r"\bnot\s+(?:consistent|replicated|reproduced|confirmed)\b",
        r"\brefut(?:e|es|ed|ing)\b",
        r"\binconsistent\s+with\b",
        r"\bdisconfirm(?:s|ed|ing)?\b",
        r"\bunconfirmed\b",
        r"\bunreproducible\b",
        r"\birreproducible\b",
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
_BASELINE_CUES = frozenset({"prior", "previous", "baseline", "existing", "reported", "original", "from", "old"})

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
        "performance", "remained", "reported", "report", "reports", "reaching",
    }
)

_CLAIM_STOPWORDS = _BM25_STOPWORDS | _DOMAIN_GENERIC_STOPWORDS


def normalize_quote_text(text: str) -> str:
    """Normalize soft/Unicode hyphens, minus signs, line-wrap hyphens, smart quotes, and whitespace."""
    if not text:
        return ""
    norm = unicodedata.normalize("NFKC", text)
    # Strip invisible soft hyphens; normalize Unicode hyphens/dashes/minus signs before line-wrap rejoin
    norm = norm.replace("\u00ad", "")
    for ch in ("\u2010", "\u2011", "\u2013", "\u2014", "\u2212"):
        norm = norm.replace(ch, "-")
    # Rejoin hyphenated line breaks ("auto-\nnomous" -> "autonomous")
    norm = re.sub(r"-\s*\r?\n\s*", "", norm)
    norm = norm.replace("\u201c", '"').replace("\u201d", '"').replace("\u2018", "'").replace("\u2019", "'")
    norm = re.sub(r"\s+", " ", norm).strip().lower()
    return norm


def _extract_numeric_tokens(tokens: list[str]) -> list[str]:
    return [t for t in tokens if any(ch.isdigit() for ch in t)]


def _extract_operator_tokens(tokens: list[str]) -> list[str]:
    return [_OPERATOR_NORM_MAP[t] for t in tokens if t in _OPERATOR_NORM_MAP]


def _extract_polarity_tokens(tokens: list[str]) -> list[str]:
    return [t for t in tokens if t in _POLARITY_TOKENS]


def _levenshtein_distance(a: str, b: str) -> int:
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        curr = [i]
        for j, cb in enumerate(b, 1):
            curr.append(min(prev[j] + 1, curr[j - 1] + 1, prev[j - 1] + (0 if ca == cb else 1)))
        prev = curr
    return prev[-1]


def _is_morphological_negation_pair(a: str, b: str) -> bool:
    for pfx in _NEGATION_PREFIXES:
        if (a == pfx + b) or (b == pfx + a):
            return True
    return False


def _window_passes_integrity_guards(q_tokens: list[str], window: list[str]) -> tuple[bool, float]:
    """Strict order-preserving fuzzy check allowing PDF spacing/ligature splits & 1-char middle OCR typos,
    while rejecting fabricated numbers, sign flips, inequality flips, dropped negations, antonyms & entity swaps."""
    if _extract_numeric_tokens(q_tokens) != _extract_numeric_tokens(window):
        return False, 0.0
    if _extract_operator_tokens(q_tokens) != _extract_operator_tokens(window):
        return False, 0.0
    if _extract_polarity_tokens(q_tokens) != _extract_polarity_tokens(window):
        return False, 0.0

    # Exact character concatenation after numeric/operator/polarity checks catches multi-word PDF splits ("hos pital co horts")
    if "".join(q_tokens) == "".join(window):
        return True, 0.99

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
            # 1. Pure PDF word-split/merge ("autono mous" <-> "autonomous", "fi ndings" <-> "findings")
            if q_joined == w_joined:
                continue
            # 2. Tight single-char OCR typo only (blocks antonyms, prefix edits, and suffix-variant entities like ResNetA vs ResNetB!)
            if len(q_chunk) != 1 or len(w_chunk) != 1:
                return False, 0.0
            q_word, w_word = q_chunk[0], w_chunk[0]
            if len(q_word) < 5 or len(w_word) < 5:
                return False, 0.0
            if _is_morphological_negation_pair(q_word, w_word):
                return False, 0.0
            # Reject entities differing solely on trailing identifier char ("resneta" vs "resnetb")
            if q_word[:-1] == w_word[:-1]:
                return False, 0.0
            if _levenshtein_distance(q_word, w_word) > 1:
                return False, 0.0
            substantive_edits += 1
        else:
            changed = q_chunk if tag == "delete" else w_chunk
            if any(len(tok) == 1 or tok in _POLARITY_TOKENS or tok in _OPERATOR_NORM_MAP for tok in changed):
                return False, 0.0
            substantive_edits += len(changed)

    # Reject token transpositions (e.g. "Model A ... Model B" swapped to "Model B ... Model A")
    if set(deleted_tokens) & set(inserted_tokens):
        return False, 0.0

    max_edits = max(1, len(q_tokens) // 10)
    if substantive_edits > max_edits:
        return False, 0.0

    if substantive_edits == 0 and "".join(q_tokens) == "".join(window):
        return True, 0.99
    return True, ratio


def _find_bounded_exact_match(haystack: str, needle: str) -> int:
    """Find an exact normalized substring respecting left/right token, sign, and negation-prefix boundaries (Major-4!)."""
    if not haystack or not needle:
        return -1
    start = 0
    n_len = len(needle)
    h_len = len(haystack)
    while True:
        pos = haystack.find(needle, start)
        if pos < 0:
            return -1
        left_ok = True
        if pos > 0:
            prev_ch = haystack[pos - 1]
            if needle[0].isalnum() and prev_ch.isalnum():
                left_ok = False
            elif needle[0].isdigit() and prev_ch in "+-<>≤≥≠=":
                left_ok = False
            elif prev_ch == "-" and _HYPHEN_NEG_PREFIX_RE.search(haystack[:pos]):
                left_ok = False
        right_ok = True
        end = pos + n_len
        if end < h_len:
            next_ch = haystack[end]
            if needle[-1].isalnum() and next_ch.isalnum():
                right_ok = False
            elif needle[-1].isdigit() and next_ch == "." and end + 1 < h_len and haystack[end + 1].isdigit():
                right_ok = False
        if left_ok and right_ok:
            return pos
        start = pos + 1


def _claim_text_consistent_with_quote(claim_text: str, verbatim_quote: str) -> tuple[bool, str]:
    """Ensure LLM-authored claim_text does not fabricate numbers, operators, polarity, or relation cues absent from verbatim_quote."""
    norm_claim = normalize_quote_text(claim_text)
    norm_quote = normalize_quote_text(verbatim_quote)
    if not norm_claim or norm_claim == norm_quote:
        return True, ""

    c_tokens = _QUOTE_TOKEN_RE.findall(norm_claim)
    q_tokens = _QUOTE_TOKEN_RE.findall(norm_quote)

    if set(_extract_numeric_tokens(c_tokens)) - set(_extract_numeric_tokens(q_tokens)):
        return False, "claim_text_introduces_unverified_numbers"
    if set(_extract_operator_tokens(c_tokens)) - set(_extract_operator_tokens(q_tokens)):
        return False, "claim_text_introduces_unverified_operators"

    c_pol = set(_extract_polarity_tokens(c_tokens))
    q_pol = set(_extract_polarity_tokens(q_tokens))
    if c_pol - q_pol:
        return False, "claim_text_introduces_unverified_polarity"
    if (q_pol & _NEGATION_POLARITY_TOKENS) - c_pol:
        return False, "claim_text_drops_source_negation"

    for pat_group, reason in (
        (_CONTRADICTION_PATTERNS, "claim_text_introduces_contradiction_cue"),
        (_SUPERSEDE_PATTERNS, "claim_text_introduces_supersede_cue"),
        (_CONFIRM_PATTERNS, "claim_text_introduces_confirm_cue"),
    ):
        if any(p.search(claim_text) for p in pat_group) and not any(p.search(verbatim_quote) for p in pat_group):
            return False, reason

    c_words = set(_tokenize_words(claim_text, filter_stopwords=True))
    q_words = set(_tokenize_words(verbatim_quote, filter_stopwords=True))
    if c_words:
        min_overlap = 1 if len(c_words) <= 2 else 2
        if len(c_words & q_words) < min_overlap:
            return False, "claim_text_unrelated_to_verbatim_quote"

    return True, ""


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
            if _find_bounded_exact_match(norm_page, norm_quote) >= 0:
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
            pair_raw = f"{page_list[idx].get('text', '')}\n{page_list[idx + 1].get('text', '')}"
            if (
                _find_bounded_exact_match(normalize_quote_text(pair_raw), norm_quote) >= 0
                or _find_bounded_exact_match(f"{text_a} {text_b}", norm_quote) >= 0
            ):
                return QuoteVerificationResult(
                    verified=True,
                    matched_page=pno_start,
                    similarity=1.0,
                    reason="cross_page_normalized_match",
                )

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
            pos = _find_bounded_exact_match(joined_pages, norm_quote)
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
            if _find_bounded_exact_match(combined, norm_quote) >= 0:
                return QuoteVerificationResult(
                    verified=True,
                    matched_page=norm_pages[0][0] if norm_pages else 1,
                    similarity=1.0,
                    reason="cross_page_normalized_match",
                )

        # 3. Order-preserving anchor-indexed sliding-window fallback (shift -2..+2, capped at 256 candidates)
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
                        for shift in (-2, -1, 0, 1, 2):
                            st = base + shift
                            if 0 <= st < len(p_tokens):
                                candidate_starts.add(st)
                                if len(candidate_starts) >= 256:
                                    break
                        if len(candidate_starts) >= 256:
                            break
                    if len(candidate_starts) >= 256:
                        break

                found_exact = False
                for start in sorted(candidate_starts):
                    # Guard against dropping a hyphenated negation prefix ("non-significant" -> "significant")
                    if start > 0 and p_tokens[start - 1] == "non":
                        continue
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
            claim_text = str(claim.get("claim_text") or "")
            res = self.verify_quote(quote, pages=pages, full_text=full_text)
            if res.verified:
                consistent, inconsistency_reason = _claim_text_consistent_with_quote(claim_text, quote)
                if not consistent:
                    rejected.append(
                        {
                            "claim_text": claim_text,
                            "verbatim_quote": quote[:200],
                            "rejection_reason": inconsistency_reason,
                        }
                    )
                    continue
                enriched = dict(claim)
                enriched["verified"] = True
                if res.matched_page is not None:
                    enriched["page_number"] = res.matched_page
                verified.append(enriched)
            else:
                rejected.append(
                    {
                        "claim_text": claim_text,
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


def _cosine_counter(
    a: Counter[str],
    b: Counter[str],
    idf: dict[str, float] | None = None,
    *,
    default_idf: float = 1.0,
) -> float:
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
        dot = sum((a[k] * idf.get(k, default_idf)) * (b[k] * idf.get(k, default_idf)) for k in common)
        na = math.sqrt(sum((v * idf.get(k, default_idf)) ** 2 for k, v in a.items()))
        nb = math.sqrt(sum((v * idf.get(k, default_idf)) ** 2 for k, v in b.items()))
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
        doc_trigrams = [
            _char_trigrams(" ".join(_tokenize_words(str(d.get(text_key, "")), filter_stopwords=True)))
            for d in docs
        ]
        n_docs = len(docs)
        avgdl = sum(len(toks) for toks in doc_tokens) / max(1, n_docs)

        df: Counter[str] = Counter()
        for toks in doc_tokens:
            for term in set(toks):
                df[term] += 1

        # Floor IDF at 1.0 and use consistent OOV IDF so N=1 small vaults never penalize matched terms! (Audit P1 #7)
        idf = {
            term: max(1.0, math.log(1.0 + (n_docs - freq + 0.5) / (freq + 0.5)))
            for term, freq in df.items()
        }
        oov_idf = max(1.0, math.log(1.0 + (n_docs + 0.5) / 0.5))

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
                term_idf = idf.get(q_term, oov_idf)
                denom = tf[q_term] + self.k1 * (1.0 - self.b + self.b * (dl / max(1.0, avgdl)))
                bm25 += term_idf * ((tf[q_term] * (self.k1 + 1.0)) / max(1e-9, denom))

            bm25_norm = bm25 / (bm25 + self.bm25_saturation) if bm25 > 0.0 else 0.0
            word_cos = _cosine_counter(q_word_counts, tf, idf=idf, default_idf=oov_idf)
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


def _find_nearest_metric(clause: str, start: int, end: int) -> str | None:
    after_tokens = re.findall(r"[a-z0-9]+", clause[end:])[:3]
    before_tokens = re.findall(r"[a-z0-9]+", clause[:start])[-5:]
    for tok in after_tokens:
        if tok in _METRIC_ALIASES:
            return _METRIC_ALIASES[tok]
    for tok in reversed(before_tokens):
        if tok in _METRIC_ALIASES:
            return _METRIC_ALIASES[tok]
    return None


def _extract_metric_percentages(text: str) -> tuple[dict[str, float], list[float]]:
    """Pair percentages and [0,1] decimal metrics with their nearest metric keyword per clause.

    Explicitly handles baseline-first phrasing ('dropped from X% to Y%', 'outperforms prior (X%), reaching Y%')
    so the NEW result Y% is bound rather than the quoted baseline X%! (Audit P0 #2)
    """
    named_new: dict[str, float] = {}
    named_baseline: dict[str, float] = {}
    all_vals: list[float] = []

    clauses = re.split(r"[,;()]|\b(?:and|while|whereas|versus|vs\.?)\b", text.lower())
    for clause in clauses:
        # 1. Explicit "from X% to Y%" or "from 0.X to 0.Y" transitions -> ALWAYS bind destination Y!
        consumed_spans: list[tuple[int, int]] = []
        for pat, scale in ((_FROM_TO_PCT_RE, 1.0), (_FROM_TO_DEC_RE, 100.0)):
            for m in pat.finditer(clause):
                dest_val = round(float(m.group(2)) * scale, 2)
                all_vals.append(dest_val)
                consumed_spans.append((m.start(), m.end()))
                metric = _find_nearest_metric(clause, m.start(), m.end())
                if metric is not None:
                    named_new[metric] = dest_val

        def _in_consumed(pos: int) -> bool:
            return any(a <= pos < b for a, b in consumed_spans)

        # 2. Individual percentages & [0,1] decimal metrics (prefer non-baseline & LAST occurrence!)
        matches: list[tuple[int, int, float, bool]] = []
        for m in _PCT_RE.finditer(clause):
            if not _in_consumed(m.start()):
                matches.append((m.start(), m.end(), float(m.group(1)), False))
        for m in _DECIMAL_METRIC_RE.finditer(clause):
            if not _in_consumed(m.start()):
                matches.append((m.start(), m.end(), round(float(m.group(1)) * 100.0, 2), True))
        matches.sort(key=lambda item: item[0])

        for st, en, val, is_decimal in matches:
            metric = _find_nearest_metric(clause, st, en)
            # Only accept bare [0,1] decimals when explicitly bound to a known metric (e.g. 0.94 AUROC / 0.88 F1)
            if is_decimal and metric is None:
                continue
            all_vals.append(val)
            if metric is None:
                continue
            before_words = set(re.findall(r"[a-z]+", clause[:st])[-5:])
            is_baseline_ctx = bool(before_words & _BASELINE_CUES) or ("replicate" in before_words)
            if is_baseline_ctx:
                named_baseline[metric] = val
            else:
                # Overwrite with later non-baseline value ("reaching 94.0% sensitivity")
                named_new[metric] = val

    merged = dict(named_baseline)
    merged.update(named_new)
    return merged, all_vals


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
    topic_aligned = bool(shared_non_metric) and (len(shared) >= 2 or overlap_coeff >= 0.25)

    has_contra_cue = any(pat.search(new_l) for pat in _CONTRADICTION_PATTERNS)
    has_supersede_cue = (not has_contra_cue) and any(pat.search(new_l) for pat in _SUPERSEDE_PATTERNS)
    has_confirm_cue = (not has_contra_cue) and (not has_supersede_cue) and any(pat.search(new_l) for pat in _CONFIRM_PATTERNS)

    new_named, new_pcts = _extract_metric_percentages(new_claim_text)
    old_named, old_pcts = _extract_metric_percentages(existing_claim_text)

    metric_pairs: list[tuple[str | None, float, float]] = []
    common_metrics = sorted(set(new_named.keys()) & set(old_named.keys()))
    if common_metrics:
        for metric_name in common_metrics:
            metric_pairs.append((metric_name, new_named[metric_name], old_named[metric_name]))
    elif not new_named and not old_named and len(new_pcts) == 1 and len(old_pcts) == 1:
        metric_pairs.append((None, new_pcts[0], old_pcts[0]))

    if metric_pairs and topic_aligned:
        metric_name, n_val, o_val = max(metric_pairs, key=lambda item: abs(item[1] - item[2]))
        delta = abs(n_val - o_val)
        improved = (n_val < o_val) if (metric_name in _LOWER_IS_BETTER_METRICS) else (n_val > o_val)
        metric_label = f"{metric_name} " if metric_name else ""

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

        # Never classify supersede or contradiction language as CONFIRMS!
        if (not has_contra_cue) and (not has_supersede_cue) and delta <= 3.0 and (has_confirm_cue or overlap_coeff >= 0.35):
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
