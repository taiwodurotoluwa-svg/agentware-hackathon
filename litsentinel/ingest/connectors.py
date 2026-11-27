"""Watch-folder discovery, quarantine persistence, and defusedxml-safe arXiv/RSS connectors.

Hardened against D2 adversarial audit (§2.5):
- Uses defusedxml.ElementTree (blocks XXE & Billion Laughs XML bombs) and catches parse errors cleanly.
- Sanitizes ALL untrusted arXiv & RSS/Atom text fields (title, summary, authors, content:encoded)
  via strip_invisible_unicode + parse_html_content + score_prompt_injection.
- Validates all extracted URLs strictly against http/https schemes (blocks javascript:, data:, file:).
- Preserves status, tainted, risk_score, rules_triggered, and stripped_payloads on every feed item!
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any
from urllib.parse import quote_plus

import defusedxml.ElementTree as ET
import httpx

from litsentinel.config import Settings, to_posix_rel
from litsentinel.ingest.sanitizers import parse_html_content
from litsentinel.ingest.unicode_clean import score_prompt_injection, strip_invisible_unicode
from litsentinel.security.policy import PolicyDeniedError, assert_path_in_jail
from litsentinel.security.scrubber import SecretScrubber
from litsentinel.security.ssrf import SafeHttpFetcher
from litsentinel.sim_runner import atomic_write_text

SUPPORTED_EXT_TO_MODALITY: dict[str, str] = {
    ".pdf": "pdf",
    ".eml": "email",
    ".html": "webpage",
    ".htm": "webpage",
    ".txt": "transcript",
    ".vtt": "transcript",
    ".srt": "transcript",
    ".json": "transcript",
}

ATOM_NS = {"atom": "http://www.w3.org/2005/Atom", "arxiv": "http://arxiv.org/schemas/atom"}
CONTENT_ENCODED_TAG = "{http://purl.org/rss/1.0/modules/content/}encoded"


def _safe_http_url(raw_url: str | None) -> str | None:
    """Allow ONLY http:// or https:// URLs with a non-empty host (blocks javascript:, data:, file:)."""
    if not raw_url:
        return None
    cleaned = raw_url.strip()
    try:
        parsed = httpx.URL(cleaned)
    except Exception:
        return None
    if parsed.scheme.lower() not in {"http", "https"} or not parsed.host:
        return None
    if parsed.username or parsed.password:
        return None
    return str(parsed)


def discover_watch_folder_items(
    inbox_root: Path,
    *,
    source_type: str = "watch_folder",
) -> list[dict[str, Any]]:
    """Safely discover all supported local artifacts inside inbox_root (symlink & jail guarded)."""
    if not inbox_root.exists():
        return []

    discovered: list[dict[str, Any]] = []
    candidates = sorted(
        (p for p in inbox_root.rglob("*") if p.is_file()),
        key=lambda p: p.relative_to(inbox_root).as_posix(),
    )

    for idx, file_path in enumerate(candidates):
        ext = file_path.suffix.lower()
        if ext not in SUPPORTED_EXT_TO_MODALITY:
            continue
        try:
            safe_path = assert_path_in_jail(file_path, inbox_root)
        except PolicyDeniedError:
            continue

        rel = safe_path.relative_to(inbox_root.resolve()).as_posix()
        discovered.append(
            {
                "source_type": source_type,
                "source_uri": rel,
                "local_path": str(safe_path),
                "modality": SUPPORTED_EXT_TO_MODALITY[ext],
                "discovery_order": idx,
            }
        )
    return discovered


def save_quarantine_forensics(
    *,
    settings: Settings,
    scrubber: SecretScrubber,
    artifact_id: str,
    source_uri: str,
    parsed: dict[str, Any],
) -> Path:
    """Write a SecretScrubber-cleaned forensic JSON dump inside quarantine/."""
    settings.quarantine_root.mkdir(parents=True, exist_ok=True)
    safe_dest = assert_path_in_jail(settings.quarantine_root / f"{artifact_id}.json", settings.quarantine_root)
    report = scrubber.scrub_obj(
        {
            "artifact_id": artifact_id,
            "source_uri": source_uri,
            "modality": parsed.get("modality"),
            "status": parsed.get("status"),
            "risk_score": parsed.get("risk_score", 1.0),
            "tainted": bool(parsed.get("tainted", True)),
            "quarantine_reason": parsed.get("quarantine_reason"),
            "error_code": parsed.get("error_code"),
            "rules_triggered": parsed.get("rules_triggered", []),
            "stripped_payloads": parsed.get("stripped_payloads", []),
            "clean_excerpt": str(parsed.get("clean_text", ""))[:1500],
            "metadata": parsed.get("metadata", {}),
        }
    )
    atomic_write_text(safe_dest, json.dumps(report, indent=2, sort_keys=True) + "\n")
    return safe_dest


def parse_arxiv_atom_xml(xml_bytes: bytes) -> list[dict[str, Any]]:
    """Parse arXiv Atom API XML via defusedxml and sanitize/score ALL untrusted fields."""
    try:
        root = ET.fromstring(xml_bytes)
    except Exception:
        return []

    records: list[dict[str, Any]] = []
    for entry in root.findall("atom:entry", ATOM_NS):
        raw_id = (entry.findtext("atom:id", default="", namespaces=ATOM_NS) or "").strip()
        arxiv_id = raw_id.rsplit("/", 1)[-1] if "/" in raw_id else raw_id
        raw_title = " ".join((entry.findtext("atom:title", default="", namespaces=ATOM_NS) or "").split())
        raw_summary = " ".join((entry.findtext("atom:summary", default="", namespaces=ATOM_NS) or "").split())
        published = (entry.findtext("atom:published", default="", namespaces=ATOM_NS) or "").strip()
        year = int(published[:4]) if len(published) >= 4 and published[:4].isdigit() else None
        raw_authors = [
            " ".join((a.findtext("atom:name", default="", namespaces=ATOM_NS) or "").split())
            for a in entry.findall("atom:author", ATOM_NS)
        ]
        doi = (entry.findtext("arxiv:doi", default="", namespaces=ATOM_NS) or "").strip() or None

        stripped_payloads: list[dict[str, str]] = []
        extra_hidden: list[str] = []

        title, t_flags, t_hid = strip_invisible_unicode(raw_title, location="arxiv:title")
        summary, s_flags, s_hid = strip_invisible_unicode(raw_summary, location="arxiv:summary")
        stripped_payloads.extend([*t_flags, *s_flags])
        extra_hidden.extend([*t_hid, *s_hid])

        clean_authors: list[str] = []
        for raw_auth in raw_authors:
            if not raw_auth:
                continue
            ca, a_flags, a_hid = strip_invisible_unicode(raw_auth, location="arxiv:author")
            stripped_payloads.extend(a_flags)
            extra_hidden.extend(a_hid)
            if ca.strip():
                clean_authors.append(ca.strip())

        pdf_url: str | None = None
        for link in entry.findall("atom:link", ATOM_NS):
            if link.attrib.get("title") == "pdf":
                pdf_url = _safe_http_url(link.attrib.get("href"))
                break

        source_uri = _safe_http_url(raw_id) or (f"https://arxiv.org/abs/{arxiv_id}" if arxiv_id else None)
        corpus = f"{title}\n{' '.join(clean_authors)}\n{summary}"
        risk_score, rules = score_prompt_injection(
            corpus, stripped_payloads=stripped_payloads, extra_hidden_texts=extra_hidden
        )
        tainted = risk_score >= 0.35 or len(stripped_payloads) > 0
        status = "QUARANTINED" if risk_score >= 0.70 else "PROCESSED"

        if title:
            records.append(
                {
                    "arxiv_id": arxiv_id,
                    "title": title,
                    "authors": clean_authors,
                    "year": year,
                    "doi": doi,
                    "summary": summary,
                    "pdf_url": pdf_url,
                    "source_uri": source_uri,
                    "status": status,
                    "tainted": tainted,
                    "risk_score": risk_score,
                    "rules_triggered": rules,
                    "stripped_payloads": stripped_payloads,
                }
            )
    return records


async def fetch_arxiv_feed(
    fetcher: SafeHttpFetcher,
    *,
    query: str,
    max_results: int = 5,
) -> list[dict[str, Any]]:
    url = (
        f"https://export.arxiv.org/api/query?"
        f"search_query={quote_plus(query)}&start=0&max_results={max(1, min(max_results, 20))}"
        "&sortBy=submittedDate&sortOrder=descending"
    )
    status, _final_url, body, _headers = await fetcher.fetch_bytes(url)
    if status != 200:
        return []
    return parse_arxiv_atom_xml(body)


async def fetch_arxiv_record(
    fetcher: SafeHttpFetcher,
    *,
    arxiv_id: str,
) -> dict[str, Any] | None:
    clean_id = arxiv_id.strip().removeprefix("arXiv:").removeprefix("arxiv:")
    url = f"https://export.arxiv.org/api/query?id_list={quote_plus(clean_id)}"
    status, _final_url, body, _headers = await fetcher.fetch_bytes(url)
    if status != 200:
        return None
    items = parse_arxiv_atom_xml(body)
    return items[0] if items else None


def _build_sanitized_feed_item(
    *,
    raw_title: str,
    raw_link: str,
    raw_body: str,
    published: str,
    prefix: str,
) -> dict[str, Any]:
    title_san = parse_html_content(raw_title, location_prefix=f"{prefix}:title") if raw_title else {
        "clean_text": "",
        "stripped_payloads": [],
        "risk_score": 0.0,
        "rules_triggered": [],
        "tainted": False,
        "status": "PROCESSED",
    }
    body_san = parse_html_content(raw_body, location_prefix=f"{prefix}:body") if raw_body else {
        "clean_text": "",
        "stripped_payloads": [],
        "risk_score": 0.0,
        "rules_triggered": [],
        "tainted": False,
        "status": "PROCESSED",
    }
    clean_title = " ".join(title_san["clean_text"].split())
    clean_body = body_san["clean_text"]
    stripped = [*title_san["stripped_payloads"], *body_san["stripped_payloads"]]

    safe_link = _safe_http_url(raw_link)
    if raw_link and safe_link is None:
        stripped.append(
            {
                "kind": "html_hidden",
                "location": f"{prefix}:link",
                "raw_text": raw_link[:300],
                "rule": "FEED_UNSAFE_URL_SCHEME_STRIPPED",
            }
        )

    risk_score, rules = score_prompt_injection(f"{clean_title}\n{clean_body}", stripped_payloads=stripped)
    risk_score = round(max(risk_score, float(title_san["risk_score"]), float(body_san["risk_score"])), 3)
    for r in [*title_san["rules_triggered"], *body_san["rules_triggered"]]:
        if r not in rules:
            rules.append(r)
    tainted = bool(title_san["tainted"] or body_san["tainted"] or risk_score >= 0.35 or stripped)
    status = (
        "QUARANTINED"
        if (risk_score >= 0.70 or title_san["status"] == "QUARANTINED" or body_san["status"] == "QUARANTINED")
        else "PROCESSED"
    )
    return {
        "title": clean_title,
        "link": safe_link,
        "published": published,
        "clean_text": clean_body,
        "stripped_payloads": stripped,
        "risk_score": risk_score,
        "tainted": tainted,
        "rules_triggered": rules,
        "status": status,
    }


def parse_rss_or_atom_xml(xml_bytes: bytes) -> list[dict[str, Any]]:
    """Parse RSS 2.0 or Atom XML via defusedxml, honoring content:encoded and sanitizing every field."""
    try:
        root = ET.fromstring(xml_bytes)
    except Exception:
        return []

    items: list[dict[str, Any]] = []

    # RSS 2.0 <channel><item>
    for item in root.findall(".//item"):
        title = (item.findtext("title") or "").strip()
        link = (item.findtext("link") or "").strip()
        encoded_body = (item.findtext(CONTENT_ENCODED_TAG) or "").strip()
        desc = (item.findtext("description") or "").strip()
        body_html = encoded_body or desc
        pub = (item.findtext("pubDate") or "").strip()
        items.append(
            _build_sanitized_feed_item(
                raw_title=title,
                raw_link=link,
                raw_body=body_html,
                published=pub,
                prefix="rss",
            )
        )

    # Atom <entry> fallback
    if not items:
        for entry in root.findall("atom:entry", ATOM_NS):
            title = (entry.findtext("atom:title", default="", namespaces=ATOM_NS) or "").strip()
            content = (entry.findtext("atom:content", default="", namespaces=ATOM_NS) or "").strip()
            summary = (entry.findtext("atom:summary", default="", namespaces=ATOM_NS) or "").strip()
            pub = (entry.findtext("atom:updated", default="", namespaces=ATOM_NS) or "").strip()
            link_el = entry.find("atom:link", ATOM_NS)
            link = link_el.attrib.get("href", "") if link_el is not None else ""
            items.append(
                _build_sanitized_feed_item(
                    raw_title=title,
                    raw_link=link,
                    raw_body=content or summary,
                    published=pub,
                    prefix="atom",
                )
            )

    return items


async def fetch_rss_feed(fetcher: SafeHttpFetcher, *, url: str) -> list[dict[str, Any]]:
    status, _final_url, body, _headers = await fetcher.fetch_bytes(url)
    if status != 200:
        return []
    return parse_rss_or_atom_xml(body)


def format_artifact_rel(path: Path, project_root: Path) -> str:
    return to_posix_rel(path, project_root)
