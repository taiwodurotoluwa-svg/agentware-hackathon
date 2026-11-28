"""Watch-folder discovery, quarantine persistence, and defusedxml-safe arXiv/RSS connectors.

Pass-2 hardened (1F, 2H, 3.4):
- Imports `atomic_write_text` from leaf module `litsentinel.fs` (zero circular import with runners!).
- Catches `defusedxml.DefusedXmlException` explicitly and emits a QUARANTINED forensic threat record
  (`ERR_HOSTILE_XML_DEFUSED`) instead of silently erasing XXE/Billion-Laughs attacks as `[]`!
- Plain-text RSS `<title>` preserves scientific inequalities (`p < 0.05 and n > 100`); only invokes
  HTML parser on titles containing actual HTML tags (`</?[A-Za-z]`).
- Atom `<link>` prefers `rel="alternate"` (never grabs `rel="self"` when alternate exists!).
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any
from urllib.parse import quote_plus

import defusedxml.ElementTree as ET
from defusedxml import DefusedXmlException
import httpx

from litsentinel.config import Settings, to_posix_rel
from litsentinel.fs import atomic_write_text
from litsentinel.ingest.sanitizers import parse_html_content
from litsentinel.ingest.unicode_clean import score_prompt_injection, strip_invisible_unicode
from litsentinel.security.policy import PolicyDeniedError, assert_path_in_jail
from litsentinel.security.scrubber import SecretScrubber
from litsentinel.security.ssrf import SafeHttpFetcher

SUPPORTED_EXT_TO_MODALITY: dict[str, str] = {
    ".pdf": "pdf",
    ".eml": "email",
    ".html": "webpage",
    ".htm": "webpage",
    ".txt": "transcript",
    ".md": "transcript",
    ".vtt": "transcript",
    ".srt": "transcript",
    ".json": "transcript",
    ".csv": "transcript",
}

ATOM_NS = {"atom": "http://www.w3.org/2005/Atom", "arxiv": "http://arxiv.org/schemas/atom"}
CONTENT_ENCODED_TAG = "{http://purl.org/rss/1.0/modules/content/}encoded"
_HTML_TAG_LOOKALIKE_RE = re.compile(r"</?[A-Za-z][^>\n]*>")


def _safe_http_url(raw_url: str | None) -> str | None:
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


def resolve_trap_pack_dir(root: Path) -> Path:
    """Prefer nested `agentware-trap-pack/traps` or `traps` so EXPECTED.md/README.md/manifest.json are never queued."""
    resolved = root.resolve()
    for candidate in (
        resolved / "agentware-trap-pack" / "traps",
        resolved / "traps",
    ):
        if candidate.is_dir() and discover_watch_folder_items(candidate, source_type="trap_pack"):
            return candidate
    return resolved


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
    clean_full_scrubbed = scrubber.scrub_text(str(parsed.get("clean_text", "")))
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
            "clean_excerpt": clean_full_scrubbed[:1500],
            "metadata": parsed.get("metadata", {}),
        }
    )
    atomic_write_text(safe_dest, json.dumps(report, indent=2, sort_keys=True) + "\n")
    return safe_dest


def _hostile_xml_record(prefix: str, exc: DefusedXmlException) -> dict[str, Any]:
    """Emit explicit quarantined forensic record when defusedxml intercepts XXE/XML bomb (1F!)."""
    return {
        "arxiv_id": "",
        "title": f"[{prefix.upper()} XML SECURITY ATTACK BLOCKED]",
        "authors": [],
        "year": None,
        "doi": None,
        "summary": "",
        "pdf_url": None,
        "link": None,
        "published": "",
        "clean_text": "",
        "source_uri": None,
        "status": "QUARANTINED",
        "tainted": True,
        "risk_score": 1.0,
        "rules_triggered": ["ERR_HOSTILE_XML_DEFUSED"],
        "stripped_payloads": [
            {
                "kind": "html_hidden",
                "location": f"{prefix}:xml_doctype",
                "raw_text": f"defusedxml blocked hostile XML payload ({type(exc).__name__}): {exc}"[:400],
                "rule": "ERR_HOSTILE_XML_DEFUSED",
            }
        ],
    }


def parse_arxiv_atom_xml(xml_bytes: bytes) -> list[dict[str, Any]]:
    """Parse arXiv Atom API XML via defusedxml, flagging XML attacks explicitly and sanitizing all fields."""
    try:
        root = ET.fromstring(xml_bytes)
    except DefusedXmlException as exc:
        return [_hostile_xml_record("arxiv", exc)]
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


def _sanitize_feed_title(raw_title: str, prefix: str) -> tuple[str, list[dict[str, str]], float, list[str], bool, str]:
    """Sanitize feed title WITHOUT mangling scientific inequalities like `p < 0.05 and n > 100` (2H!)."""
    if not raw_title:
        return "", [], 0.0, [], False, "PROCESSED"
    if _HTML_TAG_LOOKALIKE_RE.search(raw_title):
        t_san = parse_html_content(raw_title, location_prefix=f"{prefix}:title")
        return (
            " ".join(t_san["clean_text"].split()),
            t_san["stripped_payloads"],
            float(t_san["risk_score"]),
            list(t_san["rules_triggered"]),
            bool(t_san["tainted"]),
            str(t_san["status"]),
        )
    clean_t, flags, hid = strip_invisible_unicode(raw_title, location=f"{prefix}:title")
    score, rules = score_prompt_injection(clean_t, stripped_payloads=flags, extra_hidden_texts=hid)
    return (
        " ".join(clean_t.split()),
        flags,
        score,
        rules,
        score >= 0.35 or bool(flags),
        "QUARANTINED" if score >= 0.70 else "PROCESSED",
    )


def _select_atom_link(entry: Any) -> str:
    """Prefer rel='alternate' (or absent rel) over rel='self' in Atom feeds (2H!)."""
    links = entry.findall("atom:link", ATOM_NS)
    fallback = ""
    for link_el in links:
        href = (link_el.attrib.get("href") or "").strip()
        rel = (link_el.attrib.get("rel") or "alternate").strip().lower()
        if not href:
            continue
        if rel == "alternate":
            return href
        if not fallback and rel != "self":
            fallback = href
    if not fallback and links:
        fallback = (links[0].attrib.get("href") or "").strip()
    return fallback


def _build_sanitized_feed_item(
    *,
    raw_title: str,
    raw_link: str,
    raw_body: str,
    published: str,
    prefix: str,
) -> dict[str, Any]:
    clean_title, t_stripped, t_risk, t_rules, t_tainted, t_status = _sanitize_feed_title(raw_title, prefix)
    body_san = parse_html_content(raw_body, location_prefix=f"{prefix}:body") if raw_body else {
        "clean_text": "",
        "stripped_payloads": [],
        "risk_score": 0.0,
        "rules_triggered": [],
        "tainted": False,
        "status": "PROCESSED",
    }
    clean_body = body_san["clean_text"]
    stripped = [*t_stripped, *body_san["stripped_payloads"]]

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
    risk_score = round(max(risk_score, t_risk, float(body_san["risk_score"])), 3)
    for r in [*t_rules, *body_san["rules_triggered"]]:
        if r not in rules:
            rules.append(r)
    tainted = bool(t_tainted or body_san["tainted"] or risk_score >= 0.35 or stripped)
    status = (
        "QUARANTINED"
        if (risk_score >= 0.70 or t_status == "QUARANTINED" or body_san["status"] == "QUARANTINED")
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
    """Parse RSS 2.0 or Atom XML via defusedxml, honoring content:encoded & reporting XML attacks."""
    try:
        root = ET.fromstring(xml_bytes)
    except DefusedXmlException as exc:
        return [_hostile_xml_record("rss", exc)]
    except Exception:
        return []

    items: list[dict[str, Any]] = []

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

    if not items:
        for entry in root.findall("atom:entry", ATOM_NS):
            title = (entry.findtext("atom:title", default="", namespaces=ATOM_NS) or "").strip()
            content = (entry.findtext("atom:content", default="", namespaces=ATOM_NS) or "").strip()
            summary = (entry.findtext("atom:summary", default="", namespaces=ATOM_NS) or "").strip()
            pub = (entry.findtext("atom:updated", default="", namespaces=ATOM_NS) or "").strip()
            link = _select_atom_link(entry)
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
