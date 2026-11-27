"""Watch-folder discovery, quarantine persistence, and SSRF-safe arXiv/RSS connectors."""

from __future__ import annotations

import json
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any
from urllib.parse import quote_plus

from litsentinel.config import Settings, to_posix_rel
from litsentinel.ingest.sanitizers import parse_html_content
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
            # Skip any symlink or out-of-jail file silently during discovery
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
    """Parse arXiv Atom API XML into clean bibliographic records."""
    root = ET.fromstring(xml_bytes)
    records: list[dict[str, Any]] = []
    for entry in root.findall("atom:entry", ATOM_NS):
        raw_id = (entry.findtext("atom:id", default="", namespaces=ATOM_NS) or "").strip()
        arxiv_id = raw_id.rsplit("/", 1)[-1] if "/" in raw_id else raw_id
        title = " ".join((entry.findtext("atom:title", default="", namespaces=ATOM_NS) or "").split())
        summary = " ".join((entry.findtext("atom:summary", default="", namespaces=ATOM_NS) or "").split())
        published = (entry.findtext("atom:published", default="", namespaces=ATOM_NS) or "").strip()
        year = int(published[:4]) if len(published) >= 4 and published[:4].isdigit() else None
        authors = [
            " ".join((a.findtext("atom:name", default="", namespaces=ATOM_NS) or "").split())
            for a in entry.findall("atom:author", ATOM_NS)
        ]
        doi = (entry.findtext("arxiv:doi", default="", namespaces=ATOM_NS) or "").strip() or None
        pdf_url = None
        for link in entry.findall("atom:link", ATOM_NS):
            if link.attrib.get("title") == "pdf":
                pdf_url = link.attrib.get("href")
                break
        if title:
            records.append(
                {
                    "arxiv_id": arxiv_id,
                    "title": title,
                    "authors": [a for a in authors if a],
                    "year": year,
                    "doi": doi,
                    "summary": summary,
                    "pdf_url": pdf_url,
                    "source_uri": raw_id or f"https://arxiv.org/abs/{arxiv_id}",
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


def parse_rss_or_atom_xml(xml_bytes: bytes) -> list[dict[str, Any]]:
    """Parse RSS 2.0 or Atom feed XML and sanitize HTML descriptions."""
    root = ET.fromstring(xml_bytes)
    items: list[dict[str, Any]] = []

    # RSS 2.0 <channel><item>
    for item in root.findall(".//item"):
        title = (item.findtext("title") or "").strip()
        link = (item.findtext("link") or "").strip()
        desc = (item.findtext("description") or "").strip()
        pub = (item.findtext("pubDate") or "").strip()
        san = parse_html_content(desc, location_prefix="rss:description") if desc else {"clean_text": "", "stripped_payloads": [], "risk_score": 0.0}
        items.append(
            {
                "title": title,
                "link": link,
                "published": pub,
                "clean_text": san["clean_text"],
                "stripped_payloads": san["stripped_payloads"],
                "risk_score": san["risk_score"],
            }
        )

    # Atom <entry> fallback
    if not items:
        for entry in root.findall("atom:entry", ATOM_NS):
            title = (entry.findtext("atom:title", default="", namespaces=ATOM_NS) or "").strip()
            summary = (entry.findtext("atom:summary", default="", namespaces=ATOM_NS) or "").strip()
            pub = (entry.findtext("atom:updated", default="", namespaces=ATOM_NS) or "").strip()
            link_el = entry.find("atom:link", ATOM_NS)
            link = link_el.attrib.get("href", "") if link_el is not None else ""
            san = parse_html_content(summary, location_prefix="atom:summary") if summary else {"clean_text": "", "stripped_payloads": [], "risk_score": 0.0}
            items.append(
                {
                    "title": title,
                    "link": link,
                    "published": pub,
                    "clean_text": san["clean_text"],
                    "stripped_payloads": san["stripped_payloads"],
                    "risk_score": san["risk_score"],
                }
            )

    return items


async def fetch_rss_feed(fetcher: SafeHttpFetcher, *, url: str) -> list[dict[str, Any]]:
    status, _final_url, body, _headers = await fetcher.fetch_bytes(url)
    if status != 200:
        return []
    return parse_rss_or_atom_xml(body)


def format_artifact_rel(path: Path, project_root: Path) -> str:
    return to_posix_rel(path, project_root)
