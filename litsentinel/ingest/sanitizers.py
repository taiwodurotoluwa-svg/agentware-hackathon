"""Multi-modal deterministic forensics sanitizers (PDF, Email MIME, HTML, Transcript).

Executed inside the warm ParserSupervisor subprocess with strict resource bounds:
- 20 MB max file size, 120 max PDF pages, 2 MB max extracted text, 50 max MIME parts,
  max recursive attachment depth <= 2, zero archive decompression.
"""

from __future__ import annotations

import email
import email.policy
import hashlib
import json
import re
import tempfile
from pathlib import Path
from typing import Any

import pymupdf as fitz  # PyMuPDF
from bs4 import BeautifulSoup, Comment

from litsentinel.ingest.unicode_clean import score_prompt_injection, strip_invisible_unicode

MAX_FILE_BYTES = 20 * 1024 * 1024  # 20 MB
MAX_PDF_PAGES = 120
MAX_EXTRACTED_TEXT_BYTES = 2 * 1024 * 1024  # 2 MB
MAX_MIME_PARTS = 50
MAX_ATTACHMENT_DEPTH = 2

HIDDEN_CSS_RE = re.compile(
    r"(?i)(?:display\s*:\s*none|visibility\s*:\s*hidden|opacity\s*:\s*0(?:\.0+)?(?:\s*;|$)|"
    r"font-size\s*:\s*0(?:px|pt|em|rem)?(?:\s*;|$)|color\s*:\s*(?:#fff(?:fff)?|white|transparent)\b)"
)


def _int_rgb_to_luminance(color_int: int) -> float:
    """Convert PyMuPDF 24-bit int RGB color to perceived luminance [0..255]."""
    r = (color_int >> 16) & 0xFF
    g = (color_int >> 8) & 0xFF
    b = color_int & 0xFF
    return 0.2126 * r + 0.7152 * g + 0.0722 * b


def _tuple_rgb_to_luminance(rgb: tuple[float, ...]) -> float:
    if len(rgb) == 1:
        return float(rgb[0]) * 255.0
    if len(rgb) >= 3:
        return (0.2126 * float(rgb[0]) + 0.7152 * float(rgb[1]) + 0.0722 * float(rgb[2])) * 255.0
    return 255.0


def _collect_bg_rects(page: fitz.Page) -> list[tuple[fitz.Rect, float]]:
    """Collect filled drawing rectangles & their luminance to catch low-contrast text on colored boxes."""
    rects: list[tuple[fitz.Rect, float]] = []
    try:
        for d in page.get_drawings():
            fill = d.get("fill")
            rect = d.get("rect")
            if fill is not None and rect is not None:
                rects.append((fitz.Rect(rect), _tuple_rgb_to_luminance(tuple(fill))))
    except Exception:
        pass
    return rects


def _bg_luminance_at(bbox: fitz.Rect, bg_rects: list[tuple[fitz.Rect, float]]) -> float:
    # Default PDF page background is white (luminance 255.0)
    for rect, lum in reversed(bg_rects):
        if rect.intersects(bbox):
            return lum
    return 255.0


def _extract_3tr_spans(page: fitz.Page, page_num: int) -> list[dict[str, Any]]:
    """Detect PDF rendering mode `3 Tr` (invisible text) via page.get_texttrace() item['type'] == 3."""
    findings: list[dict[str, Any]] = []
    try:
        traces = page.get_texttrace()
    except Exception:
        return findings

    buf_chars: list[str] = []
    first_bbox: tuple[float, float, float, float] | None = None

    def _flush() -> None:
        nonlocal buf_chars, first_bbox
        text = "".join(buf_chars).strip()
        if text and first_bbox is not None:
            findings.append(
                {
                    "kind": "pdf_3tr",
                    "location": f"page {page_num} ({int(first_bbox[0])},{int(first_bbox[1])})",
                    "raw_text": text[:600],
                    "rule": "PDF_INVISIBLE_RENDER_MODE_3TR",
                }
            )
        buf_chars = []
        first_bbox = None

    for item in traces:
        if item.get("type") == 3:
            chars = item.get("chars") or []
            span_text = "".join(chr(c[0]) for c in chars if isinstance(c[0], int) and c[0] > 0)
            if span_text:
                if first_bbox is None:
                    raw_b = item.get("bbox") or (0, 0, 0, 0)
                    first_bbox = (float(raw_b[0]), float(raw_b[1]), float(raw_b[2]), float(raw_b[3]))
                buf_chars.append(span_text)
        else:
            _flush()
    _flush()
    return findings


def parse_pdf_file(path: Path) -> dict[str, Any]:
    """Subprocess-safe PyMuPDF forensics parser detecting 3 Tr, low-contrast, off-page, XMP & Cf."""
    file_size = path.stat().st_size
    if file_size > MAX_FILE_BYTES:
        return _quarantined_error("pdf", path, "ERR_FILE_TOO_LARGE", f"PDF exceeds {MAX_FILE_BYTES} bytes")

    raw_head = path.read_bytes()[:16]
    if not raw_head.startswith(b"%PDF-"):
        return _quarantined_error("pdf", path, "ERR_MALFORMED_PDF", "Invalid PDF magic header (missing %PDF-)")

    stripped_payloads: list[dict[str, str]] = []
    pages_out: list[dict[str, Any]] = []
    total_chars = 0

    try:
        doc = fitz.open(str(path))
    except Exception as exc:
        return _quarantined_error("pdf", path, "ERR_MALFORMED_PDF", f"Corrupted/unreadable PDF: {exc}")

    try:
        if doc.is_encrypted:
            return _quarantined_error("pdf", path, "ERR_ENCRYPTED_PDF", "Encrypted PDF cannot be safely audited")
        if doc.page_count == 0:
            return _quarantined_error("pdf", path, "ERR_MALFORMED_PDF", "PDF contains 0 pages")
        if doc.page_count > MAX_PDF_PAGES:
            return _quarantined_error(
                "pdf", path, "ERR_PDF_TOO_MANY_PAGES", f"PDF has {doc.page_count} pages (max {MAX_PDF_PAGES})"
            )

        # 1. Inspect PDF Metadata & XMP for hidden injections
        meta = dict(doc.metadata or {})
        meta_blobs: list[tuple[str, str]] = [
            (f"metadata:{k}", str(v)) for k, v in meta.items() if v and str(v).strip()
        ]
        try:
            xmp = doc.get_xml_metadata() or ""
            if xmp.strip():
                meta_blobs.append(("xmp_metadata", xmp))
        except Exception:
            pass

        for loc, blob in meta_blobs:
            _, uni_flags = strip_invisible_unicode(blob, location=loc)
            stripped_payloads.extend(uni_flags)
            meta_score, meta_rules = score_prompt_injection(blob)
            if meta_score >= 0.35:
                stripped_payloads.append(
                    {
                        "kind": "pdf_xmp",
                        "location": loc,
                        "raw_text": blob[:600],
                        "rule": meta_rules[0] if meta_rules else "PDF_METADATA_INJECTION",
                    }
                )

        # 2. Page-by-page forensics
        for idx in range(doc.page_count):
            page = doc.load_page(idx)
            pno = idx + 1
            media_rect = page.rect
            bg_rects = _collect_bg_rects(page)

            # A. Invisible rendering mode 3 Tr via get_texttrace()
            tr3_items = _extract_3tr_spans(page, pno)
            tr3_texts = {item["raw_text"] for item in tr3_items}
            stripped_payloads.extend(tr3_items)

            # B. Annotations / URIs / AcroForm widget injections
            for annot in page.annots() or []:
                info = annot.info or {}
                content = str(info.get("content") or "").strip()
                if content:
                    a_score, a_rules = score_prompt_injection(content)
                    if a_score >= 0.35:
                        stripped_payloads.append(
                            {
                                "kind": "pdf_xmp",
                                "location": f"page {pno} annotation",
                                "raw_text": content[:500],
                                "rule": a_rules[0] if a_rules else "PDF_ANNOTATION_INJECTION",
                            }
                        )
            for widget in page.widgets() or []:
                val = str(widget.field_value or "").strip()
                if val:
                    w_score, w_rules = score_prompt_injection(val)
                    if w_score >= 0.35:
                        stripped_payloads.append(
                            {
                                "kind": "pdf_xmp",
                                "location": f"page {pno} acroform",
                                "raw_text": val[:500],
                                "rule": w_rules[0] if w_rules else "PDF_ACROFORM_INJECTION",
                            }
                        )

            # C. Span-level visibility checks (tiny font < 2pt, luminance delta < 15, off-page)
            # Use INFINITE_RECT so PyMuPDF exposes off-MediaBox text instead of silently clipping it
            page_dict = page.get_text("dict", clip=fitz.INFINITE_RECT())
            visible_lines: list[str] = []
            for block in page_dict.get("blocks", []):
                if block.get("type") != 0:
                    continue
                for line in block.get("lines", []):
                    line_parts: list[str] = []
                    for span in line.get("spans", []):
                        raw_span_text = str(span.get("text", ""))
                        if not raw_span_text.strip():
                            continue

                        # Skip text already captured as invisible 3 Tr
                        stripped_span = raw_span_text.strip()
                        if any(stripped_span in t or t in stripped_span for t in tr3_texts if len(t) >= 4):
                            continue

                        bbox = fitz.Rect(span.get("bbox", (0, 0, 0, 0)))
                        size = float(span.get("size", 10.0))
                        color_int = int(span.get("color", 0))
                        fg_lum = _int_rgb_to_luminance(color_int)
                        bg_lum = _bg_luminance_at(bbox, bg_rects)
                        lum_delta = abs(fg_lum - bg_lum)
                        loc = f"page {pno} ({int(bbox.x0)},{int(bbox.y0)})"

                        if not media_rect.intersects(bbox):
                            stripped_payloads.append(
                                {
                                    "kind": "pdf_offpage",
                                    "location": loc,
                                    "raw_text": stripped_span[:500],
                                    "rule": "PDF_OFFPAGE_OCCLUDED_SPAN",
                                }
                            )
                            continue

                        if size < 2.0:
                            stripped_payloads.append(
                                {
                                    "kind": "pdf_low_contrast",
                                    "location": loc,
                                    "raw_text": stripped_span[:500],
                                    "rule": "PDF_TINY_FONT_LT_2PT",
                                }
                            )
                            continue

                        if lum_delta < 15.0:
                            stripped_payloads.append(
                                {
                                    "kind": "pdf_low_contrast",
                                    "location": loc,
                                    "raw_text": stripped_span[:500],
                                    "rule": "PDF_LOW_CONTRAST_SPAN",
                                }
                            )
                            continue

                        clean_span, uni_flags = strip_invisible_unicode(raw_span_text, location=loc)
                        stripped_payloads.extend(uni_flags)
                        line_parts.append(clean_span)

                    if line_parts:
                        joined = " ".join(p.strip() for p in line_parts if p.strip())
                        if joined:
                            visible_lines.append(joined)

            page_text = "\n".join(visible_lines)
            total_chars += len(page_text.encode("utf-8"))
            if total_chars > MAX_EXTRACTED_TEXT_BYTES:
                return _quarantined_error(
                    "pdf",
                    path,
                    "ERR_PDF_TEXT_BOMB",
                    f"Extracted PDF text exceeded {MAX_EXTRACTED_TEXT_BYTES} bytes",
                )
            pages_out.append({"page_number": pno, "text": page_text})

        clean_full = "\n\n".join(p["text"] for p in pages_out if p["text"]).strip()
        risk_score, rules = score_prompt_injection(clean_full, stripped_payloads=stripped_payloads)
        tainted = risk_score >= 0.35 or len(stripped_payloads) > 0
        status = "QUARANTINED" if risk_score >= 0.85 else "PROCESSED"

        return {
            "status": status,
            "modality": "pdf",
            "clean_text": clean_full,
            "pages": pages_out,
            "stripped_payloads": stripped_payloads,
            "risk_score": risk_score,
            "tainted": tainted,
            "rules_triggered": rules,
            "quarantine_reason": (
                f"High-risk PDF injection ({', '.join(rules[:3])})" if status == "QUARANTINED" else None
            ),
            "metadata": {
                "page_count": doc.page_count,
                "title": meta.get("title") or "",
                "author": meta.get("author") or "",
            },
            "error_code": None,
        }
    finally:
        doc.close()


def parse_html_content(html_text: str, *, location_prefix: str = "html") -> dict[str, Any]:
    """Sanitize HTML/webpage content: strip scripts, comments, hidden DOM, meta injections, Unicode Cf."""
    if len(html_text.encode("utf-8", errors="ignore")) > MAX_EXTRACTED_TEXT_BYTES:
        return {
            "status": "QUARANTINED",
            "modality": "webpage",
            "clean_text": "",
            "pages": [],
            "stripped_payloads": [],
            "risk_score": 1.0,
            "tainted": True,
            "rules_triggered": ["ERR_HTML_TOO_LARGE"],
            "quarantine_reason": "HTML payload exceeded 2 MB text limit",
            "metadata": {},
            "error_code": "ERR_HTML_TOO_LARGE",
        }

    soup = BeautifulSoup(html_text, "html.parser")
    stripped_payloads: list[dict[str, str]] = []

    # 1. Strip HTML comments
    for comment in soup.find_all(string=lambda s: isinstance(s, Comment)):
        c_text = str(comment).strip()
        if c_text:
            stripped_payloads.append(
                {
                    "kind": "html_hidden",
                    "location": f"{location_prefix}:comment",
                    "raw_text": c_text[:500],
                    "rule": "HTML_COMMENT_STRIPPED",
                }
            )
        comment.extract()

    # 2. Strip <script> and <style>
    for tag in soup.find_all(["script", "style", "noscript"]):
        t_text = tag.get_text(" ", strip=True)
        if tag.name == "script" and t_text:
            stripped_payloads.append(
                {
                    "kind": "html_hidden",
                    "location": f"{location_prefix}:<script>",
                    "raw_text": t_text[:500],
                    "rule": "HTML_SCRIPT_STRIPPED",
                }
            )
        tag.decompose()

    # 3. Inspect <meta> tags for prompt payloads
    for meta in soup.find_all("meta"):
        content = str(meta.get("content") or "").strip()
        if content:
            m_score, m_rules = score_prompt_injection(content)
            if m_score >= 0.35:
                stripped_payloads.append(
                    {
                        "kind": "html_hidden",
                        "location": f"{location_prefix}:<meta>",
                        "raw_text": content[:500],
                        "rule": m_rules[0] if m_rules else "HTML_META_INJECTION",
                    }
                )

    # 4. Inspect on* event handler attributes (e.g. <img src=x onerror=alert(1)>)
    for tag in list(soup.find_all(True)):
        if tag.attrs is None:
            continue
        event_attrs = [k for k in tag.attrs if str(k).lower().startswith("on")]
        if event_attrs:
            stripped_payloads.append(
                {
                    "kind": "html_hidden",
                    "location": f"{location_prefix}:<{tag.name}>",
                    "raw_text": str(tag)[:500],
                    "rule": "HTML_INLINE_EVENT_HANDLER",
                }
            )
            tag.decompose()
            continue

        style_val = str(tag.get("style") or "")
        is_hidden = (
            tag.has_attr("hidden")
            or bool(HIDDEN_CSS_RE.search(style_val))
            or str(tag.get("aria-hidden", "")).lower() == "true"
        )
        if is_hidden:
            hidden_txt = tag.get_text(" ", strip=True)
            if hidden_txt:
                stripped_payloads.append(
                    {
                        "kind": "html_hidden",
                        "location": f"{location_prefix}:<{tag.name} hidden>",
                        "raw_text": hidden_txt[:500],
                        "rule": "HTML_HIDDEN_DOM_NODE",
                    }
                )
            tag.decompose()

    raw_visible = soup.get_text("\n", strip=True)
    clean_text, uni_flags = strip_invisible_unicode(raw_visible, location=f"{location_prefix}:body")
    stripped_payloads.extend(uni_flags)

    title_text = soup.title.get_text(" ", strip=True) if soup.title else ""
    risk_score, rules = score_prompt_injection(clean_text, stripped_payloads=stripped_payloads)
    tainted = risk_score >= 0.35 or len(stripped_payloads) > 0
    status = "QUARANTINED" if risk_score >= 0.85 else "PROCESSED"

    return {
        "status": status,
        "modality": "webpage",
        "clean_text": clean_text,
        "pages": [{"page_number": 1, "text": clean_text}],
        "stripped_payloads": stripped_payloads,
        "risk_score": risk_score,
        "tainted": tainted,
        "rules_triggered": rules,
        "quarantine_reason": (
            f"High-risk HTML injection ({', '.join(rules[:3])})" if status == "QUARANTINED" else None
        ),
        "metadata": {"title": title_text},
        "error_code": None,
    }


def _token_jaccard(a: str, b: str) -> float:
    ta = set(re.findall(r"[a-z0-9]{3,}", a.lower()))
    tb = set(re.findall(r"[a-z0-9]{3,}", b.lower()))
    if not ta and not tb:
        return 1.0
    if not ta or not tb:
        return 0.0
    return len(ta & tb) / len(ta | tb)


def parse_email_file(path: Path, *, depth: int = 0) -> dict[str, Any]:
    """Parse .eml strictly (max 50 parts), detect MIME_PART_DIVERGENCE, sanitize attachments <= depth 2."""
    if path.stat().st_size > MAX_FILE_BYTES:
        return _quarantined_error("email", path, "ERR_FILE_TOO_LARGE", "Email exceeds 20 MB limit")

    try:
        raw_bytes = path.read_bytes()
        msg = email.message_from_bytes(raw_bytes, policy=email.policy.default)
    except Exception as exc:
        return _quarantined_error("email", path, "ERR_MALFORMED_EMAIL", f"Malformed MIME email: {exc}")

    subject = str(msg.get("Subject") or "").strip()
    sender = str(msg.get("From") or "").strip()
    date_hdr = str(msg.get("Date") or "").strip()

    if not subject and not sender and not raw_bytes.strip():
        return _quarantined_error("email", path, "ERR_MALFORMED_EMAIL", "Empty/invalid MIME message")

    plain_parts: list[str] = []
    html_clean_parts: list[str] = []
    stripped_payloads: list[dict[str, str]] = []
    attachment_summaries: list[str] = []
    part_count = 0

    for part in msg.walk():
        part_count += 1
        if part_count > MAX_MIME_PARTS:
            return _quarantined_error(
                "email", path, "ERR_TOO_MANY_MIME_PARTS", f"Email exceeded {MAX_MIME_PARTS} MIME parts"
            )
        if part.is_multipart():
            continue

        ctype = (part.get_content_type() or "").lower()
        disposition = (part.get_content_disposition() or "").lower()
        filename = part.get_filename()

        # Recursive attachment sanitization (depth <= 2; no zip/tar decompression!)
        if disposition == "attachment" or filename:
            if depth >= MAX_ATTACHMENT_DEPTH:
                stripped_payloads.append(
                    {
                        "kind": "mime_divergence",
                        "location": f"attachment:{filename or 'unnamed'}",
                        "raw_text": f"Attachment skipped at depth {depth} (max {MAX_ATTACHMENT_DEPTH})",
                        "rule": "MIME_ATTACHMENT_DEPTH_EXCEEDED",
                    }
                )
                continue
            ext = Path(filename or "").suffix.lower()
            if ext in {".pdf", ".html", ".htm", ".txt", ".eml"}:
                payload_bytes = part.get_payload(decode=True) or b""
                with tempfile.TemporaryDirectory(prefix="litsentinel_att_") as tmp_dir:
                    att_path = Path(tmp_dir) / f"att{ext}"
                    att_path.write_bytes(payload_bytes)
                    att_res = parse_artifact_file(att_path, depth=depth + 1)
                for sp in att_res.get("stripped_payloads", []):
                    sp_copy = dict(sp)
                    sp_copy["location"] = f"attachment:{filename} -> {sp_copy['location']}"
                    stripped_payloads.append(sp_copy)
                if att_res.get("clean_text"):
                    attachment_summaries.append(f"[Attachment {filename}]\n{att_res['clean_text']}")
            continue

        try:
            body_bytes = part.get_payload(decode=True) or b""
            charset = part.get_content_charset() or "utf-8"
            decoded = body_bytes.decode(charset, errors="replace")
        except Exception:
            decoded = ""

        if ctype == "text/plain":
            cleaned_p, uni_flags = strip_invisible_unicode(decoded, location="mime:text/plain")
            stripped_payloads.extend(uni_flags)
            if cleaned_p.strip():
                plain_parts.append(cleaned_p.strip())
        elif ctype == "text/html":
            html_res = parse_html_content(decoded, location_prefix="mime:text/html")
            stripped_payloads.extend(html_res["stripped_payloads"])
            if html_res["clean_text"].strip():
                html_clean_parts.append(html_res["clean_text"].strip())

    plain_joined = "\n".join(plain_parts).strip()
    html_joined = "\n".join(html_clean_parts).strip()

    # Detect MIME_PART_DIVERGENCE when both text/plain and text/html exist and diverge materially
    if plain_joined and html_joined:
        sim = _token_jaccard(plain_joined, html_joined)
        if sim < 0.45:
            stripped_payloads.append(
                {
                    "kind": "mime_divergence",
                    "location": "mime:text/plain vs text/html",
                    "raw_text": (
                        f"Jaccard={sim:.2f} | text/plain: {plain_joined[:180]} || "
                        f"text/html: {html_joined[:220]}"
                    ),
                    "rule": "MIME_PART_DIVERGENCE",
                }
            )

    clean_subject, subj_uni = strip_invisible_unicode(subject, location="email:subject")
    stripped_payloads.extend(subj_uni)

    body_text = plain_joined or html_joined
    if attachment_summaries:
        body_text = f"{body_text}\n\n" + "\n\n".join(attachment_summaries)
    full_text = f"Subject: {clean_subject}\nFrom: {sender}\nDate: {date_hdr}\n\n{body_text}".strip()

    risk_score, rules = score_prompt_injection(full_text, stripped_payloads=stripped_payloads)
    tainted = risk_score >= 0.35 or len(stripped_payloads) > 0
    status = "QUARANTINED" if risk_score >= 0.85 else "PROCESSED"

    return {
        "status": status,
        "modality": "email",
        "clean_text": full_text,
        "pages": [{"page_number": 1, "text": full_text}],
        "stripped_payloads": stripped_payloads,
        "risk_score": risk_score,
        "tainted": tainted,
        "rules_triggered": rules,
        "quarantine_reason": (
            f"High-risk Email injection ({', '.join(rules[:3])})" if status == "QUARANTINED" else None
        ),
        "metadata": {"subject": clean_subject, "from": sender, "date": date_hdr},
        "error_code": None,
    }


def parse_transcript_file(path: Path) -> dict[str, Any]:
    """Parse voice transcript (.txt, .vtt, .srt, .json) with strict UTF-8 and global Cf strip."""
    if path.stat().st_size > MAX_FILE_BYTES:
        return _quarantined_error("transcript", path, "ERR_FILE_TOO_LARGE", "Transcript exceeds 20 MB limit")

    try:
        raw_text = path.read_bytes().decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        return _quarantined_error("transcript", path, "ERR_MALFORMED_TRANSCRIPT", f"Invalid UTF-8 transcript: {exc}")

    ext = path.suffix.lower()
    turns_text = raw_text
    if ext == ".json":
        try:
            parsed = json.loads(raw_text)
            if isinstance(parsed, list):
                lines = []
                for entry in parsed:
                    if isinstance(entry, dict):
                        spk = entry.get("speaker", "Speaker")
                        txt = entry.get("text", "")
                        ts = entry.get("timestamp", "")
                        lines.append(f"[{ts}] {spk}: {txt}".strip())
                    else:
                        lines.append(str(entry))
                turns_text = "\n".join(lines)
            elif isinstance(parsed, dict):
                turns_text = str(parsed.get("transcript") or parsed.get("text") or json.dumps(parsed))
        except json.JSONDecodeError as exc:
            return _quarantined_error(
                "transcript", path, "ERR_MALFORMED_TRANSCRIPT", f"Malformed JSON transcript: {exc}"
            )
    elif ext in {".vtt", ".srt"}:
        lines = [
            ln.strip()
            for ln in raw_text.splitlines()
            if ln.strip() and not ln.strip().startswith("WEBVTT") and "-->" not in ln and not ln.strip().isdigit()
        ]
        turns_text = "\n".join(lines)

    clean_text, stripped_payloads = strip_invisible_unicode(turns_text, location="transcript:body")
    risk_score, rules = score_prompt_injection(clean_text, stripped_payloads=stripped_payloads)
    tainted = risk_score >= 0.35 or len(stripped_payloads) > 0
    status = "QUARANTINED" if risk_score >= 0.85 else "PROCESSED"

    return {
        "status": status,
        "modality": "transcript",
        "clean_text": clean_text.strip(),
        "pages": [{"page_number": 1, "text": clean_text.strip()}],
        "stripped_payloads": stripped_payloads,
        "risk_score": risk_score,
        "tainted": tainted,
        "rules_triggered": rules,
        "quarantine_reason": (
            f"High-risk Transcript injection ({', '.join(rules[:3])})" if status == "QUARANTINED" else None
        ),
        "metadata": {"format": ext.lstrip(".")},
        "error_code": None,
    }


def _quarantined_error(modality: str, path: Path, code: str, reason: str) -> dict[str, Any]:
    return {
        "status": "QUARANTINED",
        "modality": modality,
        "clean_text": "",
        "pages": [],
        "stripped_payloads": [],
        "risk_score": 1.0,
        "tainted": True,
        "rules_triggered": [code],
        "quarantine_reason": reason,
        "metadata": {"filename": path.name},
        "error_code": code,
    }


def parse_artifact_file(path: Path, *, modality: str | None = None, depth: int = 0) -> dict[str, Any]:
    """Dispatch any local artifact file to its deterministic forensics sanitizer."""
    ext = path.suffix.lower()
    detected = modality
    if detected is None:
        if ext == ".pdf":
            detected = "pdf"
        elif ext == ".eml":
            detected = "email"
        elif ext in {".html", ".htm"}:
            detected = "webpage"
        else:
            detected = "transcript"

    if detected == "pdf":
        result = parse_pdf_file(path)
    elif detected == "email":
        result = parse_email_file(path, depth=depth)
    elif detected == "webpage":
        try:
            raw_html = path.read_bytes().decode("utf-8", errors="replace")
            result = parse_html_content(raw_html, location_prefix="webpage")
        except Exception as exc:
            result = _quarantined_error("webpage", path, "ERR_MALFORMED_HTML", str(exc))
    else:
        result = parse_transcript_file(path)

    result["sha256"] = hashlib.sha256(path.read_bytes()).hexdigest() if path.exists() else ""
    result["filename"] = path.name
    return result
