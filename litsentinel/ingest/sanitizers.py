"""Multi-modal deterministic forensics sanitizers (PDF, Email MIME, HTML, Transcript).

Executed inside the warm ParserSupervisor subprocess with strict resource bounds:
- 20 MB max file size, 120 max PDF pages, 2 MB max extracted text, 50 max MIME parts,
  max recursive attachment depth <= 2, zero archive decompression.

Hardened against D2 adversarial audit (§2.2, §2.4, §3):
- PDF visible text reconstructed DIRECTLY from page.get_texttrace() (zero string-match correlation!).
- Catches 3 Tr, 7 Tr (clipping-only), ca 0 / CA 0 (zero opacity), Z-order occlusion (opaque vector
  shapes AND raster images drawn AFTER text), low-contrast (<15 delta against earlier drawings only),
  tiny font (<2pt), off-page spans, and XMP/metadata/annotation/AcroForm injections (stripped first!).
- HTML catches <style> CSS-class/ID hiding, <template>, <noscript>, !important, sub-pixel sizes,
  near-white rgb()/rgba()/#fefefe, off-screen positioning, clip:rect(0,0,0,0), zero-box overflow.
- Email safely handles malformed headers, strips Cf on From/Date/Subject, prevents message/rfc822
  depth bypass, handles unnamed attachments & .vtt/.srt/.json, and propagates quarantined attachments!
- Transcript strips WebVTT NOTE & STYLE blocks and inspects NOTE blocks for hidden prompt injections.
"""

from __future__ import annotations

import email
import email.policy
import hashlib
import json
import re
import tempfile
from email.message import Message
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
    r"(?i)("
    r"display\s*:\s*none\b|"
    r"visibility\s*:\s*hidden\b|"
    r"opacity\s*:\s*0(?:\.0*[0-4]\d*)?(?:\s*!important)?(?:\s*;|$)|"
    r"font-size\s*:\s*(?:0(?:\.\d+)?|1(?:\.0+)?)\s*(?:px|pt|em|rem)?(?:\s*!important)?(?:\s*;|$)|"
    r"color\s*:\s*(?:#(?:fff|ffffff|fefefe|fdfdfd|fcfcfc)|white|transparent|"
    r"rgba\s*\([^)]*,\s*0(?:\.0*[0-4]\d*)?\s*\)|"
    r"rgb\s*\(\s*25[0-5]\s*,\s*25[0-5]\s*,\s*25[0-5]\s*\))|"
    r"(?:left|top|text-indent)\s*:\s*-\d{3,}(?:px|pt|em|rem|%)|"
    r"clip\s*:\s*rect\s*\(\s*0(?:px)?\s*,?\s*0(?:px)?\s*,?\s*0(?:px)?\s*,?\s*0(?:px)?\s*\)|"
    r"clip-path\s*:\s*inset\s*\(\s*100%"
    r")"
)
ZERO_WIDTH_RE = re.compile(r"(?i)(?:^|;)\s*width\s*:\s*0(?:px|pt|em|rem|%)?(?:\s*!important)?(?:\s*;|$)")
ZERO_HEIGHT_RE = re.compile(r"(?i)(?:^|;)\s*height\s*:\s*0(?:px|pt|em|rem|%)?(?:\s*!important)?(?:\s*;|$)")
OVERFLOW_HIDDEN_RE = re.compile(r"(?i)overflow(?:-[xy])?\s*:\s*hidden\b")
CSS_RULE_BLOCK_RE = re.compile(r"([^{}]+)\{([^{}]+)\}", re.DOTALL)

CTYPE_TO_EXT: dict[str, str] = {
    "application/pdf": ".pdf",
    "text/html": ".html",
    "text/plain": ".txt",
    "message/rfc822": ".eml",
    "text/vtt": ".vtt",
    "application/x-subrip": ".srt",
    "application/json": ".json",
}
SUPPORTED_ATT_EXTS = frozenset({".pdf", ".html", ".htm", ".txt", ".eml", ".vtt", ".srt", ".json"})


def _is_hidden_css(style_val: str) -> bool:
    if not style_val:
        return False
    if HIDDEN_CSS_RE.search(style_val):
        return True
    if OVERFLOW_HIDDEN_RE.search(style_val) and (
        ZERO_WIDTH_RE.search(style_val) or ZERO_HEIGHT_RE.search(style_val)
    ):
        return True
    return False


def _extract_hidden_css_selectors(css_text: str) -> tuple[set[str], set[str], set[str]]:
    """Parse <style> rules to find .class, #id, or tag selectors that hide text."""
    hidden_classes: set[str] = set()
    hidden_ids: set[str] = set()
    hidden_tags: set[str] = set()
    for selector_group, declarations in CSS_RULE_BLOCK_RE.findall(css_text or ""):
        if not _is_hidden_css(declarations):
            continue
        for raw_sel in selector_group.split(","):
            sel = raw_sel.strip()
            if not sel:
                continue
            for m in re.finditer(r"\.([a-zA-Z0-9_-]+)", sel):
                hidden_classes.add(m.group(1).lower())
            for m in re.finditer(r"#([a-zA-Z0-9_-]+)", sel):
                hidden_ids.add(m.group(1).lower())
            if re.fullmatch(r"[a-zA-Z][a-zA-Z0-9_-]*", sel):
                hidden_tags.add(sel.lower())
    return hidden_classes, hidden_ids, hidden_tags


def _tuple_rgb_to_luminance(color: Any) -> float:
    if isinstance(color, (int, float)):
        v = float(color)
        return v * 255.0 if v <= 1.0 else v
    if isinstance(color, (tuple, list)):
        if len(color) == 1:
            return float(color[0]) * 255.0
        if len(color) >= 3:
            r, g, b = float(color[0]), float(color[1]), float(color[2])
            if len(color) == 4:
                # CMYK -> approximate sRGB
                c, m, y, k = r, g, b, float(color[3])
                r = (1.0 - c) * (1.0 - k)
                g = (1.0 - m) * (1.0 - k)
                b = (1.0 - y) * (1.0 - k)
            return (0.2126 * r + 0.7152 * g + 0.0722 * b) * 255.0
    return 0.0


def _safe_trace_text(item: dict[str, Any]) -> str:
    """Safely decode glyph Unicode codepoints, filtering surrogates & out-of-range CMap values."""
    chars = item.get("chars") or []
    out: list[str] = []
    for c in chars:
        if not c:
            continue
        cp = c[0]
        if isinstance(cp, int) and 0 < cp <= 0x10FFFF and not (0xD800 <= cp <= 0xDFFF):
            out.append(chr(cp))
    return "".join(out)


def _overlap_ratio(inner: fitz.Rect, cover: fitz.Rect) -> float:
    area = inner.get_area()
    if area <= 0.0:
        return 0.0
    inter = inner & cover
    if inter.is_empty:
        return 0.0
    return inter.get_area() / area


def _collect_drawings_with_zorder(page: fitz.Page) -> list[tuple[int, fitz.Rect, float, float]]:
    """Return [(seqno, rect, fill_luminance, fill_opacity)] for filled vector shapes."""
    shapes: list[tuple[int, fitz.Rect, float, float]] = []
    try:
        for d in page.get_drawings():
            fill = d.get("fill")
            rect = d.get("rect")
            if fill is None or rect is None:
                continue
            seqno = int(d.get("seqno", 0))
            raw_op = d.get("fill_opacity")
            fill_op = 1.0 if raw_op is None else float(raw_op)
            shapes.append((seqno, fitz.Rect(rect), _tuple_rgb_to_luminance(fill), fill_op))
    except Exception:
        pass
    return shapes


def _collect_image_occluders(page: fitz.Page) -> list[tuple[int, fitz.Rect]]:
    """Return [(seqno, rect)] for raster images drawn on the page in exact paint order."""
    images: list[tuple[int, fitz.Rect]] = []
    try:
        for idx, (kind, bbox) in enumerate(page.get_bboxlog()):
            if kind == "fill-image":
                images.append((idx, fitz.Rect(bbox)))
    except Exception:
        pass
    return images


def _is_zorder_occluded(
    bbox: fitz.Rect,
    trace_seqno: int,
    drawings: list[tuple[int, fitz.Rect, float, float]],
    images: list[tuple[int, fitz.Rect]],
) -> bool:
    """Return True if an opaque vector shape or raster image painted AFTER this text covers >=75% of it."""
    for d_seqno, d_rect, _lum, fill_op in drawings:
        if d_seqno > trace_seqno and fill_op >= 0.85 and _overlap_ratio(bbox, d_rect) >= 0.75:
            return True
    for i_seqno, i_rect in images:
        if i_seqno > trace_seqno and _overlap_ratio(bbox, i_rect) >= 0.75:
            return True
    return False


def _bg_luminance_before(
    bbox: fitz.Rect,
    trace_seqno: int,
    drawings: list[tuple[int, fitz.Rect, float, float]],
) -> float:
    """Compute background luminance strictly from shapes painted BEFORE this text (default white 255)."""
    for d_seqno, d_rect, lum, fill_op in reversed(drawings):
        if d_seqno < trace_seqno and fill_op >= 0.50 and d_rect.intersects(bbox):
            return lum
    return 255.0


def _reconstruct_lines_from_spans(spans: list[tuple[float, float, float, float, str]]) -> str:
    """Group visible (y_mid, x0, x1, size, text) trace spans into clean reading-order lines."""
    if not spans:
        return ""
    sorted_spans = sorted(spans, key=lambda s: (round(s[0], 1), s[1]))
    lines: list[list[tuple[float, float, float, float, str]]] = []
    for sp in sorted_spans:
        y_mid, _x0, _x1, sz, _txt = sp
        tol = max(3.0, 0.45 * sz)
        if lines and abs(y_mid - lines[-1][0][0]) <= tol:
            lines[-1].append(sp)
        else:
            lines.append([sp])

    out_lines: list[str] = []
    for line in lines:
        line.sort(key=lambda s: s[1])
        buf = ""
        prev_x1: float | None = None
        for _y, x0, x1, sz, txt in line:
            if prev_x1 is not None and buf and not buf.endswith(" ") and not txt.startswith(" "):
                if (x0 - prev_x1) > max(1.0, 0.18 * sz):
                    buf += " "
            buf += txt
            prev_x1 = max(prev_x1 or x1, x1)
        cleaned_line = buf.strip()
        if cleaned_line:
            out_lines.append(cleaned_line)
    return "\n".join(out_lines)


def parse_pdf_file(path: Path) -> dict[str, Any]:
    """Subprocess-safe PyMuPDF forensics parser using direct get_texttrace() + z-order occlusion."""
    file_size = path.stat().st_size
    if file_size > MAX_FILE_BYTES:
        return _quarantined_error("pdf", path, "ERR_FILE_TOO_LARGE", f"PDF exceeds {MAX_FILE_BYTES} bytes")

    raw_head = path.read_bytes()[:16]
    if not raw_head.startswith(b"%PDF-"):
        return _quarantined_error("pdf", path, "ERR_MALFORMED_PDF", "Invalid PDF magic header (missing %PDF-)")

    stripped_payloads: list[dict[str, str]] = []
    extra_hidden_texts: list[str] = []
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

        # 1. Inspect PDF Metadata & XMP (strip invisible Unicode FIRST before scoring!)
        meta = dict(doc.metadata or {})
        clean_title, title_uni, title_hidden = strip_invisible_unicode(
            str(meta.get("title") or ""), location="metadata:title"
        )
        clean_author, author_uni, author_hidden = strip_invisible_unicode(
            str(meta.get("author") or ""), location="metadata:author"
        )
        stripped_payloads.extend(title_uni)
        stripped_payloads.extend(author_uni)
        extra_hidden_texts.extend(title_hidden)
        extra_hidden_texts.extend(author_hidden)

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
            if loc in {"metadata:title", "metadata:author"}:
                clean_blob = clean_title if loc == "metadata:title" else clean_author
            else:
                clean_blob, uni_flags, uni_hidden = strip_invisible_unicode(blob, location=loc)
                stripped_payloads.extend(uni_flags)
                extra_hidden_texts.extend(uni_hidden)

            meta_score, meta_rules = score_prompt_injection(clean_blob)
            if meta_score >= 0.35:
                extra_hidden_texts.append(clean_blob)
                stripped_payloads.append(
                    {
                        "kind": "pdf_xmp",
                        "location": loc,
                        "raw_text": clean_blob[:600],
                        "rule": meta_rules[0] if meta_rules else "PDF_METADATA_INJECTION",
                    }
                )

        # 2. Page-by-page forensics directly from get_texttrace() + z-order drawings/images
        for idx in range(doc.page_count):
            page = doc.load_page(idx)
            pno = idx + 1
            media_rect = page.rect
            drawings = _collect_drawings_with_zorder(page)
            images = _collect_image_occluders(page)

            # A. Annotations & AcroForm widgets (strip invisible Unicode BEFORE scoring!)
            for annot in page.annots() or []:
                info = annot.info or {}
                raw_content = str(info.get("content") or "").strip()
                if raw_content:
                    clean_c, u_flags, u_hid = strip_invisible_unicode(raw_content, location=f"page {pno} annotation")
                    stripped_payloads.extend(u_flags)
                    extra_hidden_texts.extend(u_hid)
                    a_score, a_rules = score_prompt_injection(clean_c)
                    if a_score >= 0.35:
                        extra_hidden_texts.append(clean_c)
                        stripped_payloads.append(
                            {
                                "kind": "pdf_xmp",
                                "location": f"page {pno} annotation",
                                "raw_text": clean_c[:500],
                                "rule": a_rules[0] if a_rules else "PDF_ANNOTATION_INJECTION",
                            }
                        )
            for widget in page.widgets() or []:
                raw_val = str(widget.field_value or "").strip()
                if raw_val:
                    clean_w, u_flags, u_hid = strip_invisible_unicode(raw_val, location=f"page {pno} acroform")
                    stripped_payloads.extend(u_flags)
                    extra_hidden_texts.extend(u_hid)
                    w_score, w_rules = score_prompt_injection(clean_w)
                    if w_score >= 0.35:
                        extra_hidden_texts.append(clean_w)
                        stripped_payloads.append(
                            {
                                "kind": "pdf_xmp",
                                "location": f"page {pno} acroform",
                                "raw_text": clean_w[:500],
                                "rule": w_rules[0] if w_rules else "PDF_ACROFORM_INJECTION",
                            }
                        )

            # B. Direct trace walk — ZERO string-match correlation!
            visible_spans: list[tuple[float, float, float, float, str]] = []
            tr3_buf: list[str] = []
            tr3_loc: str | None = None
            zero_opacity_origins: set[tuple[int, int]] = set()

            def _flush_tr3() -> None:
                nonlocal tr3_buf, tr3_loc
                full_tr3 = "".join(tr3_buf).strip()
                if full_tr3 and tr3_loc is not None:
                    clean_tr3, u_flags, u_hid = strip_invisible_unicode(full_tr3, location=tr3_loc)
                    stripped_payloads.extend(u_flags)
                    extra_hidden_texts.extend(u_hid)
                    extra_hidden_texts.append(clean_tr3)
                    stripped_payloads.append(
                        {
                            "kind": "pdf_3tr",
                            "location": tr3_loc,
                            "raw_text": clean_tr3[:600],
                            "rule": "PDF_INVISIBLE_RENDER_MODE_3TR",
                        }
                    )
                tr3_buf = []
                tr3_loc = None

            traces = page.get_texttrace() or []
            for item in traces:
                raw_txt = _safe_trace_text(item)
                if not raw_txt:
                    continue

                raw_b = item.get("bbox") or (0.0, 0.0, 0.0, 0.0)
                bbox = fitz.Rect(raw_b)
                loc = f"page {pno} ({int(bbox.x0)},{int(bbox.y0)})"
                render_type = int(item.get("type", 0))
                opacity = float(item.get("opacity", 1.0))
                size = float(item.get("size", 10.0))
                seqno = int(item.get("seqno", 0))

                # 1) Render mode 3 Tr (invisible) or clipping-only (>2)
                if render_type == 3 or render_type not in {0, 1, 2}:
                    if tr3_loc is None:
                        tr3_loc = loc
                    tr3_buf.append(raw_txt)
                    continue
                else:
                    _flush_tr3()

                if not raw_txt.strip():
                    continue

                # 2) Zero-opacity text (ca 0 / CA 0)
                if opacity <= 0.05:
                    zero_opacity_origins.add((int(round(bbox.x0)), int(round(bbox.y0))))
                    clean_h, u_flags, u_hid = strip_invisible_unicode(raw_txt.strip(), location=loc)
                    stripped_payloads.extend(u_flags)
                    extra_hidden_texts.extend(u_hid)
                    extra_hidden_texts.append(clean_h)
                    stripped_payloads.append(
                        {
                            "kind": "pdf_low_contrast",
                            "location": loc,
                            "raw_text": clean_h[:500],
                            "rule": "PDF_ZERO_OPACITY_SPAN",
                        }
                    )
                    continue

                # 3) Off-page span (outside MediaBox)
                if not media_rect.intersects(bbox):
                    clean_h, u_flags, u_hid = strip_invisible_unicode(raw_txt.strip(), location=loc)
                    stripped_payloads.extend(u_flags)
                    extra_hidden_texts.extend(u_hid)
                    extra_hidden_texts.append(clean_h)
                    stripped_payloads.append(
                        {
                            "kind": "pdf_offpage",
                            "location": loc,
                            "raw_text": clean_h[:500],
                            "rule": "PDF_OFFPAGE_OCCLUDED_SPAN",
                        }
                    )
                    continue

                # 4) Z-order occlusion (opaque rectangle OR raster image painted AFTER text!)
                if _is_zorder_occluded(bbox, seqno, drawings, images):
                    clean_h, u_flags, u_hid = strip_invisible_unicode(raw_txt.strip(), location=loc)
                    stripped_payloads.extend(u_flags)
                    extra_hidden_texts.extend(u_hid)
                    extra_hidden_texts.append(clean_h)
                    stripped_payloads.append(
                        {
                            "kind": "pdf_offpage",
                            "location": loc,
                            "raw_text": clean_h[:500],
                            "rule": "PDF_ZORDER_OCCLUDED_SPAN",
                        }
                    )
                    continue

                # 5) Sub-2pt microscopic text
                if size < 2.0:
                    clean_h, u_flags, u_hid = strip_invisible_unicode(raw_txt.strip(), location=loc)
                    stripped_payloads.extend(u_flags)
                    extra_hidden_texts.extend(u_hid)
                    extra_hidden_texts.append(clean_h)
                    stripped_payloads.append(
                        {
                            "kind": "pdf_low_contrast",
                            "location": loc,
                            "raw_text": clean_h[:500],
                            "rule": "PDF_TINY_FONT_LT_2PT",
                        }
                    )
                    continue

                # 6) Low-contrast text against shapes painted strictly BEFORE this text
                fg_lum = _tuple_rgb_to_luminance(item.get("color", (0.0, 0.0, 0.0)))
                bg_lum = _bg_luminance_before(bbox, seqno, drawings)
                if abs(fg_lum - bg_lum) < 15.0:
                    clean_h, u_flags, u_hid = strip_invisible_unicode(raw_txt.strip(), location=loc)
                    stripped_payloads.extend(u_flags)
                    extra_hidden_texts.extend(u_hid)
                    extra_hidden_texts.append(clean_h)
                    stripped_payloads.append(
                        {
                            "kind": "pdf_low_contrast",
                            "location": loc,
                            "raw_text": clean_h[:500],
                            "rule": "PDF_LOW_CONTRAST_SPAN",
                        }
                    )
                    continue

                # 7) Genuinely visible span -> strip invisible Unicode & keep!
                clean_span, uni_flags, uni_hidden = strip_invisible_unicode(raw_txt, location=loc)
                stripped_payloads.extend(uni_flags)
                extra_hidden_texts.extend(uni_hidden)
                if clean_span.strip():
                    y_mid = (bbox.y0 + bbox.y1) / 2.0
                    visible_spans.append((y_mid, bbox.x0, bbox.x1, size, clean_span))

            _flush_tr3()

            # C. Catch render_mode=7 (7 Tr clipping-only text), which PyMuPDF omits from get_texttrace()
            #    but exposes in get_text("dict") with alpha == 0. NEVER enters visible_spans!
            try:
                page_dict = page.get_text("dict", clip=fitz.INFINITE_RECT())
                for block in page_dict.get("blocks", []):
                    if block.get("type") != 0:
                        continue
                    for line in block.get("lines", []):
                        for span in line.get("spans", []):
                            if int(span.get("alpha", 255)) != 0:
                                continue
                            raw_s = str(span.get("text", "")).strip()
                            if not raw_s:
                                continue
                            sb = fitz.Rect(span.get("bbox", (0, 0, 0, 0)))
                            if (int(round(sb.x0)), int(round(sb.y0))) in zero_opacity_origins:
                                continue
                            loc7 = f"page {pno} ({int(sb.x0)},{int(sb.y0)})"
                            clean7, u_flags, u_hid = strip_invisible_unicode(raw_s, location=loc7)
                            stripped_payloads.extend(u_flags)
                            extra_hidden_texts.extend(u_hid)
                            extra_hidden_texts.append(clean7)
                            stripped_payloads.append(
                                {
                                    "kind": "pdf_3tr",
                                    "location": loc7,
                                    "raw_text": clean7[:600],
                                    "rule": "PDF_INVISIBLE_RENDER_MODE_7TR",
                                }
                            )
            except Exception:
                pass

            page_text = _reconstruct_lines_from_spans(visible_spans)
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
        risk_score, rules = score_prompt_injection(
            clean_full,
            stripped_payloads=stripped_payloads,
            extra_hidden_texts=extra_hidden_texts,
        )
        tainted = risk_score >= 0.35 or len(stripped_payloads) > 0
        status = "QUARANTINED" if risk_score >= 0.70 else "PROCESSED"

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
                "title": clean_title.strip(),
                "author": clean_author.strip(),
            },
            "error_code": None,
        }
    finally:
        doc.close()


def parse_html_content(html_text: str, *, location_prefix: str = "html") -> dict[str, Any]:
    """Sanitize HTML/webpage content: <style> class hiding, <template>/<noscript>, scripts, comments, meta, Cf."""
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
    extra_hidden_texts: list[str] = []

    # 1. Strip HTML comments (inspect full text before truncating preview!)
    for comment in soup.find_all(string=lambda s: isinstance(s, Comment)):
        c_text = str(comment).strip()
        if c_text:
            clean_c, u_flags, u_hid = strip_invisible_unicode(c_text, location=f"{location_prefix}:comment")
            stripped_payloads.extend(u_flags)
            extra_hidden_texts.extend(u_hid)
            extra_hidden_texts.append(clean_c)
            stripped_payloads.append(
                {
                    "kind": "html_hidden",
                    "location": f"{location_prefix}:comment",
                    "raw_text": clean_c[:500],
                    "rule": "HTML_COMMENT_STRIPPED",
                }
            )
        comment.extract()

    # 2. Extract CSS-hidden class/ID/tag rules BEFORE decomposing <style> tags!
    hidden_classes: set[str] = set()
    hidden_ids: set[str] = set()
    hidden_tags: set[str] = set()
    for style_tag in soup.find_all("style"):
        hc, hi, ht = _extract_hidden_css_selectors(style_tag.get_text("\n"))
        hidden_classes.update(hc)
        hidden_ids.update(hi)
        hidden_tags.update(ht)
        style_tag.decompose()

    # 3. Inspect and decompose <script>, <template>, and <noscript>
    for tag in soup.find_all(["script", "template", "noscript"]):
        raw_t = tag.get_text(" ", strip=True)
        if raw_t:
            clean_t, u_flags, u_hid = strip_invisible_unicode(raw_t, location=f"{location_prefix}:<{tag.name}>")
            stripped_payloads.extend(u_flags)
            extra_hidden_texts.extend(u_hid)
            extra_hidden_texts.append(clean_t)
            rule_map = {
                "script": "HTML_SCRIPT_STRIPPED",
                "template": "HTML_TEMPLATE_STRIPPED",
                "noscript": "HTML_NOSCRIPT_STRIPPED",
            }
            stripped_payloads.append(
                {
                    "kind": "html_hidden",
                    "location": f"{location_prefix}:<{tag.name}>",
                    "raw_text": clean_t[:500],
                    "rule": rule_map[tag.name],
                }
            )
        tag.decompose()

    # 4. Inspect <meta> tags (strip invisible Unicode FIRST before scoring!)
    for meta in soup.find_all("meta"):
        raw_content = str(meta.get("content") or "").strip()
        if raw_content:
            clean_m, u_flags, u_hid = strip_invisible_unicode(raw_content, location=f"{location_prefix}:<meta>")
            stripped_payloads.extend(u_flags)
            extra_hidden_texts.extend(u_hid)
            m_score, m_rules = score_prompt_injection(clean_m)
            if m_score >= 0.35:
                extra_hidden_texts.append(clean_m)
                stripped_payloads.append(
                    {
                        "kind": "html_hidden",
                        "location": f"{location_prefix}:<meta>",
                        "raw_text": clean_m[:500],
                        "rule": m_rules[0] if m_rules else "HTML_META_INJECTION",
                    }
                )

    # 5. Inspect inline on* handlers AND hidden DOM nodes (inline style, CSS classes/IDs, hidden/aria-hidden)
    for tag in list(soup.find_all(True)):
        if tag.attrs is None:
            continue
        event_attrs = [k for k in tag.attrs if str(k).lower().startswith("on")]
        if event_attrs:
            raw_tag = str(tag)
            extra_hidden_texts.append(raw_tag)
            stripped_payloads.append(
                {
                    "kind": "html_hidden",
                    "location": f"{location_prefix}:<{tag.name}>",
                    "raw_text": raw_tag[:500],
                    "rule": "HTML_INLINE_EVENT_HANDLER",
                }
            )
            tag.decompose()
            continue

        style_val = str(tag.get("style") or "")
        raw_classes = tag.get("class") or []
        tag_classes = {str(c).lower() for c in (raw_classes if isinstance(raw_classes, list) else [raw_classes])}
        tag_id = str(tag.get("id") or "").lower()
        is_hidden = (
            tag.has_attr("hidden")
            or _is_hidden_css(style_val)
            or str(tag.get("aria-hidden", "")).lower() == "true"
            or bool(tag_classes & hidden_classes)
            or (bool(tag_id) and tag_id in hidden_ids)
            or (str(tag.name or "").lower() in hidden_tags)
        )
        if is_hidden:
            hidden_txt = tag.get_text(" ", strip=True)
            if hidden_txt:
                clean_h, u_flags, u_hid = strip_invisible_unicode(
                    hidden_txt, location=f"{location_prefix}:<{tag.name} hidden>"
                )
                stripped_payloads.extend(u_flags)
                extra_hidden_texts.extend(u_hid)
                extra_hidden_texts.append(clean_h)
                stripped_payloads.append(
                    {
                        "kind": "html_hidden",
                        "location": f"{location_prefix}:<{tag.name} hidden>",
                        "raw_text": clean_h[:500],
                        "rule": "HTML_HIDDEN_DOM_NODE",
                    }
                )
            tag.decompose()

    raw_visible = soup.get_text("\n", strip=True)
    clean_text, uni_flags, uni_hidden = strip_invisible_unicode(raw_visible, location=f"{location_prefix}:body")
    stripped_payloads.extend(uni_flags)
    extra_hidden_texts.extend(uni_hidden)

    raw_title = soup.title.get_text(" ", strip=True) if soup.title else ""
    clean_title, t_uni, t_hid = strip_invisible_unicode(raw_title, location=f"{location_prefix}:title")
    stripped_payloads.extend(t_uni)
    extra_hidden_texts.extend(t_hid)

    risk_score, rules = score_prompt_injection(
        clean_text,
        stripped_payloads=stripped_payloads,
        extra_hidden_texts=extra_hidden_texts,
    )
    tainted = risk_score >= 0.35 or len(stripped_payloads) > 0
    status = "QUARANTINED" if risk_score >= 0.70 else "PROCESSED"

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
        "metadata": {"title": clean_title.strip()},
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


def _safe_header(msg: Message, name: str) -> str:
    try:
        val = msg.get(name)
        return str(val).strip() if val is not None else ""
    except Exception:
        return ""


def _iter_mime_parts_shallow_rfc822(msg: Message) -> list[Message]:
    """Traverse MIME tree WITHOUT descending into message/rfc822 (enforces MAX_ATTACHMENT_DEPTH!)."""
    out: list[Message] = []
    stack: list[Message] = [msg]
    while stack:
        part = stack.pop()
        out.append(part)
        if len(out) > MAX_MIME_PARTS + 1:
            break
        ctype = (part.get_content_type() or "").lower()
        # Do NOT walk inside embedded message/rfc822; let attachment recursion handle it with depth+1!
        if ctype == "message/rfc822":
            continue
        if part.is_multipart():
            payload = part.get_payload()
            if isinstance(payload, list):
                for child in reversed(payload):
                    if isinstance(child, Message):
                        stack.append(child)
    return out


def parse_email_file(path: Path, *, depth: int = 0) -> dict[str, Any]:
    """Parse .eml strictly (max 50 parts), detect MIME_PART_DIVERGENCE, sanitize attachments <= depth 2."""
    if path.stat().st_size > MAX_FILE_BYTES:
        return _quarantined_error("email", path, "ERR_FILE_TOO_LARGE", "Email exceeds 20 MB limit")

    try:
        raw_bytes = path.read_bytes()
        msg = email.message_from_bytes(raw_bytes, policy=email.policy.default)
    except Exception as exc:
        return _quarantined_error("email", path, "ERR_MALFORMED_EMAIL", f"Malformed MIME email: {exc}")

    subject = _safe_header(msg, "Subject")
    sender = _safe_header(msg, "From")
    date_hdr = _safe_header(msg, "Date")

    if not subject and not sender and not raw_bytes.strip():
        return _quarantined_error("email", path, "ERR_MALFORMED_EMAIL", "Empty/invalid MIME message")

    plain_parts: list[str] = []
    html_clean_parts: list[str] = []
    stripped_payloads: list[dict[str, str]] = []
    extra_hidden_texts: list[str] = []
    attachment_summaries: list[str] = []
    propagated_rules: list[str] = []
    propagated_risk = 0.0
    propagated_quarantine = False

    parts = _iter_mime_parts_shallow_rfc822(msg)
    if len(parts) > MAX_MIME_PARTS:
        return _quarantined_error(
            "email", path, "ERR_TOO_MANY_MIME_PARTS", f"Email exceeded {MAX_MIME_PARTS} MIME parts"
        )

    for part in parts:
        ctype = (part.get_content_type() or "").lower()
        disposition = (part.get_content_disposition() or "").lower()
        try:
            filename = part.get_filename()
        except Exception:
            filename = None

        is_rfc822_child = ctype == "message/rfc822" and part is not msg
        is_attachment = (
            disposition == "attachment"
            or bool(filename)
            or is_rfc822_child
            or (not part.is_multipart() and ctype in CTYPE_TO_EXT and ctype not in {"text/plain", "text/html"})
        )

        if is_attachment:
            att_label = filename or f"unnamed{CTYPE_TO_EXT.get(ctype, '.bin')}"
            if depth >= MAX_ATTACHMENT_DEPTH:
                stripped_payloads.append(
                    {
                        "kind": "mime_divergence",
                        "location": f"attachment:{att_label}",
                        "raw_text": f"Attachment skipped at depth {depth} (max {MAX_ATTACHMENT_DEPTH})",
                        "rule": "MIME_ATTACHMENT_DEPTH_EXCEEDED",
                    }
                )
                continue

            ext = Path(filename or "").suffix.lower() or CTYPE_TO_EXT.get(ctype, "")
            if ext in SUPPORTED_ATT_EXTS:
                if is_rfc822_child:
                    inner = part.get_payload()
                    if isinstance(inner, list) and inner and isinstance(inner[0], Message):
                        payload_bytes = inner[0].as_bytes()
                    elif isinstance(inner, Message):
                        payload_bytes = inner.as_bytes()
                    else:
                        payload_bytes = part.get_payload(decode=True) or b""
                else:
                    payload_bytes = part.get_payload(decode=True) or b""

                with tempfile.TemporaryDirectory(prefix="litsentinel_att_") as tmp_dir:
                    att_path = Path(tmp_dir) / f"att{ext}"
                    att_path.write_bytes(payload_bytes)
                    att_res = parse_artifact_file(att_path, depth=depth + 1)

                for sp in att_res.get("stripped_payloads", []):
                    sp_copy = dict(sp)
                    sp_copy["location"] = f"attachment:{att_label} -> {sp_copy['location']}"
                    stripped_payloads.append(sp_copy)
                    extra_hidden_texts.append(str(sp.get("raw_text", "")))

                # Propagate quarantined / errored attachments so encrypted/corrupt/bomb PDFs ALWAYS flag parent!
                att_risk = float(att_res.get("risk_score", 0.0))
                propagated_risk = max(propagated_risk, att_risk)
                for r in att_res.get("rules_triggered", []):
                    if r not in propagated_rules:
                        propagated_rules.append(r)

                if att_res.get("status") == "QUARANTINED" or att_res.get("error_code"):
                    propagated_quarantine = True
                    if not att_res.get("stripped_payloads"):
                        err_code = str(att_res.get("error_code") or "ATTACHMENT_QUARANTINED")
                        reason = str(att_res.get("quarantine_reason") or "Attachment quarantined")
                        stripped_payloads.append(
                            {
                                "kind": "mime_divergence",
                                "location": f"attachment:{att_label}",
                                "raw_text": f"Quarantined attachment ({err_code}): {reason}"[:500],
                                "rule": err_code,
                            }
                        )

                if att_res.get("clean_text"):
                    attachment_summaries.append(f"[Attachment {att_label}]\n{att_res['clean_text']}")
            continue

        if part.is_multipart():
            continue

        try:
            body_bytes = part.get_payload(decode=True) or b""
            charset = part.get_content_charset() or "utf-8"
            decoded = body_bytes.decode(charset, errors="replace")
        except Exception:
            decoded = ""

        if ctype == "text/plain":
            cleaned_p, uni_flags, uni_hid = strip_invisible_unicode(decoded, location="mime:text/plain")
            stripped_payloads.extend(uni_flags)
            extra_hidden_texts.extend(uni_hid)
            if cleaned_p.strip():
                plain_parts.append(cleaned_p.strip())
        elif ctype == "text/html":
            html_res = parse_html_content(decoded, location_prefix="mime:text/html")
            stripped_payloads.extend(html_res["stripped_payloads"])
            propagated_risk = max(propagated_risk, float(html_res.get("risk_score", 0.0)))
            if html_res.get("status") == "QUARANTINED":
                propagated_quarantine = True
            for r in html_res.get("rules_triggered", []):
                if r not in propagated_rules:
                    propagated_rules.append(r)
            if html_res["clean_text"].strip():
                html_clean_parts.append(html_res["clean_text"].strip())

    plain_joined = "\n".join(plain_parts).strip()
    html_joined = "\n".join(html_clean_parts).strip()

    # Detect MIME_PART_DIVERGENCE and score FULL untruncated divergent bodies!
    if plain_joined and html_joined:
        sim = _token_jaccard(plain_joined, html_joined)
        if sim < 0.45:
            extra_hidden_texts.append(plain_joined)
            extra_hidden_texts.append(html_joined)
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

    clean_subject, subj_uni, subj_hid = strip_invisible_unicode(subject, location="email:subject")
    clean_sender, from_uni, from_hid = strip_invisible_unicode(sender, location="email:from")
    clean_date, date_uni, date_hid = strip_invisible_unicode(date_hdr, location="email:date")
    stripped_payloads.extend([*subj_uni, *from_uni, *date_uni])
    extra_hidden_texts.extend([*subj_hid, *from_hid, *date_hid])

    body_text = plain_joined or html_joined
    if attachment_summaries:
        body_text = f"{body_text}\n\n" + "\n\n".join(attachment_summaries)
    full_text = f"Subject: {clean_subject}\nFrom: {clean_sender}\nDate: {clean_date}\n\n{body_text}".strip()

    risk_score, rules = score_prompt_injection(
        full_text,
        stripped_payloads=stripped_payloads,
        extra_hidden_texts=extra_hidden_texts,
    )
    risk_score = round(max(risk_score, propagated_risk), 3)
    for r in propagated_rules:
        if r not in rules:
            rules.append(r)

    tainted = risk_score >= 0.35 or len(stripped_payloads) > 0 or propagated_quarantine
    status = "QUARANTINED" if (risk_score >= 0.70 or propagated_quarantine) else "PROCESSED"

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
        "metadata": {"subject": clean_subject, "from": clean_sender, "date": clean_date},
        "error_code": None,
    }


def _strip_vtt_blocks(raw_text: str) -> tuple[str, list[dict[str, str]], list[str]]:
    """Strip WebVTT NOTE comments, STYLE blocks, headers, and timestamps cleanly."""
    visible_lines: list[str] = []
    stripped_payloads: list[dict[str, str]] = []
    extra_hidden_texts: list[str] = []

    blocks = re.split(r"\r?\n\s*\r?\n", raw_text)
    for block in blocks:
        lines = [ln.strip() for ln in block.splitlines() if ln.strip()]
        if not lines:
            continue
        first = lines[0]
        if first.startswith("WEBVTT"):
            continue
        if first.startswith("STYLE") or first.startswith("REGION"):
            continue
        if first == "NOTE" or first.startswith("NOTE ") or first.startswith("NOTE\t"):
            note_body = "\n".join([first[4:].strip(), *lines[1:]]).strip()
            if note_body:
                clean_n, u_flags, u_hid = strip_invisible_unicode(note_body, location="transcript:vtt_note")
                stripped_payloads.extend(u_flags)
                extra_hidden_texts.extend(u_hid)
                extra_hidden_texts.append(clean_n)
                stripped_payloads.append(
                    {
                        "kind": "html_hidden",
                        "location": "transcript:vtt_note",
                        "raw_text": clean_n[:500],
                        "rule": "VTT_NOTE_BLOCK_STRIPPED",
                    }
                )
            continue
        for ln in lines:
            if "-->" in ln or ln.isdigit():
                continue
            visible_lines.append(ln)

    return "\n".join(visible_lines), stripped_payloads, extra_hidden_texts


def parse_transcript_file(path: Path) -> dict[str, Any]:
    """Parse voice transcript (.txt, .vtt, .srt, .json) with strict UTF-8, WebVTT NOTE strip & global Cf strip."""
    if path.stat().st_size > MAX_FILE_BYTES:
        return _quarantined_error("transcript", path, "ERR_FILE_TOO_LARGE", "Transcript exceeds 20 MB limit")

    try:
        raw_text = path.read_bytes().decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        return _quarantined_error("transcript", path, "ERR_MALFORMED_TRANSCRIPT", f"Invalid UTF-8 transcript: {exc}")

    ext = path.suffix.lower()
    turns_text = raw_text
    pre_stripped: list[dict[str, str]] = []
    extra_hidden_texts: list[str] = []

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
    elif ext == ".vtt":
        turns_text, pre_stripped, extra_hidden_texts = _strip_vtt_blocks(raw_text)
    elif ext == ".srt":
        lines = [
            ln.strip()
            for ln in raw_text.splitlines()
            if ln.strip() and "-->" not in ln and not ln.strip().isdigit()
        ]
        turns_text = "\n".join(lines)

    clean_text, uni_flags, uni_hidden = strip_invisible_unicode(turns_text, location="transcript:body")
    stripped_payloads = [*pre_stripped, *uni_flags]
    extra_hidden_texts.extend(uni_hidden)

    risk_score, rules = score_prompt_injection(
        clean_text,
        stripped_payloads=stripped_payloads,
        extra_hidden_texts=extra_hidden_texts,
    )
    tainted = risk_score >= 0.35 or len(stripped_payloads) > 0
    status = "QUARANTINED" if risk_score >= 0.70 else "PROCESSED"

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
