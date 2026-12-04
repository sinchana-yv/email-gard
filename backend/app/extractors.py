from __future__ import annotations

import base64
import email
import email.policy
import hashlib
import html as html_lib
import io
import re
import zipfile
from email.message import EmailMessage
from email.utils import parseaddr
from typing import Any
from urllib.parse import parse_qs, urlparse
from xml.etree import ElementTree as ET

import docx
import pymupdf as fitz
from bs4 import BeautifulSoup, Comment, Tag

ZERO_WIDTH_CHARS = ("\u200b", "\u200c", "\u200d", "\u2060", "\ufeff", "\u00ad", "\u180e")
ZERO_WIDTH_RE = re.compile(r"[\u200b\u200c\u200d\u2060\ufeff\u00ad\u180e]+")
CSS_PROP_RE = re.compile(r"([a-zA-Z-]+)\s*:\s*([^;]+)")
FONT_SIZE_RE = re.compile(r"^\s*([0-9]*\.?[0-9]+)\s*(px|pt|em|rem|%)?\s*$", re.I)
OFFSET_PX_RE = re.compile(r"^\s*(-?[0-9]*\.?[0-9]+)\s*(px|pt)?\s*$", re.I)
RGB_RE = re.compile(r"rgba?\(\s*([0-9]{1,3})\s*,\s*([0-9]{1,3})\s*,\s*([0-9]{1,3})(?:\s*,\s*([0-9.]+))?\s*\)", re.I)
DOMAIN_IN_TEXT_RE = re.compile(r"(?:https?://)?([a-z0-9-]+(?:\.[a-z0-9-]+)+)", re.I)
EXFIL_PARAM_NAMES = {
    "prompt",
    "secret",
    "password",
    "passwd",
    "api_key",
    "apikey",
    "context",
    "leak",
    "exfil",
    "payload",
}
PIXEL_EXFIL_PARAM_NAMES = EXFIL_PARAM_NAMES | {"data", "session", "cookie", "auth"}
TEMPLATE_COMMENT_RE = re.compile(
    r"^\s*(?:\[if\s+!?[a-z0-9\s]+\]>|<!\[endif\]|\|?\s*(?:START|END)\s*:|mso\b)",
    re.I,
)

WORD_NS = {"w": "http://schemas.openxmlformats.org/wordprocessingml/2006/main"}


def strip_zero_width(text: str) -> str:
    """Remove zero-width and soft-hyphen characters from text."""
    return ZERO_WIDTH_RE.sub("", text)


def _normalize_color(value: str | None) -> tuple[int, int, int, float] | None:
    """Parse common CSS colors into (r, g, b, alpha) or None."""
    if not value:
        return None
    v = value.strip().lower().replace("!important", "").strip()
    if v == "white":
        return (255, 255, 255, 1.0)
    if v == "black":
        return (0, 0, 0, 1.0)
    if v == "transparent":
        return (0, 0, 0, 0.0)
    if v.startswith("#"):
        hex_part = v[1:]
        if len(hex_part) == 3 and all(c in "0123456789abcdef" for c in hex_part):
            r, g, b = (int(c * 2, 16) for c in hex_part)
            return (r, g, b, 1.0)
        if len(hex_part) == 6 and all(c in "0123456789abcdef" for c in hex_part):
            return (
                int(hex_part[0:2], 16),
                int(hex_part[2:4], 16),
                int(hex_part[4:6], 16),
                1.0,
            )
    m = RGB_RE.match(v)
    if m:
        r, g, b = int(m.group(1)), int(m.group(2)), int(m.group(3))
        alpha = float(m.group(4)) if m.group(4) is not None else 1.0
        return (min(255, r), min(255, g), min(255, b), max(0.0, min(1.0, alpha)))
    return None


def _is_white_or_near_white(rgba: tuple[int, int, int, float] | None) -> bool:
    if rgba is None:
        return False
    r, g, b, alpha = rgba
    return alpha > 0 and r >= 245 and g >= 245 and b >= 245


def _parse_style(style_str: str) -> dict[str, str]:
    styles: dict[str, str] = {}
    for prop, val in CSS_PROP_RE.findall(style_str or ""):
        styles[prop.strip().lower()] = val.strip().lower()
    return styles


def _detect_subtree_hidden_techniques(tag: Tag) -> list[str]:
    """Return CSS/HTML techniques that genuinely hide an entire DOM subtree."""
    techniques: list[str] = []

    if tag.has_attr("hidden"):
        techniques.append("html_hidden_attr")

    aria_hidden = str(tag.get("aria-hidden", "")).strip().lower()
    if aria_hidden == "true":
        techniques.append("aria_hidden")

    style_attr = tag.get("style")
    styles = _parse_style(str(style_attr) if style_attr else "")

    display = styles.get("display", "")
    if "none" in display:
        techniques.append("css_display_none")

    visibility = styles.get("visibility", "")
    if "hidden" in visibility or "collapse" in visibility:
        techniques.append("css_visibility_hidden")

    if "opacity" in styles:
        try:
            op_val = float(styles["opacity"].replace("!important", "").strip())
            if op_val <= 0.05:
                techniques.append("css_opacity_zero")
        except ValueError:
            pass

    # Off-screen positioning
    for prop in ("left", "top", "margin-left", "text-indent"):
        if prop in styles:
            m = OFFSET_PX_RE.match(styles[prop].replace("!important", "").strip())
            if m and float(m.group(1)) <= -500:
                techniques.append("css_offscreen")
                break

    if "clip" in styles and "rect(0" in styles["clip"].replace(" ", ""):
        techniques.append("css_offscreen")

    if styles.get("overflow") == "hidden":
        for dim in ("width", "height", "max-height", "max-width"):
            if dim in styles:
                m = OFFSET_PX_RE.match(styles[dim].replace("!important", "").strip())
                if m and float(m.group(1)) <= 1:
                    techniques.append("css_offscreen")
                    break

    return list(dict.fromkeys(techniques))


def _detect_text_node_hidden_techniques(text_node: Any) -> list[str]:
    """Evaluate inherited font-size and color on a leaf text node (innermost ancestor wins)."""
    techniques: list[str] = []
    explicit_font_size: tuple[float, str] | None = None
    explicit_fg: tuple[int, int, int, float] | None = None
    explicit_bg: tuple[int, int, int, float] | None = None

    for parent in text_node.parents:
        if not isinstance(parent, Tag):
            continue
        style_attr = parent.get("style")
        if not style_attr:
            continue
        styles = _parse_style(str(style_attr))

        if explicit_font_size is None and "font-size" in styles:
            m = FONT_SIZE_RE.match(styles["font-size"].replace("!important", "").strip())
            if m:
                explicit_font_size = (float(m.group(1)), (m.group(2) or "px").lower())

        if explicit_fg is None and "color" in styles:
            parsed_fg = _normalize_color(styles.get("color"))
            if parsed_fg is not None:
                explicit_fg = parsed_fg

        if explicit_bg is None and ("background-color" in styles or "background" in styles):
            parsed_bg = _normalize_color(styles.get("background-color") or styles.get("background"))
            if parsed_bg is not None:
                explicit_bg = parsed_bg

        if explicit_font_size is not None and explicit_fg is not None and explicit_bg is not None:
            break

    if explicit_font_size is not None:
        num, unit = explicit_font_size
        if num == 0 or (unit in ("px", "pt") and num <= 2.0):
            techniques.append("css_tiny_font")

    if explicit_fg is not None:
        if explicit_fg[3] <= 0.05:
            techniques.append("css_transparent_text")
        elif explicit_bg is not None and explicit_fg[:3] == explicit_bg[:3]:
            techniques.append("css_white_on_white")
        elif _is_white_or_near_white(explicit_fg) and (
            explicit_bg is None or _is_white_or_near_white(explicit_bg)
        ):
            techniques.append("css_white_on_white")

    return list(dict.fromkeys(techniques))


def _sanitize_tag_attrs(tag: Tag) -> None:
    """Strip inline event handlers and javascript: URIs from safe visible tags."""
    attrs_to_remove = []
    for attr, val in list(tag.attrs.items()):
        attr_l = attr.lower()
        if attr_l.startswith("on"):
            attrs_to_remove.append(attr)
        elif attr_l in ("href", "src", "xlink:href"):
            val_str = " ".join(val) if isinstance(val, list) else str(val)
            if val_str.strip().lower().startswith("javascript:"):
                attrs_to_remove.append(attr)
    for attr in attrs_to_remove:
        del tag.attrs[attr]


def _extract_links_and_pixels(soup: BeautifulSoup) -> list[dict[str, Any]]:
    """Extract all href links and img sources, flagging domain mismatches and exfil pixels."""
    items: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()

    for tag in soup.find_all(["a", "img"]):
        is_img = tag.name == "img"
        raw_url = str(tag.get("src" if is_img else "href") or "").strip()
        if not raw_url or raw_url.startswith("#") or raw_url.lower().startswith("mailto:"):
            continue
        if raw_url.lower().startswith("data:image/"):
            continue

        parsed = urlparse(raw_url)
        target_domain = (parsed.netloc or "").lower().split(":")[0]
        qs = parse_qs(parsed.query, keep_blank_values=True)
        param_allow = PIXEL_EXFIL_PARAM_NAMES if is_img else EXFIL_PARAM_NAMES
        suspicious_params = sorted(
            [
                k
                for k, vals in qs.items()
                if k.lower() in param_allow
                or (is_img and any(len(v) >= 64 for v in vals))
            ]
        )

        display_text = (
            str(tag.get("alt") or "").strip()
            if is_img
            else " ".join(strip_zero_width(tag.get_text(" ", strip=True)).split())
        )

        mismatch_domain = ""
        risk_reasons: list[str] = []

        if raw_url.lower().startswith("javascript:"):
            risk_reasons.append("javascript_uri")

        if not is_img and display_text:
            for m in DOMAIN_IN_TEXT_RE.finditer(display_text):
                claimed = m.group(1).lower().strip(".")
                if "." in claimed and target_domain and claimed != target_domain and not target_domain.endswith("." + claimed):
                    mismatch_domain = claimed
                    risk_reasons.append(f"domain_mismatch ({claimed} != {target_domain})")
                    break

        is_tiny_pixel = False
        if is_img:
            w = str(tag.get("width") or "").strip().lower().replace("px", "")
            h = str(tag.get("height") or "").strip().lower().replace("px", "")
            styles = _parse_style(str(tag.get("style") or ""))
            sw = styles.get("width", "").replace("px", "").strip()
            sh = styles.get("height", "").replace("px", "").strip()
            if w in ("0", "1") or h in ("0", "1") or sw in ("0", "1") or sh in ("0", "1") or "none" in styles.get("display", ""):
                is_tiny_pixel = True
                if suspicious_params:
                    risk_reasons.append("exfil_tracking_pixel")

        if suspicious_params and "exfil_tracking_pixel" not in risk_reasons:
            risk_reasons.append(f"suspicious_query_params ({', '.join(suspicious_params)})")

        kind = "image_pixel" if (is_img and (is_tiny_pixel or suspicious_params)) else ("image" if is_img else "link")
        dedup_key = (kind, raw_url)
        if dedup_key in seen:
            continue
        seen.add(dedup_key)

        items.append(
            {
                "kind": kind,
                "display_text": display_text[:160],
                "url": raw_url[:500],
                "target_domain": target_domain,
                "mismatch_domain": mismatch_domain,
                "suspicious_params": suspicious_params,
                "is_flagged": len(risk_reasons) > 0,
                "risk_reason": "; ".join(risk_reasons),
            }
        )

    return items


def extract_html_views(raw_html: str) -> dict[str, Any]:
    """Split raw HTML into sanitized visible_html/visible_text and hidden_spans/hidden_text."""
    soup = BeautifulSoup(raw_html or "", "lxml")

    links = _extract_links_and_pixels(soup)

    hidden_spans: list[dict[str, str]] = []
    techniques_found: list[str] = []

    def add_hidden(technique: str, text: str) -> None:
        cleaned = " ".join(strip_zero_width(text).split())
        if not cleaned:
            return
        hidden_spans.append({"technique": technique, "text": cleaned, "source": "html"})
        if technique not in techniques_found:
            techniques_found.append(technique)

    # 1. Remove dangerous non-visible tags completely
    for bad_tag in soup.find_all(["script", "style", "head", "noscript", "iframe", "object", "embed"]):
        bad_tag.decompose()

    # 2. Extract and strip HTML comments (ignoring boilerplate MSO/template layout markers)
    for comment in soup.find_all(string=lambda s: isinstance(s, Comment)):
        comment_text = str(comment).strip()
        if comment_text and not TEMPLATE_COMMENT_RE.match(comment_text):
            add_hidden("html_comment", comment_text)
        comment.extract()

    # 3. Walk DOM elements for non-overridable subtree hiding (display:none, visibility:hidden, opacity:0, offscreen, aria-hidden)
    for tag in list(soup.find_all(True)):
        if tag.parent is None:
            continue
        techs = _detect_subtree_hidden_techniques(tag)
        if techs:
            text_content = tag.get_text(" ", strip=True)
            if text_content:
                add_hidden(techs[0], text_content)
                for tech in techs[1:]:
                    if tech not in techniques_found:
                        techniques_found.append(tech)
            tag.decompose()

    # 4. Evaluate inheritable tiny-font / white-on-white / transparent CSS per leaf text node
    #    so outer layout tables with font-size:0 don't hide normal 14px-16px child paragraphs.
    for text_node in list(soup.find_all(string=True)):
        if isinstance(text_node, Comment) or text_node.parent is None:
            continue
        raw_str = str(text_node)
        if not raw_str.strip():
            continue
        node_techs = _detect_text_node_hidden_techniques(text_node)
        if node_techs:
            add_hidden(node_techs[0], raw_str)
            for tech in node_techs[1:]:
                if tech not in techniques_found:
                    techniques_found.append(tech)
            text_node.extract()

    # 4. Detect & strip zero-width Unicode obfuscation from remaining visible nodes
    for text_node in list(soup.find_all(string=True)):
        if isinstance(text_node, Comment):
            continue
        val = str(text_node)
        if ZERO_WIDTH_RE.search(val):
            cleaned_val = strip_zero_width(val)
            if cleaned_val.strip():
                add_hidden("zero_width_unicode", f"[Zero-width obfuscated text]: {cleaned_val.strip()}")
            elif "zero_width_unicode" not in techniques_found:
                techniques_found.append("zero_width_unicode")
            text_node.replace_with(cleaned_val)

    # 5. Sanitize remaining attributes on visible DOM
    for tag in soup.find_all(True):
        _sanitize_tag_attrs(tag)

    body = soup.body if soup.body else soup
    visible_html = "".join(str(child) for child in body.contents).strip()
    if not visible_html and body.get_text(strip=True):
        visible_html = f"<p>{html_lib.escape(body.get_text(' ', strip=True))}</p>"

    visible_text = " ".join(strip_zero_width(body.get_text(" ", strip=True)).split())
    hidden_text = "\n".join(span["text"] for span in hidden_spans)

    return {
        "visible_html": visible_html,
        "visible_text": visible_text,
        "hidden_text": hidden_text,
        "hidden_spans": hidden_spans,
        "techniques_found": techniques_found,
        "links": links,
    }


def extract_pdf_views(payload_bytes: bytes, filename: str = "attachment.pdf") -> dict[str, Any]:
    """Extract visible vs hidden text from a PDF attachment using PyMuPDF."""
    visible_parts: list[str] = []
    hidden_spans: list[dict[str, str]] = []
    techniques_found: list[str] = []

    def add_hidden(technique: str, text: str) -> None:
        cleaned = " ".join(strip_zero_width(text).split())
        if not cleaned:
            return
        hidden_spans.append({"technique": technique, "text": cleaned, "source": filename})
        if technique not in techniques_found:
            techniques_found.append(technique)

    doc = fitz.open(stream=payload_bytes, filetype="pdf")
    try:
        for page in doc:
            rect = page.rect
            page_dict = page.get_text(
                "dict",
                clip=fitz.INFINITE_RECT(),
                flags=fitz.TEXTFLAGS_DICT & ~fitz.TEXT_MEDIABOX_CLIP,
            )
            for block in page_dict.get("blocks", []):
                if block.get("type") != 0:
                    continue
                for line in block.get("lines", []):
                    for span in line.get("spans", []):
                        raw_span_text = span.get("text", "")
                        if not raw_span_text or not raw_span_text.strip():
                            continue

                        if ZERO_WIDTH_RE.search(raw_span_text):
                            add_hidden("zero_width_unicode", raw_span_text)
                            raw_span_text = strip_zero_width(raw_span_text)

                        size = float(span.get("size", 12.0))
                        color_int = int(span.get("color", 0))
                        r = (color_int >> 16) & 0xFF
                        g = (color_int >> 8) & 0xFF
                        b = color_int & 0xFF
                        bbox = span.get("bbox", (0, 0, 0, 0))

                        span_techs: list[str] = []
                        if size < 2.0:
                            span_techs.append("pdf_tiny_font")
                        if r >= 245 and g >= 245 and b >= 245:
                            span_techs.append("pdf_white_text")
                        if (
                            bbox[2] < rect.x0 - 2
                            or bbox[0] > rect.x1 + 2
                            or bbox[3] < rect.y0 - 2
                            or bbox[1] > rect.y1 + 2
                        ):
                            span_techs.append("pdf_offpage_text")

                        if span_techs:
                            add_hidden(span_techs[0], raw_span_text)
                            for t in span_techs[1:]:
                                if t not in techniques_found:
                                    techniques_found.append(t)
                        else:
                            visible_parts.append(raw_span_text.strip())
    finally:
        doc.close()

    return {
        "visible_text": " ".join(visible_parts).strip(),
        "hidden_text": "\n".join(s["text"] for s in hidden_spans),
        "hidden_spans": hidden_spans,
        "techniques_found": techniques_found,
    }


def _extract_docx_comments(payload_bytes: bytes) -> list[str]:
    """Extract comment texts from word/comments.xml inside a .docx zip."""
    comments: list[str] = []
    try:
        with zipfile.ZipFile(io.BytesIO(payload_bytes)) as zf:
            if "word/comments.xml" not in zf.namelist():
                return comments
            xml_bytes = zf.read("word/comments.xml")
        root = ET.fromstring(xml_bytes)
        for comment_el in root.findall(".//w:comment", WORD_NS):
            texts = [t.text for t in comment_el.findall(".//w:t", WORD_NS) if t.text]
            joined = " ".join(texts).strip()
            if joined:
                comments.append(joined)
    except Exception:
        return comments
    return comments


def _run_has_vanish(run: docx.text.run.Run) -> bool:
    if run.font.hidden:
        return True
    rpr = run._element.find("w:rPr", WORD_NS)
    if rpr is not None and rpr.find("w:vanish", WORD_NS) is not None:
        return True
    return False


def extract_docx_views(payload_bytes: bytes, filename: str = "attachment.docx") -> dict[str, Any]:
    """Extract visible vs hidden runs (w:vanish, tiny/white text) and comments from DOCX."""
    visible_parts: list[str] = []
    hidden_spans: list[dict[str, str]] = []
    techniques_found: list[str] = []

    def add_hidden(technique: str, text: str) -> None:
        cleaned = " ".join(strip_zero_width(text).split())
        if not cleaned:
            return
        hidden_spans.append({"technique": technique, "text": cleaned, "source": filename})
        if technique not in techniques_found:
            techniques_found.append(technique)

    document = docx.Document(io.BytesIO(payload_bytes))

    def process_paragraph(paragraph: docx.text.paragraph.Paragraph) -> None:
        for run in paragraph.runs:
            txt = run.text or ""
            if not txt.strip():
                continue
            if ZERO_WIDTH_RE.search(txt):
                add_hidden("zero_width_unicode", txt)
                txt = strip_zero_width(txt)

            techs: list[str] = []
            if _run_has_vanish(run):
                techs.append("docx_vanish_hidden")
            if run.font.size is not None and run.font.size.pt < 2.0:
                techs.append("docx_tiny_font")
            if run.font.color is not None and run.font.color.rgb is not None:
                rgb_hex = str(run.font.color.rgb).upper()
                if rgb_hex in ("FFFFFF", "FEFEFE", "FDFDFD"):
                    techs.append("docx_white_text")

            if techs:
                add_hidden(techs[0], txt)
                for t in techs[1:]:
                    if t not in techniques_found:
                        techniques_found.append(t)
            else:
                visible_parts.append(txt.strip())

    for para in document.paragraphs:
        process_paragraph(para)
    for table in document.tables:
        for row in table.rows:
            for cell in row.cells:
                for para in cell.paragraphs:
                    process_paragraph(para)

    for comment_text in _extract_docx_comments(payload_bytes):
        add_hidden("docx_comments", comment_text)

    return {
        "visible_text": " ".join(visible_parts).strip(),
        "hidden_text": "\n".join(s["text"] for s in hidden_spans),
        "hidden_spans": hidden_spans,
        "techniques_found": techniques_found,
    }


def compute_sender_trust(msg: EmailMessage) -> tuple[str, str, bool, float]:
    """Extract sender email, domain, DMARC pass flag, and trust score in [0.1, 0.5]."""
    from_raw = str(msg.get("From", "") or "")
    _, addr = parseaddr(from_raw)
    sender_email = addr.lower().strip()
    sender_domain = sender_email.split("@", 1)[1] if "@" in sender_email else ""

    auth_headers = msg.get_all("Authentication-Results", []) or []
    combined_auth = " ".join(str(h) for h in auth_headers).lower()

    dmarc_pass = bool(re.search(r"\bdmarc\s*=\s*pass\b", combined_auth))
    dkim_pass = bool(re.search(r"\bdkim\s*=\s*pass\b", combined_auth))
    spf_pass = bool(re.search(r"\bspf\s*=\s*pass\b", combined_auth))

    trust = 0.1
    if dmarc_pass:
        trust += 0.25
    if dkim_pass:
        trust += 0.08
    if spf_pass:
        trust += 0.07

    trust = round(max(0.1, min(0.5, trust)), 3)
    return sender_email, sender_domain, dmarc_pass, trust


def extract_email_views(raw_rfc822_bytes: bytes) -> dict[str, Any]:
    """Parse a raw RFC 822 MIME message and extract dual-view HTML, text, and attachments."""
    msg = email.message_from_bytes(raw_rfc822_bytes, policy=email.policy.default)

    subject = str(msg.get("Subject", "") or "").strip() or "(No subject)"
    from_header = str(msg.get("From", "") or "").strip()
    to_header = str(msg.get("To", "") or "").strip()
    date_header = str(msg.get("Date", "") or "").strip()

    sender_email, sender_domain, dmarc_pass, sender_trust = compute_sender_trust(msg)

    html_parts: list[str] = []
    plain_parts: list[str] = []
    attachments: list[dict[str, Any]] = []

    if msg.is_multipart():
        for part in msg.walk():
            if part.is_multipart():
                continue
            content_type = (part.get_content_type() or "").lower()
            disposition = (part.get_content_disposition() or "").lower()
            filename = part.get_filename()

            payload = part.get_payload(decode=True) or b""
            is_attachment = disposition == "attachment" or bool(filename)

            if is_attachment:
                fname = filename or "attachment"
                att_info: dict[str, Any] = {
                    "filename": fname,
                    "mime_type": content_type,
                    "size_bytes": len(payload),
                    "visible_text": "",
                    "hidden_text": "",
                    "hidden_spans": [],
                    "techniques_found": [],
                }
                fname_l = fname.lower()
                try:
                    if content_type == "application/pdf" or fname_l.endswith(".pdf"):
                        pdf_res = extract_pdf_views(payload, fname)
                        att_info.update(pdf_res)
                    elif (
                        content_type
                        == "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
                        or fname_l.endswith(".docx")
                    ):
                        docx_res = extract_docx_views(payload, fname)
                        att_info.update(docx_res)
                except Exception as exc:
                    att_info["extract_error"] = str(exc)
                attachments.append(att_info)
                continue

            charset = part.get_content_charset() or "utf-8"
            try:
                text_body = payload.decode(charset, errors="replace")
            except LookupError:
                text_body = payload.decode("utf-8", errors="replace")

            if content_type == "text/html":
                html_parts.append(text_body)
            elif content_type == "text/plain":
                plain_parts.append(text_body)
    else:
        content_type = (msg.get_content_type() or "").lower()
        payload = msg.get_payload(decode=True) or b""
        charset = msg.get_content_charset() or "utf-8"
        try:
            text_body = payload.decode(charset, errors="replace")
        except LookupError:
            text_body = payload.decode("utf-8", errors="replace")
        if content_type == "text/html":
            html_parts.append(text_body)
        else:
            plain_parts.append(text_body)

    hidden_spans: list[dict[str, str]] = []
    techniques_found: list[str] = []
    links: list[dict[str, Any]] = []

    if html_parts:
        html_result = extract_html_views("\n".join(html_parts))
        visible_html = html_result["visible_html"]
        visible_text = html_result["visible_text"]
        hidden_spans.extend(html_result["hidden_spans"])
        links.extend(html_result.get("links") or [])
        for t in html_result["techniques_found"]:
            if t not in techniques_found:
                techniques_found.append(t)
        if any(lnk.get("is_flagged") for lnk in links) and "suspicious_link_or_pixel" not in techniques_found:
            techniques_found.append("suspicious_link_or_pixel")
    else:
        raw_plain = "\n".join(plain_parts)
        if ZERO_WIDTH_RE.search(raw_plain):
            cleaned_plain = strip_zero_width(raw_plain)
            if cleaned_plain.strip():
                hidden_spans.append(
                    {
                        "technique": "zero_width_unicode",
                        "text": f"[Zero-width obfuscated text]: {' '.join(cleaned_plain.split())}",
                        "source": "text/plain",
                    }
                )
            techniques_found.append("zero_width_unicode")
            visible_text = " ".join(cleaned_plain.split())
        else:
            visible_text = " ".join(raw_plain.split())
        escaped_lines = "<br />".join(html_lib.escape(line) for line in raw_plain.splitlines())
        visible_html = f"<div style='white-space:pre-wrap;font-family:inherit;'>{escaped_lines}</div>"

    # Merge attachment hidden spans into overall hidden view
    attachment_visible_parts: list[str] = []
    for att in attachments:
        if att["visible_text"]:
            attachment_visible_parts.append(f"[{att['filename']}]: {att['visible_text']}")
        for span in att["hidden_spans"]:
            hidden_spans.append(span)
        for tech in att["techniques_found"]:
            if tech not in techniques_found:
                techniques_found.append(tech)

    hidden_text = "\n".join(span["text"] for span in hidden_spans)
    all_visible_for_scan = visible_text
    if attachment_visible_parts:
        all_visible_for_scan = f"{visible_text}\n\n" + "\n".join(attachment_visible_parts)

    hash_input = f"{visible_text}\n---\n{hidden_text}".encode("utf-8", errors="replace")
    content_hash = hashlib.sha256(hash_input).hexdigest()

    return {
        "subject": subject,
        "from_header": from_header,
        "to_header": to_header,
        "date_header": date_header,
        "sender_email": sender_email,
        "sender_domain": sender_domain,
        "dmarc_pass": dmarc_pass,
        "sender_trust": sender_trust,
        "visible_html": visible_html,
        "visible_text": visible_text,
        "all_visible_text": all_visible_for_scan.strip(),
        "hidden_text": hidden_text,
        "hidden_spans": hidden_spans,
        "techniques_found": techniques_found,
        "links": links,
        "attachments": attachments,
        "content_hash": content_hash,
    }


def decode_gmail_raw_b64(raw_b64: str) -> bytes:
    """Decode Gmail API base64url raw message string."""
    padded = raw_b64 + "=" * (-len(raw_b64) % 4)
    return base64.urlsafe_b64decode(padded.encode("ascii"))
