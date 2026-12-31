"""Text, link and metadata extraction for PDF and DOCX files.

PDF files use PyMuPDF (``fitz``). DOCX files use ``python-docx``.
The result is a plain dataclass that ``document_analyser`` can inspect
without knowing which parser produced it.
"""
from __future__ import annotations

import io
import re
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from Documents.upload import UploadValidationError, safe_filename, validate_upload
from Risk.severity import extract_urls

MAX_TEXT_CHARS = 200_000  # stop after this many characters to bound work
MAX_PDF_PAGES = 100


class ExtractionError(ValueError):
    """Raised when a file is valid but its text cannot be extracted."""

    def __init__(self, message: str, code: str = "extraction_failed"):
        super().__init__(message)
        self.code = code
        self.message = message


@dataclass
class ExtractedLink:
    url: str
    origin: str  # "annotation" (embedded clickable link) or "text" (written in the text)
    location: str  # e.g. "page 2" or "paragraph 7"
    context: str = ""  # nearby text


@dataclass
class ExtractedDocument:
    filename: str
    file_type: str  # "pdf" or "docx"
    text: str = ""
    pages: list[str] = field(default_factory=list)
    links: list[ExtractedLink] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)
    warnings: list[str] = field(default_factory=list)
    page_count: int = 0


def _clean(value: Any) -> Any:
    """Convert metadata values to JSON-friendly strings."""
    if value is None:
        return None
    if isinstance(value, (datetime,)):
        return value.isoformat()
    if isinstance(value, (str, int, float, bool)):
        return value
    return str(value)


def _format_date(value: Any) -> str | None:
    """Normalise PDF date strings like D:20260105120000+05'30' to ISO."""
    if isinstance(value, datetime):
        return value.isoformat()
    if not isinstance(value, str):
        return None
    raw = value.strip()
    if raw.startswith("D:"):
        raw = raw[2:]
    match = re.match(r"(\d{4})(\d{2})?(\d{2})?(\d{2})?(\d{2})?(\d{2})?", raw)
    if not match:
        return None
    parts = [int(p) if p else 0 for p in match.groups()]
    year, month, day, hour, minute, second = parts
    try:
        return datetime(year, max(1, month), max(1, day), hour % 24, minute % 60, second % 60).isoformat()
    except ValueError:
        return None


def _sentence_around(text: str, start: int, end: int, width: int = 90) -> str:
    left = max(0, start - width)
    right = min(len(text), end + width)
    return " ".join(text[left:right].split())


def extract_pdf(data: bytes, filename: str) -> ExtractedDocument:
    """Extract text, hyperlinks and metadata from a PDF."""
    try:
        import fitz  # PyMuPDF
    except ImportError as exc:  # pragma: no cover - depends on environment
        raise ExtractionError("PyMuPDF is not installed. Run: pip install pymupdf", "missing_dependency") from exc

    doc = ExtractedDocument(filename=filename, file_type="pdf")
    try:
        pdf = fitz.open(stream=data, filetype="pdf")
    except Exception as exc:
        raise ExtractionError("The PDF could not be opened. It may be damaged.", "pdf_open_failed") from exc

    try:
        if getattr(pdf, "needs_pass", False):
            raise ExtractionError("The PDF is password protected and cannot be analysed.", "pdf_encrypted")

        doc.page_count = pdf.page_count
        if pdf.page_count > MAX_PDF_PAGES:
            doc.warnings.append(f"Only the first {MAX_PDF_PAGES} of {pdf.page_count} pages were analysed.")

        raw_meta = pdf.metadata or {}
        doc.metadata = {
            "title": _clean(raw_meta.get("title")),
            "author": _clean(raw_meta.get("author")),
            "subject": _clean(raw_meta.get("subject")),
            "creator": _clean(raw_meta.get("creator")),
            "producer": _clean(raw_meta.get("producer")),
            "keywords": _clean(raw_meta.get("keywords")),
            "creation_date": _format_date(raw_meta.get("creationDate")),
            "modification_date": _format_date(raw_meta.get("modDate")),
            "page_count": pdf.page_count,
            "encrypted": bool(getattr(pdf, "is_encrypted", False)),
            "has_signature": False,
        }

        # Signature fields are a provenance signal.
        try:
            for sig in pdf.get_sigflags() and pdf.get_signatures() or []:
                doc.metadata["has_signature"] = True
                doc.metadata.setdefault("signatures", []).append(
                    {"signer": getattr(sig, "signer_name", None), "field": getattr(sig, "field_name", None)}
                )
        except Exception:
            pass

        seen_links: set[tuple[str, str]] = set()
        for page_index in range(min(pdf.page_count, MAX_PDF_PAGES)):
            page = pdf.load_page(page_index)
            location = f"page {page_index + 1}"
            page_text = page.get_text("text") or ""
            if len(doc.text) < MAX_TEXT_CHARS:
                remaining = MAX_TEXT_CHARS - len(doc.text)
                doc.text += page_text[:remaining]
                doc.pages.append(page_text[:remaining])
            else:
                doc.pages.append("")
                doc.warnings.append("The document is long. Text analysis stopped at the size limit.")

            # Embedded clickable links (annotations).
            try:
                for link in page.get_links() or []:
                    uri = (link or {}).get("uri")
                    if not uri:
                        continue
                    key = (uri, location)
                    if key in seen_links:
                        continue
                    seen_links.add(key)
                    context = ""
                    try:
                        rect = link.get("from")
                        if rect is not None:
                            context = page.get_textbox(rect) or ""
                    except Exception:
                        context = ""
                    doc.links.append(
                        ExtractedLink(url=uri.strip(), origin="annotation", location=location,
                                      context=" ".join(context.split())[:200])
                    )
            except Exception:
                doc.warnings.append(f"Links on {location} could not be read.")

            # URLs written as plain text.
            for match in re.finditer(r"(?i)\b(?:https?://|www\.)[^\s<>\"'\)\]]+", page_text):
                url = match.group(0).rstrip(".,;:!?)]}'\"")
                if url.lower().startswith("www."):
                    url = "http://" + url
                key = (url, location)
                if key in seen_links:
                    continue
                seen_links.add(key)
                doc.links.append(
                    ExtractedLink(url=url, origin="text", location=location,
                                  context=_sentence_around(page_text, match.start(), match.end()))
                )
    finally:
        pdf.close()

    if not doc.text.strip() and not doc.links:
        doc.warnings.append("No text layer was found. The PDF may be a scanned image.")
    return doc


def extract_docx(data: bytes, filename: str) -> ExtractedDocument:
    """Extract text, hyperlinks and metadata from a DOCX file."""
    try:
        import docx  # python-docx
    except ImportError as exc:  # pragma: no cover - depends on environment
        raise ExtractionError("python-docx is not installed. Run: pip install python-docx", "missing_dependency") from exc

    doc = ExtractedDocument(filename=filename, file_type="docx")
    try:
        document = docx.Document(io.BytesIO(data))
    except Exception as exc:
        raise ExtractionError("The DOCX file could not be opened. It may be damaged.", "docx_open_failed") from exc

    parts: list[str] = []
    for index, paragraph in enumerate(document.paragraphs, 1):
        text = paragraph.text or ""
        if text.strip():
            parts.append(text)
        # Hyperlinks stored in the paragraph XML (python-docx does not expose them directly).
        try:
            for link in paragraph._p.xpath(".//w:hyperlink"):
                rel_id = link.get("{http://schemas.openxmlformats.org/officeDocument/2006/relationships}id")
                if not rel_id:
                    continue
                rel = document.part.rels.get(rel_id)
                if rel is None or rel.is_external is False:
                    continue
                target = getattr(rel, "target_ref", "")
                if target:
                    doc.links.append(
                        ExtractedLink(url=target.strip(), origin="annotation", location=f"paragraph {index}",
                                      context=" ".join(text.split())[:200])
                    )
        except Exception:
            pass

    for table in document.tables:
        for row in table.rows:
            cells = [cell.text.strip() for cell in row.cells if cell.text and cell.text.strip()]
            if cells:
                parts.append(" | ".join(cells))

    full_text = "\n".join(parts)
    if len(full_text) > MAX_TEXT_CHARS:
        doc.warnings.append("The document is long. Text analysis stopped at the size limit.")
        full_text = full_text[:MAX_TEXT_CHARS]
    doc.text = full_text
    doc.pages = [full_text]

    seen = {(l.url, l.location) for l in doc.links}
    for url in extract_urls(full_text):
        if any(url == u for (u, _) in seen):
            continue
        seen.add((url, "text"))
        context = ""
        position = full_text.find(url)
        if position >= 0:
            context = _sentence_around(full_text, position, position + len(url))
        doc.links.append(ExtractedLink(url=url, origin="text", location="body", context=context))

    # Document properties.
    try:
        props = document.core_properties
        doc.metadata = {
            "title": _clean(props.title),
            "author": _clean(props.author),
            "last_modified_by": _clean(props.last_modified_by),
            "subject": _clean(props.subject),
            "creator": _clean(props.author),
            "producer": "Microsoft Word (DOCX)",
            "keywords": _clean(props.keywords),
            "category": _clean(props.category),
            "comments": _clean(props.comments),
            "creation_date": _clean(props.created),
            "modification_date": _clean(props.modified),
            "revision": _clean(props.revision),
            "page_count": None,
        }
    except Exception:
        doc.metadata = {"producer": "Microsoft Word (DOCX)"}
    return doc


def extract_document(filename: str | None, data: bytes) -> ExtractedDocument:
    """Validate the upload and extract its text, links and metadata."""
    name = validate_upload(filename, data)
    ext = name.rsplit(".", 1)[-1].lower()
    if ext == "pdf":
        return extract_pdf(data, name)
    if ext == "docx":
        return extract_docx(data, name)
    raise UploadValidationError(f"Unsupported file type '.{ext}'.", code="unsupported_file_type")
