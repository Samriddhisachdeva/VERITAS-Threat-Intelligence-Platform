"""Upload validation for document analysis.

Checks the file name, the size and the file signature before the file
reaches any parser. Uploaded files are only read as data. They are never
executed and are never opened by an external program.
"""
from __future__ import annotations

import io
import re
import uuid
import zipfile
from pathlib import Path

from Risk.scoring import make_finding

ALLOWED_EXTENSIONS = {".pdf", ".docx"}
MAX_FILE_SIZE_BYTES = 20 * 1024 * 1024  # 20 MB
MAX_UNCOMPRESSED_DOCX_BYTES = 100 * 1024 * 1024  # zip-bomb guard

STORAGE_DIR = Path(__file__).resolve().parent / "_uploads"


class UploadValidationError(ValueError):
    """Raised when an uploaded file fails a safety or format check."""

    def __init__(self, message: str, code: str = "invalid_upload"):
        super().__init__(message)
        self.code = code
        self.message = message


def safe_filename(filename: str | None) -> str:
    """Reduce a client-supplied file name to a harmless base name."""
    name = (filename or "").replace("\\", "/").split("/")[-1].strip()
    name = re.sub(r"[^A-Za-z0-9._ -]", "_", name)
    name = name.strip(" .") or "document"
    return name[:120]


def _looks_like_pdf(data: bytes) -> bool:
    return data[:5] == b"%PDF-"


def _looks_like_docx(data: bytes) -> bool:
    if not data[:4] == b"PK\x03\x04":
        return False
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            names = set(zf.namelist())
            if "word/document.xml" not in names:
                return False
            total = sum(info.file_size for info in zf.infolist())
            if total > MAX_UNCOMPRESSED_DOCX_BYTES:
                raise UploadValidationError(
                    "The DOCX file expands to an unsafe size. It was rejected.",
                    code="docx_too_large_uncompressed",
                )
            return True
    except zipfile.BadZipFile:
        return False


def validate_upload(filename: str | None, data: bytes) -> str:
    """Validate a document upload.

    Returns the safe file name. Raises ``UploadValidationError`` on failure.
    """
    name = safe_filename(filename)
    ext = Path(name).suffix.lower()
    if ext not in ALLOWED_EXTENSIONS:
        raise UploadValidationError(
            f"Unsupported file type '{ext or 'none'}'. Only PDF and DOCX files are accepted.",
            code="unsupported_file_type",
        )
    if not data:
        raise UploadValidationError("The uploaded file is empty.", code="empty_file")
    if len(data) > MAX_FILE_SIZE_BYTES:
        raise UploadValidationError(
            f"The file is larger than {MAX_FILE_SIZE_BYTES // (1024 * 1024)} MB. It was rejected.",
            code="file_too_large",
        )
    if ext == ".pdf" and not _looks_like_pdf(data):
        raise UploadValidationError(
            "This file has a .pdf name but is not a PDF file.", code="signature_mismatch"
        )
    if ext == ".docx" and not _looks_like_docx(data):
        raise UploadValidationError(
            "This file has a .docx name but is not a valid DOCX file.", code="signature_mismatch"
        )
    return name


def save_upload(filename: str | None, data: bytes) -> Path:
    """Validate and save a copy of the file under a random name.

    Returns the saved path. Only use this when a copy must be kept for the
    analysis history. For plain analysis, pass the bytes straight to the
    analyser.
    """
    name = validate_upload(filename, data)
    STORAGE_DIR.mkdir(parents=True, exist_ok=True)
    target = STORAGE_DIR / f"{uuid.uuid4().hex[:12]}_{name}"
    target.write_bytes(data)
    return target


def validation_finding(exc: UploadValidationError) -> "object":
    """Represent a rejected upload as a low-level Trustworthiness finding.

    The API normally returns a 400 error for rejected files. This helper is
    for callers that prefer to show the rejection inside a report.
    """
    return make_finding(
        "File rejected",
        exc.message,
        dimension="trustworthiness",
        severity="Low",
        evidence=exc.code,
        category="inconsistency",
        source="documents.upload",
        confidence="high",
    )
