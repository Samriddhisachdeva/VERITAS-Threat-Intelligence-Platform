"""Image metadata and provenance-header extraction.

Reads only the file structure: EXIF, PNG text chunks, XMP, ICC profile and
the presence of a C2PA (Content Credentials) manifest. Nothing is uploaded
and no network lookup is done.
"""
from __future__ import annotations

import hashlib
import io
import re
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

ALLOWED_EXTENSIONS = {".jpg", ".jpeg", ".png", ".webp", ".tif", ".tiff", ".bmp", ".gif"}
MAX_FILE_SIZE_BYTES = 20 * 1024 * 1024
MAX_PIXELS = 60_000_000  # guard against decompression bombs

# Software names that strongly suggest a generative model made the image.
AI_TOOL_SIGNATURES = [
    "midjourney", "dall-e", "dall·e", "dalle", "stable diffusion", "stablediffusion",
    "adobe firefly", "firefly", "google imagen", "imagen", "gemini", "leonardo.ai",
    "leonardo ai", "comfyui", "automatic1111", "invokeai", "nightcafe", "craiyon",
    "flux.1", "flux1", "ideogram", "recraft", "krea", "grok", "bing image creator",
    "novelai", "dreamstudio", "runway", "sora",
]

# PNG text keys written by common generators.
AI_TEXT_KEYS = {"parameters", "prompt", "workflow", "sd-metadata", "invokeai_metadata", "aigc", "dreamstudio"}

# Software names that are editors. Editing is normal; these are weak signals only.
EDITOR_SIGNATURES = [
    "photoshop", "gimp", "lightroom", "snapseed", "picsart", "canva", "pixlr",
    "affinity photo", "paint.net", "corel", "facetune", "meitu", "removed.bg", "snapchat",
]

# EXIF tag names used here.
_EXIF_TAGS = {
    271: "make", 272: "model", 305: "software", 306: "datetime", 315: "artist",
    33432: "copyright", 36867: "datetime_original", 36868: "datetime_digitized",
    42036: "lens_model", 274: "orientation", 270: "image_description",
    37510: "user_comment",
}
_DATETIME_FORMAT = "%Y:%m:%d %H:%M:%S"


class ImageValidationError(ValueError):
    def __init__(self, message: str, code: str = "invalid_image"):
        super().__init__(message)
        self.code = code
        self.message = message


@dataclass
class ImageMetadata:
    filename: str
    format: str = ""
    width: int = 0
    height: int = 0
    mode: str = ""
    size_bytes: int = 0
    sha256: str = ""
    exif: dict[str, Any] = field(default_factory=dict)
    has_exif: bool = False
    has_gps: bool = False
    png_text_keys: list[str] = field(default_factory=list)
    png_text_hits: dict[str, str] = field(default_factory=dict)
    has_xmp: bool = False
    has_icc: bool = False
    has_c2pa: bool = False
    c2pa_markers: list[str] = field(default_factory=list)
    ai_tool_tags: list[tuple[str, str]] = field(default_factory=list)  # (tool, where seen)
    editor_tags: list[tuple[str, str]] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)


def validate_image(filename: str | None, data: bytes) -> str:
    """Check the image name, size and basic signature. Returns a safe name."""
    name = (filename or "image").replace("\\", "/").split("/")[-1].strip() or "image"
    name = re.sub(r"[^A-Za-z0-9._ -]", "_", name).strip(" .")[:120] or "image"
    ext = "." + name.rsplit(".", 1)[-1].lower() if "." in name else ""
    if ext not in ALLOWED_EXTENSIONS:
        raise ImageValidationError(
            f"Unsupported image type '{ext or 'none'}'. Use JPG, PNG, WEBP, TIFF, BMP or GIF.",
            code="unsupported_image_type",
        )
    if not data:
        raise ImageValidationError("The image file is empty.", code="empty_file")
    if len(data) > MAX_FILE_SIZE_BYTES:
        raise ImageValidationError(
            f"The image is larger than {MAX_FILE_SIZE_BYTES // (1024 * 1024)} MB.", code="file_too_large"
        )
    return name


def _clean_exif(value: Any) -> Any:
    if value is None:
        return None
    if isinstance(value, bytes):
        text = value.decode("utf-8", errors="replace").strip("\x00").strip()
        return text[:300]
    if isinstance(value, (int, float, str)):
        return value if not isinstance(value, str) else value.strip("\x00").strip()[:300]
    return str(value)[:300]


def _scan_tags(text: str, source_label: str, meta: ImageMetadata) -> None:
    lower = text.lower()
    for tool in AI_TOOL_SIGNATURES:
        if tool in lower and not any(t == tool for t, _ in meta.ai_tool_tags):
            meta.ai_tool_tags.append((tool, source_label))
    for tool in EDITOR_SIGNATURES:
        if tool in lower and not any(t == tool for t, _ in meta.editor_tags):
            meta.editor_tags.append((tool, source_label))


def extract_metadata(filename: str | None, data: bytes) -> ImageMetadata:
    """Read image properties, EXIF, PNG text chunks and provenance markers."""
    try:
        from PIL import Image, ExifTags
    except ImportError as exc:  # pragma: no cover
        raise ImageValidationError("Pillow is not installed. Run: pip install pillow", "missing_dependency") from exc

    name = validate_image(filename, data)
    meta = ImageMetadata(filename=name, size_bytes=len(data), sha256=hashlib.sha256(data).hexdigest())

    try:
        with Image.open(io.BytesIO(data)) as img:
            meta.format = (img.format or "").upper()
            meta.mode = img.mode or ""
            width, height = img.size
            if width * height > MAX_PIXELS:
                raise ImageValidationError("The image has too many pixels to analyse safely.", code="image_too_large")
            meta.width, meta.height = int(width), int(height)
            img.load()

            # --- EXIF -----------------------------------------------------
            try:
                exif = img.getexif()
            except Exception:
                exif = None
            if exif:
                for tag_id, value in exif.items():
                    key = _EXIF_TAGS.get(tag_id)
                    if key:
                        cleaned = _clean_exif(value)
                        if cleaned not in (None, ""):
                            meta.exif[key] = cleaned
                try:
                    gps_ifd = exif.get_ifd(ExifTags.IFD.GPSInfo)
                    meta.has_gps = bool(gps_ifd)
                except Exception:
                    meta.has_gps = False
                try:
                    exif_ifd = exif.get_ifd(ExifTags.IFD.Exif)
                    for tag_id, value in exif_ifd.items():
                        key = _EXIF_TAGS.get(tag_id)
                        if key:
                            cleaned = _clean_exif(value)
                            if cleaned not in (None, ""):
                                meta.exif[key] = cleaned
                except Exception:
                    pass
                meta.has_exif = bool(meta.exif)

            # --- Pillow info: PNG text chunks, XMP, ICC --------------------
            info = dict(img.info or {})
            meta.has_icc = bool(info.get("icc_profile"))
            for key, value in info.items():
                key_l = str(key).lower()
                if key_l == "xmp" or key_l.startswith("xmp"):
                    meta.has_xmp = True
                    if isinstance(value, bytes):
                        value = value.decode("utf-8", errors="ignore")
                    if isinstance(value, str):
                        _scan_tags(value, "XMP", meta)
                    continue
                if key_l in ("exif", "icc_profile", "transparency", "dpi", "jfif", "jfif_version", "jfif_unit", "jfif_density", "gamma"):
                    continue
                # Other text chunks (PNG tEXt / iTXt / zTXt, WebP EXIF-less text).
                if isinstance(value, (str, bytes)):
                    meta.png_text_keys.append(str(key))
                    text_value = value.decode("utf-8", errors="ignore") if isinstance(value, bytes) else value
                    if key_l in AI_TEXT_KEYS:
                        meta.png_text_hits[str(key)] = text_value[:200]
                    _scan_tags(f"{key}: {text_value[:2000]}", f"text chunk '{key}'", meta)

            # --- Raw header scan: XMP and C2PA / JUMBF markers -------------
            head = data[:512 * 1024]
            if not meta.has_xmp and (b"http://ns.adobe.com/xap/1.0/" in head or b"<x:xmpmeta" in head):
                meta.has_xmp = True
                start = head.find(b"<x:xmpmeta")
                if start >= 0:
                    _scan_tags(head[start:start + 8000].decode("utf-8", errors="ignore"), "XMP", meta)
            for marker in (b"c2pa", b"jumb", b"urn:uuid:c2pa", b"contentcredentials"):
                if marker in data:
                    meta.has_c2pa = True
                    label = marker.decode("ascii", errors="ignore")
                    if label not in meta.c2pa_markers:
                        meta.c2pa_markers.append(label)
            if b"jfif" in head[:20].lower() or b"adobe_CM" in head or b"Adobe Photoshop" in data[:512 * 1024]:
                if b"Adobe Photoshop" in data[:512 * 1024]:
                    _scan_tags("adobe photoshop", "file marker", meta)

            # --- Scan textual EXIF values for tool names -------------------
            for key, value in meta.exif.items():
                if isinstance(value, str):
                    _scan_tags(f"{key}: {value}", f"EXIF {key}", meta)

            if meta.has_c2pa:
                meta.warnings.append(
                    "A C2PA / Content Credentials marker is present. This module does not validate the manifest or its signer."
                )
    except ImageValidationError:
        raise
    except Exception as exc:
        raise ImageValidationError("The image could not be read. It may be damaged or not an image.", "image_open_failed") from exc

    return meta


def parse_exif_datetime(value: Any) -> datetime | None:
    """Parse an EXIF datetime string, or return None."""
    if not isinstance(value, str):
        return None
    for fmt in (_DATETIME_FORMAT, "%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S"):
        try:
            return datetime.strptime(value.strip()[:19], fmt)
        except ValueError:
            continue
    return None
