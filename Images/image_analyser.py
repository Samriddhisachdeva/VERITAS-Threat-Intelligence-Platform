"""Image analysis: metadata and provenance signals.

Input : file name + raw bytes (JPG, PNG, WEBP, TIFF, BMP, GIF).
Output: ``AnalysisResponse`` (see Risk/scoring.py).

What this module does:
* reads EXIF, PNG text chunks, XMP and C2PA markers (Images/metadata.py);
* flags self-declared AI tool tags, editing software tags, timestamp
  conflicts and missing provenance;
* marks the result as inconclusive when there is not enough evidence.

What this module does NOT do in this build:
* it does not run a trained AI-image or manipulation detector;
* it does not validate a C2PA signature;
* an AI tool tag is a metadata clue, not proof that the image is fake.
"""
from __future__ import annotations

from Images.metadata import (
    AI_TEXT_KEYS,
    ImageMetadata,
    ImageValidationError,
    extract_metadata,
    parse_exif_datetime,
)
from Risk.scoring import AnalysisResponse, Entities, Finding, build_response, make_finding

SOURCE = "images.image_analyser"

_FILENAME_HINTS = (
    "midjourney", "dalle", "dall-e", "stable-diffusion", "stablediffusion",
    "ai-generated", "ai_generated", "aigenerated", "generated", "comfyui", "firefly",
)


def _findings(meta: ImageMetadata) -> list[Finding]:
    findings: list[Finding] = []

    # 1. Explicit generator signatures in metadata --------- ----------------
    for tool, where in meta.ai_tool_tags:
        software = meta.exif.get("software") or meta.exif.get("make") or ""
        evidence = f"Tool tag '{tool}' in {where}"
        if software:
            evidence += f" | Software: {software}"
        findings.append(
            make_finding(
                "AI generator signature in metadata",
                f"The metadata names a generative AI tool ('{tool}'). This is a self-declared tag: it suggests "
                "the image may be generated or AI-edited, but tags can be added, edited or faked. "
                "Treat the origin as unverified, not proven.",
                dimension="authenticity",
                severity="High",
                evidence=evidence,
                category="ai_provenance",
                source=SOURCE,
                confidence="medium",
            )
        )

    # 2. PNG text chunks with generation parameters (prompt, workflow, etc.)
    for key in meta.png_text_hits:
        value = meta.png_text_hits[key]
        findings.append(
            make_finding(
                "AI generation parameters stored in the image",
                f"The image stores a text block named '{key}', which is normally written by AI image generators "
                "(prompt or workflow data). This strongly suggests the image came from a generator, but it is still metadata.",
                dimension="authenticity",
                severity="High",
                evidence=f"Chunk '{key}': {value[:200]}",
                category="ai_provenance",
                source=SOURCE,
                confidence="medium",
            )
        )

    # 3. Editing software tags (weak signal: editing is normal).
    for tool, where in meta.editor_tags:
        findings.append(
            make_finding(
                "Editing software named in metadata",
                f"The metadata names editing software ('{tool}'). Normal edits also set this tag, so this is "
                "a weak indicator only. It does not show that the image was manipulated deceptively.",
                dimension="authenticity",
                severity="Low",
                evidence=f"Tool tag '{tool}' in {where}",
                category="metadata",
                source=SOURCE,
                confidence="medium",
                weight=0.6,
            )
        )

    # 4. Missing camera metadata on photo formats.
    if meta.format in ("JPEG", "WEBP", "TIFF") and not meta.has_exif:
        findings.append(
            make_finding(
                "No camera metadata (EXIF)",
                "The image has no EXIF data. Camera, date and device details are missing. Social media and "
                "messaging apps often remove this data, so this is a weak indicator only.",
                dimension="authenticity",
                severity="Low",
                evidence=f"format={meta.format}, exif=absent, {meta.width}x{meta.height}",
                category="metadata",
                source=SOURCE,
                confidence="low",
                weight=0.5,
            )
        )

    # 5. Timestamp conflict: original capture is later than the last edit.
    original = parse_exif_datetime(meta.exif.get("datetime_original"))
    modified = parse_exif_datetime(meta.exif.get("datetime"))
    if original and modified and original > modified:
        findings.append(
            make_finding(
                "Capture date is later than the modification date",
                "The EXIF capture time is after the file's last-change time. This can happen when capture "
                "date metadata is edited after the fact.",
                dimension="authenticity",
                severity="Low",
                evidence=f"DateTimeOriginal={meta.exif.get('datetime_original')} | DateTime={meta.exif.get('datetime')}",
                category="inconsistency",
                source=SOURCE,
                confidence="medium",
            )
        )

    # 6. File name hints (very weak).
    name_lower = meta.filename.lower()
    hint = next((h for h in _FILENAME_HINTS if h in name_lower), None)
    if hint:
        findings.append(
            make_finding(
                "File name suggests generated content",
                f"The file name contains '{hint}'. File names are easy to change and do not prove anything. "
                "Use it only as a hint to ask where the image came from.",
                dimension="authenticity",
                severity="Low",
                evidence=f"filename={meta.filename}",
                category="metadata",
                source=SOURCE,
                confidence="low",
                weight=0.4,
            )
        )
    return findings


def analyse_image(filename: str | None, data: bytes) -> AnalysisResponse:
    """Main entry point for Part 1 image analysis."""
    meta = extract_metadata(filename, data)
    findings = _findings(meta)

    has_provenance = meta.has_exif or meta.has_xmp or meta.has_c2pa or bool(meta.png_text_keys)
    evidence_available = {
        "authenticity": has_provenance,
        "security": True,
        "trustworthiness": False,  # No source or context is available from the file alone.
    }

    uncertainties: list[str] = [
        "This build has no trained AI-image or deepfake detector. Results come from metadata and provenance signals only.",
        "No signal here proves that an image is real or fake. Missing or edited metadata is common for normal images.",
        "Trustworthiness was not assessed because the file alone gives no source or context. Use sender or document checks for that.",
    ]
    if meta.has_c2pa:
        notes_c2pa = (
            "A C2PA / Content Credentials marker is present. The claim inside it was not verified. "
            "Use an official Content Credentials verifier to check the signer."
        )
        uncertainties.append(notes_c2pa)
    if not has_provenance:
        uncertainties.append(
            "No provenance information was found (no EXIF, XMP, C2PA or text chunks). Authenticity is inconclusive."
        )

    notes: list[str] = [
        f"Format: {meta.format or 'unknown'} | Size: {meta.width}x{meta.height} | Mode: {meta.mode}",
        f"EXIF present: {'yes' if meta.has_exif else 'no'} | XMP: {'yes' if meta.has_xmp else 'no'} | "
        f"C2PA marker: {'yes' if meta.has_c2pa else 'no'} | ICC profile: {'yes' if meta.has_icc else 'no'}",
    ]
    if meta.exif:
        shown = ", ".join(f"{k}={v}" for k, v in list(meta.exif.items())[:8])
        notes.append("EXIF: " + shown)
    if meta.png_text_keys:
        notes.append("Text chunks: " + ", ".join(meta.png_text_keys[:8]))
    if meta.has_gps:
        notes.append("GPS location data is present in EXIF. Remove it before sharing the image publicly.")
    if meta.has_c2pa:
        notes.append("C2PA markers: " + ", ".join(meta.c2pa_markers))
    for warning in meta.warnings:
        if warning not in notes:
            notes.append(warning)
    notes.append("The image was decoded and read as data only. No malware scan ran.")

    entities = Entities(
        other=[f"sha256:{meta.sha256}"],
    )
    response = build_response(
        content_type="image",
        findings=findings,
        entities=entities,
        source={
            "filename": meta.filename,
            "file_type": (meta.format or "").lower() or None,
            "size_bytes": meta.size_bytes,
            "sha256": meta.sha256,
            "dimensions": {"width": meta.width, "height": meta.height},
            "has_c2pa": meta.has_c2pa,
        },
        evidence_available=evidence_available,
        uncertainties=uncertainties,
        notes=notes,
    )
    from detection.pipeline import apply_to_response

    return apply_to_response(
        response,
        "",
        metadata={
            "has_exif": meta.has_exif,
            "has_xmp": meta.has_xmp,
            "has_c2pa": meta.has_c2pa,
            "ai_tool_tags": meta.ai_tool_tags,
            "creation_date": meta.exif.get("datetime"),
        },
    )


__all__ = ["analyse_image", "ImageValidationError"]
