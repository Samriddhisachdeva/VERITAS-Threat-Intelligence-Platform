"""Authenticity and provenance checks.

Missing metadata is recorded as an absence of evidence, never as a finding.
"""
from __future__ import annotations

from detection.base import DetectionContext, Detector
from detection.registry import register
from Risk.scoring import Finding, make_finding


@register
class ProvenanceDetector(Detector):
    name = "provenance"
    version = "1.0.0"
    category = "provenance"
    content_types = ("document", "image", "email")
    description = "Inspects metadata, sender authentication results and content provenance markers."

    def limitations(self) -> str:
        return ("Metadata and authentication headers can be edited or removed. "
                "Missing provenance is an absence of evidence, not proof of manipulation.")

    def detect(self, ctx: DetectionContext) -> list[Finding]:
        findings: list[Finding] = []
        meta = ctx.metadata or {}
        extra = ctx.extra or {}

        def add(ftype, explanation, evidence, severity, category, dimension="authenticity",
                confidence="medium", weight=1.0):
            findings.append(make_finding(
                ftype, explanation, dimension=dimension, severity=severity, evidence=evidence,
                category=category, source="detection.provenance", confidence=confidence, weight=weight,
                detector=self.name, detector_version=self.version, finding_type=category,
                limitations=self.limitations(),
            ))

        # Sender authentication results carried by the message.
        auth = extra.get("auth_results") or meta.get("auth_results") or {}
        for key in ("spf", "dkim", "dmarc"):
            result = (auth.get(key) or "").lower()
            if result in ("fail", "softfail", "permerror"):
                add(f"{key.upper()} authentication failed",
                    f"The message's own authentication header reports {key.upper()}={result}. "
                    "The sender may be forged or may use an unauthorised server.",
                    f"Authentication-Results: {key.upper()}={result}",
                    "High" if result == "fail" else "Moderate", "auth", confidence="high")

        # Document metadata contradictions.
        created = meta.get("creation_date")
        modified = meta.get("modification_date")
        if isinstance(created, str) and isinstance(modified, str) and created[:19] > modified[:19]:
            add("Metadata dates are out of order",
                "The file says it was created after it was last modified. This can happen when metadata is edited by hand.",
                f"created={created} modified={modified}", "Low", "metadata", confidence="medium", weight=0.6)

        if ctx.content_type == "image" and meta.get("has_c2pa"):
            # Presence of a marker is not proof; C2PA signature validation is not done by this build.
            ctx.extra.setdefault("_detector_status", {})[self.name] = {
                "status": "ran",
                "limitations": "A C2PA / Content Credentials marker is present. The signer was not verified.",
            }

        # Absence of provenance is recorded in limitations, never as a finding.
        if ctx.content_type == "image" and not any(
            meta.get(k) for k in ("has_exif", "has_xmp", "has_c2pa")
        ):
            ctx.extra.setdefault("_detector_status", {})[self.name] = {
                "status": "ran",
                "limitations": "No EXIF, XMP or C2PA provenance was found. This is missing evidence, not manipulation.",
            }
        return findings
