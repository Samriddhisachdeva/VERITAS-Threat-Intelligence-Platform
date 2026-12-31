"""Structural analysis engine: links, domains, attachments and file structure."""
from __future__ import annotations

from detection.base import DetectionContext, Detector
from detection.registry import register
from Risk.scoring import Finding, findings_from_url_signals, make_finding
from Risk.severity import domain_of, extract_urls, registrable_domain, url_signals

DANGEROUS = {"exe", "scr", "js", "vse", "vbs", "bat", "cmd", "ps1", "jar", "msi", "lnk", "iso",
             "apk", "hta", "wsf", "pif", "com", "docm", "xlsm", "pptm"}
ARCHIVE = {"zip", "rar", "7z"}


@register
class StructuralDetector(Detector):
    name = "structural"
    version = "1.0.0"
    category = "structural"
    content_types = ("text", "email", "document", "link")
    description = "Checks link structure, visible-vs-real destinations and attachment types."

    def limitations(self) -> str:
        return "Structure checks only. No reputation service, redirects or domain age lookup."

    def detect(self, ctx: DetectionContext) -> list[Finding]:
        findings: list[Finding] = []
        urls: list[str] = []
        links = ctx.links or []
        for link in links:
            if isinstance(link, dict) and link.get("url"):
                urls.append(link["url"])
        for url in extract_urls(ctx.text or "") + (ctx.entities or {}).get("urls", []):
            if url not in urls:
                urls.append(url)
        for link in links:
            if not isinstance(link, dict):
                continue
            url = link.get("url", "")
            if not url or not (url.lower().startswith(("http://", "https://"))):
                continue
            shown = (link.get("text") or "").strip()
            if shown:
                shown_urls = extract_urls(shown)
                if shown_urls:
                    shown_host = domain_of(shown_urls[0])
                    real_host = domain_of(url)
                    if shown_host and real_host and registrable_domain(shown_host) != registrable_domain(real_host):
                        findings.append(make_finding(
                            "Link text does not match destination",
                            f"The visible link text shows '{shown_host}', but the link opens '{real_host}'.",
                            dimension="security", severity="High",
                            evidence=f"Shown: {shown[:120]} -> Real: {url[:160]}",
                            category="link", source="detection.structural", confidence="high",
                            detector=self.name, detector_version=self.version,
                            finding_type="link_destination_mismatch",
                            entities=[url, shown_host], limitations=self.limitations(),
                        ))
        for url in dict.fromkeys(urls):
            if not url.lower().startswith(("http://", "https://")):
                continue
            signals = url_signals(url)
            if signals:
                findings.extend(findings_from_url_signals(
                    url, signals, source="detection.structural", category="link",
                ))
                for f in findings[-len(signals):]:
                    f.detector = self.name
                    f.detector_version = self.version
        for name in list(ctx.attachments or []) + list((ctx.entities or {}).get("attachments", [])):
            ext = name.rsplit(".", 1)[-1].lower() if "." in name else ""
            if ext in DANGEROUS:
                findings.append(make_finding(
                    "Risky attachment type",
                    f"The item mentions an attachment named '{name}'. Files of type '.{ext}' can run code on your device.",
                    dimension="security", severity="High", evidence=f"Attachment: {name}",
                    category="attachment", source="detection.structural", confidence="high",
                    detector=self.name, detector_version=self.version,
                    finding_type="dangerous_attachment", entities=[name], limitations=self.limitations(),
                ))
            elif ext in ARCHIVE:
                findings.append(make_finding(
                    "Archive attachment",
                    f"The item mentions a compressed attachment ('{name}'). Archives can hide risky files.",
                    dimension="security", severity="Low", evidence=f"Attachment: {name}",
                    category="attachment", source="detection.structural", confidence="medium",
                    detector=self.name, detector_version=self.version,
                    finding_type="archive_attachment", entities=[name], limitations=self.limitations(),
                ))
        return findings
