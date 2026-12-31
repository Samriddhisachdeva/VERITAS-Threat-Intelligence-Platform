"""Metadata and identity-consistency checks."""
from __future__ import annotations

import re

from detection.base import DetectionContext, Detector
from detection.registry import register
from Risk.scoring import Finding, make_finding
from Risk.severity import OFFICIAL_DOMAINS, domain_of, registrable_domain

EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,})")


def _brands_in(text: str) -> list[tuple[str, set[str]]]:
    lower = (text or "").lower()
    found = []
    for brand, official in OFFICIAL_DOMAINS.items():
        if len(brand) >= 4 and re.search(rf"\b{re.escape(brand)}\b", lower):
            found.append((brand, official))
    return found


@register
class IdentityConsistencyDetector(Detector):
    name = "identity_consistency"
    version = "1.0.0"
    category = "identity"
    content_types = ("email", "text", "document", "link")
    description = "Checks sender identity, Reply-To, Return-Path and brand/domain consistency."

    def limitations(self) -> str:
        return "Checks use only headers and text that were supplied. DNS records and sender ownership were not verified."

    def detect(self, ctx: DetectionContext) -> list[Finding]:
        findings: list[Finding] = []
        extra = ctx.extra or {}
        text = ctx.text or ""
        from_addr = (extra.get("from_address") or "").lower()
        from_name = extra.get("from_name") or ""
        reply_to = (extra.get("reply_to") or "").lower()
        return_path = (extra.get("return_path") or "").lower()
        from_domain = from_addr.split("@")[-1] if "@" in from_addr else (extra.get("sender_domain") or "")

        def add(ftype, explanation, evidence, severity, category, dimension="trustworthiness", confidence="high"):
            findings.append(make_finding(
                ftype, explanation, dimension=dimension, severity=severity, evidence=evidence,
                category=category, source="detection.identity_consistency", confidence=confidence,
                detector=self.name, detector_version=self.version, finding_type=category,
                entities=[x for x in (from_addr, from_domain, reply_to) if x],
                limitations=self.limitations(),
            ))

        if from_addr and from_domain:
            reg = registrable_domain(from_domain)
            for brand, official in _brands_in(from_name):
                if not any(reg == d or reg.endswith("." + d) for d in official):
                    add("Sender name imitates a trusted brand",
                        f"The sender name uses '{brand}', but the address is at '{reg}', which is not an official {brand} domain.",
                        f"From: {from_name} <{from_addr}>", "High", "impersonation")
                    break
            if reply_to and "@" in reply_to:
                reply_reg = registrable_domain(reply_to.split("@")[-1])
                if reply_reg and reply_reg != reg:
                    add("Reply-To points to a different domain",
                        f"Replies would go to '{reply_to}', not to the sender at '{from_addr}'.",
                        f"From: {from_addr} | Reply-To: {reply_to}", "Moderate", "impersonation", confidence="medium")
            if return_path and "@" in return_path:
                rp_reg = registrable_domain(return_path.split("@")[-1])
                if rp_reg and rp_reg != reg:
                    add("Return-Path differs from the sender",
                        f"The envelope sender belongs to '{rp_reg}', not '{reg}'.",
                        f"From: {from_addr} | Return-Path: {return_path}", "Moderate", "inconsistency",
                        dimension="authenticity", confidence="medium")

        # Brand named in text but links/emails point elsewhere.
        if text:
            domains = {registrable_domain(domain_of(u)) for u in (ctx.entities or {}).get("urls", []) if domain_of(u)}
            domains |= {registrable_domain(m.group(1)) for m in EMAIL_RE.finditer(text)}
            domains.discard("")
            if from_domain:
                domains.add(registrable_domain(from_domain))
            for brand, official in _brands_in(text):
                if domains & official:
                    continue
                if from_domain and any(registrable_domain(from_domain) == d for d in official):
                    continue
                foreign = ", ".join(sorted(domains)[:4]) or "no matching domain"
                add("Brand name does not match domain in use",
                    f"The text mentions '{brand}', but the domains in use are '{foreign}', which are not official {brand} domains.",
                    f"Brand: {brand} | Domains: {foreign}", "Moderate", "inconsistency", confidence="medium")
                break
        return findings
