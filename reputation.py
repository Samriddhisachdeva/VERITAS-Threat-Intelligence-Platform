"""External reputation and authenticity checks, where available.

Network lookups are opt-in (VERITAS_ENABLE_NETWORK=1). When they are off or
fail, the check is recorded as unavailable so coverage drops and the final
assessment can become Inconclusive.
"""
from __future__ import annotations

import json
import os
import urllib.request
from datetime import datetime, timezone

from detection.base import DetectionContext, Detector
from detection.registry import register
from Risk.scoring import Finding, make_finding
from Risk.severity import SHORTENERS, SUSPICIOUS_TLDS, domain_of, registrable_domain


def network_enabled() -> bool:
    return os.getenv("VERITAS_ENABLE_NETWORK", "").strip() in ("1", "true", "yes")


def rdap_age_days(domain: str) -> int | None:
    try:
        with urllib.request.urlopen(f"https://rdap.org/domain/{domain}", timeout=6) as reply:
            events = json.load(reply)["events"]
        date = next(e["eventDate"] for e in events if e["eventAction"] == "registration")
        return (datetime.now(timezone.utc) - datetime.fromisoformat(date.replace("Z", "+00:00"))).days
    except Exception:
        return None


@register
class ReputationDetector(Detector):
    name = "external_reputation"
    version = "1.0.0"
    category = "reputation"
    content_types = ("text", "email", "document", "link")
    requires_network = True
    description = "Checks domain age through public registration records (RDAP) where the network is enabled."

    def limitations(self) -> str:
        return ("Domain age is a weak signal: new domains can be legitimate and old domains can be abused. "
                "Missing registration data is treated as unknown, not as evidence of fraud.")

    def applicable(self, ctx: DetectionContext) -> bool:
        # Only applicable when the item has at least one domain to look up.
        if not super().applicable(ctx):
            return False
        return bool(self._domains(ctx))

    @staticmethod
    def _domains(ctx: DetectionContext) -> list[str]:
        urls = list((ctx.entities or {}).get("urls", [])) + [l.get("url") for l in ctx.links if isinstance(l, dict) and l.get("url")]
        if ctx.content_type == "link" and ctx.text.strip():
            urls.append(ctx.text.strip())
        domains = []
        for url in urls:
            reg = registrable_domain(domain_of(url or ""))
            if reg and "." in reg and reg not in SHORTENERS and reg not in domains:
                domains.append(reg)
        for email in (ctx.entities or {}).get("emails", []):
            if "@" in email:
                reg = registrable_domain(email.split("@")[-1])
                if reg and reg not in domains:
                    domains.append(reg)
        return domains[:10]

    def detect(self, ctx: DetectionContext) -> list[Finding]:
        if not network_enabled():
            ctx.extra.setdefault("_detector_status", {})[self.name] = {
                "status": "unavailable",
                "limitations": "External reputation lookup is disabled (VERITAS_ENABLE_NETWORK is not set).",
            }
            return []
        findings: list[Finding] = []
        unknown = []
        for domain in self._domains(ctx):
            age = rdap_age_days(domain)
            if age is None:
                unknown.append(domain)
                continue
            if age < 30:
                findings.append(make_finding(
                    "Very new domain",
                    f"The domain '{domain}' was registered {age} days ago. New domains are often used for short-lived "
                    "scam sites, but many real businesses also start with new domains. Confirm the sender separately.",
                    dimension="authenticity", severity="Moderate",
                    evidence=f"RDAP registration age: {domain} = {age} days",
                    category="reputation", source="detection.external_reputation", confidence="medium",
                    weight=0.9, detector=self.name, detector_version=self.version,
                    finding_type="new_domain", entities=[domain], limitations=self.limitations(),
                ))
            elif registrable_domain(domain).rsplit(".", 1)[-1] in SUSPICIOUS_TLDS and age < 180:
                findings.append(make_finding(
                    "Recently registered domain with an uncommon ending",
                    f"The domain '{domain}' is {age} days old and uses an uncommon domain ending.",
                    dimension="authenticity", severity="Low",
                    evidence=f"RDAP registration age: {domain} = {age} days",
                    category="reputation", source="detection.external_reputation", confidence="low",
                    weight=0.7, detector=self.name, detector_version=self.version,
                    finding_type="new_domain_uncommon_tld", entities=[domain], limitations=self.limitations(),
                ))
        # Record availability for the pipeline check.
        ctx.extra.setdefault("_detector_status", {})[self.name] = {
            "status": "ran" if findings or len(unknown) < len(self._domains(ctx)) else "unavailable",
            "limitations": (f"Registration data was unavailable for: {', '.join(unknown)}. "
                            "That is missing evidence, not a warning." if unknown else self.limitations()),
        }
        return findings
