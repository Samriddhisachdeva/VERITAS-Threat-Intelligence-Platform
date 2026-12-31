"""Configurable rules detector. Rules are loaded from knowledge/rules.json (or VERITAS_RULES_FILE)."""
from __future__ import annotations

import re

from detection.base import DetectionContext, Detector
from detection.registry import register
from knowledge.base import active_rules
from Risk.scoring import Finding, make_finding
from Risk.severity import OFFICIAL_DOMAINS, registrable_domain

TAG = "configurable_rule"


@register
class ConfigRulesDetector(Detector):
    name = "config_rules"
    version = "1.0.0"
    category = "rules"
    content_types = ("text", "email", "document", "link", "image")
    description = "Rules and indicators loaded from the knowledge base file. No code change is needed to add or disable one."

    def limitations(self) -> str:
        return ("Configured rule engine. A rule match is supporting evidence only; rules can be outdated, "
                "too narrow, or match legitimate text.")

    def detect(self, ctx: DetectionContext) -> list[Finding]:
        text = ctx.text or ""
        if not text.strip():
            return []
        findings: list[Finding] = []
        entities = ctx.entities or {}
        trusted_domains = {d.lower() for d in entities.get("domains", []) if d}
        for rule in active_rules(ctx.content_type):
            try:
                pattern = re.compile(rule.pattern, re.IGNORECASE)
            except re.error:
                continue
            match = pattern.search(text)
            if not match:
                continue
            # Trusted-source exception: skip when the matched claim is explicitly excepted/confirmed.
            window = text[max(0, match.start() - 80):min(len(text), match.end() + 80)].lower()
            if any(exc.lower() in window for exc in rule.trusted_exceptions):
                continue
            if any(exc.lower() in text.lower() for exc in rule.trusted_exceptions
                   if "." in exc and registrable_domain(exc.lower()) in trusted_domains):
                continue
            evidence = " ".join(text[max(0, match.start() - 100):match.end() + 100].split())[:400]
            findings.append(make_finding(
                rule.type_label or rule.name,
                rule.description or rule.evidence_description or f"Rule {rule.id} matched this text.",
                dimension=rule.dimension, severity=rule.severity, evidence=evidence,
                category=rule.category, source="detection.config_rules",
                confidence=rule.confidence, weight=rule.weight,
                detector=self.name, detector_version=rule.version, finding_type=TAG,
                entities=[rule.id], limitations=f"Rule {rule.id} v{rule.version}. " + self.limitations(),
            ))
        return findings
