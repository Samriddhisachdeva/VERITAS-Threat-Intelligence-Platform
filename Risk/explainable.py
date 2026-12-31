"""Explainable, evidence-based assessment beside the 0-100 risk score.

This module separates four things that the old additive score mixed together:
1. potential threat severity (how serious the strongest evidence is),
2. strength of the available evidence,
3. coverage of the checks that were applicable,
4. assessment confidence (a heuristic, NOT calibrated statistics).

An inconclusive or insufficient-evidence result is returned whenever the
applicable checks did not finish or the evidence is missing.
"""
from __future__ import annotations

from typing import Literal, Optional

from pydantic import BaseModel, Field

AssessmentVerdict = Literal[
    "low_observed_risk", "suspicious", "high_risk", "inconclusive", "insufficient_evidence"
]
EvidenceStrength = Literal["none", "weak", "moderate", "strong"]

VERDICT_LABELS = {
    "low_observed_risk": "Low observed risk",
    "suspicious": "Suspicious",
    "high_risk": "High risk",
    "inconclusive": "Inconclusive",
    "insufficient_evidence": "Insufficient evidence",
}

_IMPACT = {"Low": 0.18, "Moderate": 0.40, "High": 0.68, "Critical": 0.90}
_CONF_MULT = {"low": 0.75, "medium": 1.0, "high": 1.15}


class FindingContribution(BaseModel):
    finding_id: str = ""
    source: str = ""
    severity: str = "Low"
    weight: float = 1.0
    impact: float = 0.0
    rationale: str = ""


class DetectorCheck(BaseModel):
    """Result of one detector in the pipeline. ``status`` drives coverage."""

    detector: str
    version: str = "1.0.0"
    category: str = "general"
    status: Literal["ran", "no_findings", "unavailable", "error", "skipped", "not_applicable"] = "ran"
    finding_count: int = 0
    limitations: str = ""
    duration_ms: int = 0


class ExplainableAssessment(BaseModel):
    verdict: AssessmentVerdict
    label: str
    threat_severity: int = 0            # 0-100, combined severity of findings
    evidence_strength: EvidenceStrength = "none"
    coverage: float = 0.0               # 0-1, applicable checks that completed
    coverage_detail: dict[str, int] = Field(default_factory=dict)
    assessment_confidence: float = 0.0  # 0-1 heuristic, not calibrated
    calibrated: bool = False            # never claim statistical calibration
    contributions: list[FindingContribution] = Field(default_factory=list)
    explanation: str = ""
    limitations: list[str] = Field(default_factory=list)


def _combine_impact(impacts: list[float]) -> float:
    """Noisy-OR combination: several independent weak signals raise risk, with diminishing returns."""
    remaining = 1.0
    for value in sorted(impacts, reverse=True):
        remaining *= 1.0 - max(0.0, min(0.95, value))
    return 1.0 - remaining


def _evidence_strength(findings, contributions: list[FindingContribution]) -> EvidenceStrength:
    if not findings:
        return "none"
    strong = sum(1 for c in contributions if c.impact >= 0.55)
    moderate = sum(1 for c in contributions if c.impact >= 0.28)
    sources = len({c.source for c in contributions if c.source})
    if strong >= 1 and (moderate >= 2 or sources >= 2):
        return "strong"
    if strong >= 1 or moderate >= 2 or (moderate >= 1 and sources >= 2):
        return "moderate"
    return "weak"


def assess(
    findings: list,
    content_type: str,
    *,
    detector_checks: Optional[list[DetectorCheck]] = None,
    evidence_available: Optional[dict[str, bool]] = None,
) -> ExplainableAssessment:
    contributions: list[FindingContribution] = []
    for f in findings:
        severity = getattr(f, "severity", "Low")
        confidence = getattr(f, "confidence", "medium")
        weight = float(getattr(f, "weight", 1.0) or 1.0)
        impact = min(0.95, _IMPACT.get(severity, 0.18) * max(0.1, weight) * _CONF_MULT.get(confidence, 1.0))
        contributions.append(
            FindingContribution(
                finding_id=getattr(f, "id", ""),
                source=getattr(f, "source", "") or getattr(f, "detector", ""),
                severity=severity,
                weight=weight,
                impact=round(impact, 3),
                rationale=f"{severity} finding with {confidence} confidence (weight {weight}).",
            )
        )
    threat = int(round(_combine_impact([c.impact for c in contributions]) * 100))

    # Coverage: share of applicable detectors that returned a usable result.
    checks = detector_checks or []
    applicable = [c for c in checks if c.status != "not_applicable"]
    completed = [c for c in applicable if c.status in ("ran", "no_findings")]
    if applicable:
        coverage = len(completed) / len(applicable)
        detail = {"applicable": len(applicable), "completed": len(completed),
                  "unavailable": sum(1 for c in applicable if c.status == "unavailable"),
                  "failed": sum(1 for c in applicable if c.status == "error"),
                  "skipped": sum(1 for c in applicable if c.status == "skipped")}
    elif evidence_available:
        coverage = sum(1 for v in evidence_available.values() if v) / max(1, len(evidence_available))
        detail = {"dimensions": len(evidence_available),
                  "completed": sum(1 for v in evidence_available.values() if v)}
    else:
        coverage = 1.0
        detail = {"applicable": 0, "completed": 0}

    strength = _evidence_strength(findings, contributions)
    factor = {"none": 0.20, "weak": 0.45, "moderate": 0.75, "strong": 1.0}[strength]
    confidence = round(max(0.0, min(1.0, coverage * (0.35 + 0.65 * factor))), 2)

    has_high = any(getattr(f, "severity", "") in ("High", "Critical") for f in findings)
    has_moderate = any(getattr(f, "severity", "") == "Moderate" for f in findings)

    if coverage < 0.5:
        verdict: AssessmentVerdict = "insufficient_evidence"
        why = "Too few applicable checks completed, so the result cannot support a conclusion."
    elif coverage < 0.75 and threat < 60:
        verdict = "inconclusive"
        why = "Some relevant checks could not run and the evidence found so far is not strong enough."
    elif strength in ("moderate", "strong") and threat >= 55 and (has_high or has_moderate):
        verdict = "high_risk"
        why = "Multiple or strong findings agree, and the applicable checks ran."
    elif has_high and strength in ("moderate", "strong"):
        verdict = "high_risk"
        why = "A high-severity finding is supported by moderate or strong evidence."
    elif threat >= 25 or has_moderate:
        verdict = "suspicious"
        why = "Some warning signs were found, but they are not enough for a high-risk result."
    elif coverage >= 0.75:
        verdict = "low_observed_risk"
        why = "The completed checks found no warning signs. This is an observed result, not proof of safety."
    else:
        verdict = "inconclusive"
        why = "The checks were too incomplete to give a clear result."

    limitations = [
        "Assessment confidence is a heuristic from check coverage and evidence strength. It is not calibrated statistics.",
        "A low result only covers the checks that ran. It does not prove the item is genuine or safe.",
    ]
    if applicable and len(completed) < len(applicable):
        missing = [c.detector for c in applicable if c.status not in ("ran", "no_findings")]
        limitations.append("Checks that did not complete: " + ", ".join(sorted(set(missing))) + ".")

    return ExplainableAssessment(
        verdict=verdict,
        label=VERDICT_LABELS[verdict],
        threat_severity=threat,
        evidence_strength=strength,
        coverage=round(coverage, 2),
        coverage_detail=detail,
        assessment_confidence=confidence,
        calibrated=False,
        contributions=contributions,
        explanation=f"{why} Potential threat severity {threat}/100, evidence {strength}, "
                    f"check coverage {int(round(coverage * 100))}%.",
        limitations=limitations,
    )
