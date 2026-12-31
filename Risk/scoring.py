"""Risk scoring and the shared Content Analysis Engine response schema.

Every analyser in Part 1 returns an ``AnalysisResponse`` built here, so all
modules use the same field names. Part 2 (Threat Intelligence) consumes the
same fields for correlation.

Scoring rules
-------------
* Each finding adds points to ONE dimension (authenticity, security or
  trustworthiness). Points depend on severity and finding weight.
* A dimension score is the sum of its points, capped at 100.
* The overall score is the weighted average of the dimensions that have
  findings, using the weights in ``severity.DIMENSION_WEIGHTS``.
* If findings span two or more dimensions, the overall score is raised
  by 10% (capped at 100), because several kinds of signal point the same way.
* Levels: 0-24 Low, 25-49 Moderate, 50-74 High, 75-100 Critical.

The 0-100 score is kept for backward compatibility. Beside it,
``assessment`` (Risk/explainable.py) separates threat severity, evidence
strength, check coverage and assessment confidence, and can return
"Inconclusive" or "Insufficient evidence".
"""
from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Literal, Optional

from pydantic import BaseModel, Field

from Risk.explainable import DetectorCheck, ExplainableAssessment, assess
from Risk.severity import (
    CROSS_DIMENSION_FACTOR,
    DIMENSION_WEIGHTS,
    DIMENSIONS,
    SEVERITY_POINTS,
    RiskLevel,
    level_for_score,
    max_severity,
)

Dimension = Literal["authenticity", "security", "trustworthiness"]
Severity = Literal["Low", "Moderate", "High", "Critical"]
Confidence = Literal["low", "medium", "high"]
DimensionStatus = Literal[
    "no_indicators",
    "suspicious_indicators",
    "verified_indicators",
    "insufficient_evidence",
]


# --------------------------------------------------------------------------
# Schema (shared API contract for Part 1)
# --------------------------------------------------------------------------

class Finding(BaseModel):
    id: str = ""
    type: str
    category: str = "general"
    dimension: Dimension = "security"
    severity: Severity = "Low"
    evidence: str = ""
    explanation: str
    source: str = ""
    confidence: Confidence = "medium"
    weight: float = 1.0
    # Multi-engine detection fields (all optional so old clients keep working).
    detector: str = ""
    detector_version: str = ""
    finding_type: str = ""
    entities: list[str] = Field(default_factory=list)
    limitations: str = ""


class DimensionScore(BaseModel):
    score: int = 0
    level: RiskLevel = RiskLevel.LOW
    status: DimensionStatus = "no_indicators"
    finding_count: int = 0


class Entities(BaseModel):
    domains: list[str] = Field(default_factory=list)
    urls: list[str] = Field(default_factory=list)
    emails: list[str] = Field(default_factory=list)
    senders: list[str] = Field(default_factory=list)
    phones: list[str] = Field(default_factory=list)
    amounts: list[str] = Field(default_factory=list)
    attachments: list[str] = Field(default_factory=list)
    other: list[str] = Field(default_factory=list)
    # Added for cross-document contradiction and campaign correlation.
    organizations: list[str] = Field(default_factory=list)
    dates: list[str] = Field(default_factory=list)
    instructions: list[str] = Field(default_factory=list)
    affiliations: list[str] = Field(default_factory=list)


class AnalysisResponse(BaseModel):
    analysis_id: str
    content_type: str
    source: dict = Field(default_factory=dict)
    risk_score: int
    risk_level: RiskLevel
    dimensions: dict[str, DimensionScore]
    findings: list[Finding]
    entities: Entities
    recommendations: list[str]
    uncertainties: list[str]
    summary: str
    notes: list[str] = Field(default_factory=list)
    created_at: str
    assessment: Optional[ExplainableAssessment] = None
    detector_checks: list[DetectorCheck] = Field(default_factory=list)


# --------------------------------------------------------------------------
# Finding helper
# --------------------------------------------------------------------------

def make_finding(
    type: str,
    explanation: str,
    *,
    dimension: Dimension = "security",
    severity: Severity = "Low",
    evidence: str = "",
    category: str = "general",
    source: str = "",
    confidence: Confidence = "medium",
    weight: float = 1.0,
    detector: str = "",
    detector_version: str = "",
    finding_type: str = "",
    entities: Optional[list[str]] = None,
    limitations: str = "",
) -> Finding:
    """Create one finding. ``type`` is the short label shown to the user."""
    clean_evidence = " ".join((evidence or "").split())
    if len(clean_evidence) > 400:
        clean_evidence = clean_evidence[:397].rstrip() + "..."
    return Finding(
        type=type,
        category=category,
        dimension=dimension,
        severity=severity,
        evidence=clean_evidence,
        explanation=explanation,
        source=source,
        confidence=confidence,
        weight=weight,
        detector=detector or source,
        detector_version=detector_version,
        finding_type=finding_type or category,
        entities=list(entities or []),
        limitations=limitations,
    )


def findings_from_url_signals(
    url: str,
    signals: list[dict],
    *,
    source: str,
    dimension: Dimension = "security",
    context: str = "",
    category: str = "link",
) -> list[Finding]:
    """Convert ``severity.url_signals`` output into findings."""
    findings: list[Finding] = []
    for sig in signals:
        evidence = sig.get("evidence") or url
        if context:
            evidence = f"{evidence}  |  Context: {context}"
        findings.append(
            make_finding(
                sig["type"],
                sig["explanation"],
                dimension=dimension,
                severity=sig["severity"],
                evidence=evidence,
                category=category,
                source=source,
                confidence="high",
                finding_type=sig.get("code", category),
                limitations="URL structure check only. No live reputation lookup.",
            )
        )
    return findings


# --------------------------------------------------------------------------
# Recommendations
# --------------------------------------------------------------------------

_CATEGORY_RECOMMENDATIONS = {
    "link": "Do not open the flagged link directly. Open the organisation's website by typing its address yourself.",
    "credential": "Do not enter passwords, OTP codes or card details from this item. Contact the organisation using an official number or app.",
    "payment": "Do not send money or change bank details based on this item. Confirm the request by phone with a person you already know.",
    "auth": "Treat the sender as unverified. Confirm who sent this through a separate channel you already trust.",
    "impersonation": "Check the sender identity through an official channel before you reply or act.",
    "language": "Compare the claims with an official source before you act on them.",
    "clause": "Read the flagged clause carefully before you sign. Ask for a written clarification or a legal review.",
    "metadata": "Ask the sender for the original file or photo and confirm its source through a separate channel.",
    "ai_provenance": "Do not treat this image as verified evidence. Ask the source for the original capture and keep the finding as inconclusive.",
    "attachment": "Do not open the flagged attachment. Verify it with the sender through a separate channel.",
    "inconsistency": "Check why the details do not match (names, domains or dates) before you trust the item.",
}


def recommendations_for(findings: list[Finding]) -> list[str]:
    """Build plain-language next steps from the finding categories."""
    if not findings:
        return ["No action is needed based on the checks in this module. Stay careful with unexpected requests."]

    recs: list[str] = []
    ordered = sorted(findings, key=lambda f: SEVERITY_POINTS.get(f.severity, 0), reverse=True)
    for finding in ordered:
        text = _CATEGORY_RECOMMENDATIONS.get(finding.category)
        if text and text not in recs:
            recs.append(text)
        if len(recs) >= 5:
            break
    if max_severity(f.severity for f in findings) in ("High", "Critical"):
        verify = "Pause before you act on this item. Verify it through an independent channel."
        if verify not in recs:
            recs.insert(0, verify)
    return recs[:6]


# --------------------------------------------------------------------------
# Scoring
# --------------------------------------------------------------------------

def score_findings(
    findings: list[Finding],
    content_type: str,
    evidence_available: Optional[dict[str, bool]] = None,
) -> tuple[int, RiskLevel, dict[str, DimensionScore]]:
    """Calculate dimension scores, the overall score and the risk level."""
    evidence_available = evidence_available or {}
    weights = DIMENSION_WEIGHTS.get(content_type, DIMENSION_WEIGHTS["email"])

    dimensions: dict[str, DimensionScore] = {}
    for dim in DIMENSIONS:
        dim_findings = [f for f in findings if f.dimension == dim]
        points = sum(SEVERITY_POINTS.get(f.severity, 0) * max(0.1, f.weight) for f in dim_findings)
        score = int(round(min(100.0, points)))
        if dim_findings:
            status: DimensionStatus = "suspicious_indicators"
        elif evidence_available.get(dim, True):
            status = "no_indicators"
        else:
            status = "insufficient_evidence"
        dimensions[dim] = DimensionScore(
            score=score,
            level=level_for_score(score),
            status=status,
            finding_count=len(dim_findings),
        )

    active = [d for d in DIMENSIONS if dimensions[d].finding_count > 0]
    if not active:
        overall = 0
    else:
        total_weight = sum(weights[d] for d in active)
        weighted = sum(dimensions[d].score * weights[d] for d in active) / total_weight
        if len(active) >= 2:
            weighted *= CROSS_DIMENSION_FACTOR
        overall = int(round(min(100.0, weighted)))

    return overall, level_for_score(overall), dimensions


# --------------------------------------------------------------------------
# Response builder
# --------------------------------------------------------------------------

def build_response(
    *,
    content_type: str,
    findings: list[Finding],
    entities: Optional[Entities] = None,
    source: Optional[dict] = None,
    evidence_available: Optional[dict[str, bool]] = None,
    uncertainties: Optional[list[str]] = None,
    notes: Optional[list[str]] = None,
    summary: Optional[str] = None,
    analysis_id: Optional[str] = None,
    detector_checks: Optional[list[DetectorCheck]] = None,
    assessment: Optional[ExplainableAssessment] = None,
) -> AnalysisResponse:
    """Assemble the standard Part 1 response for any content type."""
    findings = sorted(
        findings,
        key=lambda f: (SEVERITY_POINTS.get(f.severity, 0), f.weight),
        reverse=True,
    )
    for index, finding in enumerate(findings, 1):
        finding.id = f"F{index}"
        if not finding.finding_type:
            finding.finding_type = finding.category

    overall, level, dimensions = score_findings(findings, content_type, evidence_available)
    checks = list(detector_checks or [])
    final_assessment = assessment or assess(
        findings, content_type, detector_checks=checks, evidence_available=evidence_available
    )
    return AnalysisResponse(
        analysis_id=analysis_id or f"A-{uuid.uuid4().hex[:8].upper()}",
        content_type=content_type,
        source=source or {},
        risk_score=overall,
        risk_level=level,
        dimensions=dimensions,
        findings=findings,
        entities=entities or Entities(),
        recommendations=recommendations_for(findings),
        uncertainties=uncertainties or [],
        summary=summary or build_summary(content_type, findings, overall, level),
        notes=notes or [],
        created_at=datetime.now(timezone.utc).isoformat(),
        assessment=final_assessment,
        detector_checks=checks,
    )


def build_summary(content_type: str, findings: list[Finding], score: int, level: RiskLevel) -> str:
    """One short paragraph, written directly to the user."""
    label = {
        "document": "document",
        "email": "email",
        "text": "message",
        "image": "image",
    }.get(content_type, content_type)
    if not findings:
        return (
            f"We checked this {label} and found no warning signs in the checks that ran. "
            f"Risk score {score}/100 ({level.value}). This does not mean the {label} is safe."
        )
    counts: dict[str, int] = {}
    for finding in findings:
        counts[finding.severity] = counts.get(finding.severity, 0) + 1
    count_text = ", ".join(
        f"{counts[s]} {s.lower()}" for s in ("Critical", "High", "Moderate", "Low") if counts.get(s)
    )
    top = findings[0]
    return (
        f"We found {len(findings)} warning sign(s) in this {label} ({count_text}). "
        f"Risk score {score}/100 ({level.value}). "
        f"The main thing to check is: {top.type}. {top.explanation}"
    )


def merge_pipeline(
    response: AnalysisResponse,
    pipeline_findings: list[Finding],
    checks: list[DetectorCheck],
) -> AnalysisResponse:
    """Add detector-pipeline findings to an existing response, remove duplicates, and re-score."""
    existing_keys = {(f.type.lower(), f.evidence[:120].lower()) for f in response.findings}
    merged = list(response.findings)
    for finding in pipeline_findings:
        key = (finding.type.lower(), finding.evidence[:120].lower())
        if key in existing_keys:
            continue
        existing_keys.add(key)
        merged.append(finding)
    data = response.model_dump()
    data["findings"] = merged
    data["detector_checks"] = [c.model_dump() for c in checks]
    rebuilt = build_response(
        content_type=response.content_type,
        findings=merged,
        entities=response.entities,
        source=response.source,
        uncertainties=response.uncertainties,
        notes=response.notes,
        summary=response.summary if not pipeline_findings else None,
        analysis_id=response.analysis_id,
        detector_checks=checks,
    )
    rebuilt.detector_checks = checks
    return rebuilt
