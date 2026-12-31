"""Runs all applicable detectors and records coverage.

Each detector is isolated: one failure cannot stop the others. The checks
list records which engines ran, which were unavailable, and why. The
explainable assessment uses that list to compute check coverage.
"""
from __future__ import annotations

import logging
import os
import time
from dataclasses import dataclass, field
from typing import Optional

from detection.base import DetectionContext, Detector
from detection.registry import get_detectors
from Risk.explainable import DetectorCheck
from Risk.scoring import Finding

log = logging.getLogger("veritas.detection")


@dataclass
class PipelineResult:
    findings: list[Finding] = field(default_factory=list)
    checks: list[DetectorCheck] = field(default_factory=list)


def disabled_detectors() -> set[str]:
    raw = os.getenv("VERITAS_DISABLED_DETECTORS", "")
    return {name.strip() for name in raw.split(",") if name.strip()}


def run_pipeline(
    ctx: DetectionContext,
    *,
    only: Optional[list[str]] = None,
    exclude: Optional[set[str]] = None,
) -> PipelineResult:
    result = PipelineResult()
    disabled = disabled_detectors()
    detectors: list[Detector] = sorted(get_detectors().values(), key=lambda d: d.name)
    for detector in detectors:
        base = dict(detector=detector.name, version=detector.version, category=detector.category)
        if only is not None and detector.name not in only:
            continue
        if exclude and detector.name in exclude:
            result.checks.append(DetectorCheck(**base, status="skipped",
                                              limitations="Detector excluded for this request."))
            continue
        if detector.name in disabled:
            result.checks.append(DetectorCheck(**base, status="skipped",
                                              limitations="Detector disabled by configuration."))
            continue
        if not detector.applicable(ctx):
            result.checks.append(DetectorCheck(**base, status="not_applicable",
                                              limitations="Not applicable to this content type."))
            continue
        if detector.requires_network and not ctx.use_network:
            result.checks.append(DetectorCheck(**base, status="unavailable",
                                              limitations="External lookup is not enabled for this run."))
            continue
        started = time.perf_counter()
        try:
            found = detector.detect(ctx) or []
            duration = int((time.perf_counter() - started) * 1000)
            # A detector can return (findings, status, limitations) via ctx.extra marker
            status = "ran" if found else "no_findings"
            limitations = detector.limitations()
            override = ctx.extra.get("_detector_status", {}).get(detector.name)
            if override:
                status = override.get("status", status)
                limitations = override.get("limitations", limitations)
            result.findings.extend(found)
            result.checks.append(DetectorCheck(**base, status=status, finding_count=len(found),
                                              limitations=limitations, duration_ms=duration))
        except Exception as error:  # isolate detector failures
            log.warning("Detector %s failed: %s", detector.name, type(error).__name__)
            result.checks.append(DetectorCheck(**base, status="error", finding_count=0,
                                              limitations=f"Detector failed ({type(error).__name__})."))
    return result


def build_context_from_response(response, text: str = "", **kwargs) -> DetectionContext:
    """Convenience: build a context from an existing AnalysisResponse."""
    entities = response.entities.model_dump() if hasattr(response.entities, "model_dump") else {}
    options = {
        "links": [{"url": u} for u in entities.get("urls", [])],
        "attachments": list(entities.get("attachments", [])),
    }
    options.update(kwargs)
    return DetectionContext(
        content_type=response.content_type,
        text=text or "",
        entities=entities,
        source=response.source,
        **options,
    )


def apply_to_response(response, text: str = "", **kwargs):
    """Run the pipeline and merge its findings and checks into a response."""
    from Risk.scoring import merge_pipeline

    ctx = build_context_from_response(response, text, **kwargs)
    result = run_pipeline(ctx)
    return merge_pipeline(response, result.findings, result.checks)
