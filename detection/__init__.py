"""Extensible multi-engine detection package."""
from detection.base import DetectionContext, Detector
from detection.pipeline import PipelineResult, run_pipeline, apply_to_response

__all__ = ["DetectionContext", "Detector", "PipelineResult", "run_pipeline", "apply_to_response"]
