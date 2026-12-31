"""Detector registry and automatic discovery."""
from __future__ import annotations

import importlib
import logging
import pkgutil
from pathlib import Path

from detection.base import Detector

log = logging.getLogger("veritas.detection")
_DETECTORS: dict[str, Detector] = {}
_DISCOVERED = False


def register(cls: type[Detector]):
    """Class decorator. Instantiates the detector and adds it to the registry."""
    instance = cls()
    if instance.name in _DETECTORS:
        raise ValueError(f"Duplicate detector name: {instance.name}")
    _DETECTORS[instance.name] = instance
    return cls


def discover(force: bool = False) -> dict[str, Detector]:
    global _DISCOVERED
    if _DISCOVERED and not force:
        return _DETECTORS
    engines_dir = Path(__file__).resolve().parent / "engines"
    for module in pkgutil.iter_modules([str(engines_dir)]):
        if module.name.startswith("_"):
            continue
        importlib.import_module(f"detection.engines.{module.name}")
    _DISCOVERED = True
    return _DETECTORS


def get_detectors() -> dict[str, Detector]:
    return discover()


def detector_catalog() -> list[dict]:
    return [
        {
            "name": d.name,
            "version": d.version,
            "category": d.category,
            "content_types": list(d.content_types),
            "requires_network": d.requires_network,
            "description": d.description,
        }
        for d in sorted(discover().values(), key=lambda d: d.name)
    ]
