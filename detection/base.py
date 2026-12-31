"""Base classes for detection engines.

A new detector is one file in ``detection/engines/`` that subclasses
``Detector`` and has the ``@register`` decorator. The pipeline discovers it
automatically. No application file needs to change.
"""
from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any

from Risk.scoring import Finding


@dataclass
class DetectionContext:
    content_type: str = "text"          # text, email, document, image, link
    text: str = ""
    entities: dict = field(default_factory=dict)
    source: dict = field(default_factory=dict)
    metadata: dict = field(default_factory=dict)
    links: list[dict] = field(default_factory=list)
    attachments: list[str] = field(default_factory=list)
    parsed: Any = None
    extra: dict = field(default_factory=dict)
    use_llm: bool = False
    use_network: bool = False
    lang: str = "en"


class Detector(ABC):
    """One independent detection engine."""

    name: str = "unnamed_detector"
    version: str = "1.0.0"
    category: str = "general"
    content_types: tuple[str, ...] = ("text", "email", "document", "image", "link")
    requires_network: bool = False
    description: str = ""

    def applicable(self, ctx: DetectionContext) -> bool:
        return ctx.content_type in self.content_types

    @abstractmethod
    def detect(self, ctx: DetectionContext) -> list[Finding]:
        """Return structured findings. Never raise for normal bad input."""

    def limitations(self) -> str:
        return "Detector results depend on the input and on the checks that were available."
