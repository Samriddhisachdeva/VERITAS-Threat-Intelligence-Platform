"""Extensible threat-intelligence knowledge base.

Rules live in a JSON configuration file (or a file path given by
``VERITAS_RULES_FILE``). A rule can be added, disabled, expired or given a
trusted-source exception without changing application source code.
"""
from __future__ import annotations

import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Literal, Optional

from pydantic import BaseModel, Field, field_validator

DEFAULT_RULES_FILE = Path(__file__).resolve().parent / "rules.json"

Severity = Literal["Low", "Moderate", "High", "Critical"]
Confidence = Literal["low", "medium", "high"]
Dimension = Literal["authenticity", "security", "trustworthiness"]


class KnowledgeRule(BaseModel):
    id: str
    version: str = "1.0"
    name: str
    type_label: str = ""
    description: str = ""
    evidence_description: str = ""
    category: str = "general"
    dimension: Dimension = "security"
    severity: Severity = "Moderate"
    pattern: str
    weight: float = 1.0
    confidence: Confidence = "medium"
    applies_to: list[str] = Field(default_factory=lambda: ["text", "email", "document"])
    enabled: bool = True
    expires_at: Optional[str] = None
    trusted_exceptions: list[str] = Field(default_factory=list)
    source: str = "knowledge_base"

    @field_validator("pattern")
    @classmethod
    def _non_empty(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("pattern must not be empty")
        return value

    def is_active(self, content_type: str, now: Optional[datetime] = None) -> tuple[bool, str]:
        if not self.enabled:
            return False, "disabled"
        if self.applies_to and content_type not in self.applies_to:
            return False, "not_applicable"
        if self.expires_at:
            try:
                expiry = datetime.fromisoformat(self.expires_at.replace("Z", "+00:00"))
                if expiry.tzinfo is None:
                    expiry = expiry.replace(tzinfo=timezone.utc)
                if expiry <= (now or datetime.now(timezone.utc)):
                    return False, "expired"
            except ValueError:
                return False, "invalid_expiry"
        return True, "active"


class RuleSet(BaseModel):
    version: str = "1"
    rules: list[KnowledgeRule] = Field(default_factory=list)


def rules_file() -> Path:
    override = (os.getenv("VERITAS_RULES_FILE") or "").strip()
    return Path(override) if override else DEFAULT_RULES_FILE


def load_rules(path: Optional[Path] = None) -> RuleSet:
    """Load and validate the knowledge base. A bad file fails closed to an empty set."""
    target = path or rules_file()
    if not target.exists():
        return RuleSet(version="missing", rules=[])
    try:
        return RuleSet.model_validate(json.loads(target.read_text(encoding="utf-8")))
    except Exception:
        return RuleSet(version="invalid", rules=[])


def active_rules(content_type: str, path: Optional[Path] = None) -> list[KnowledgeRule]:
    now = datetime.now(timezone.utc)
    return [r for r in load_rules(path).rules if r.is_active(content_type, now)[0]]
