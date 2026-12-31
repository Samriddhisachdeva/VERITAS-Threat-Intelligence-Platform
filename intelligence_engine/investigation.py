"""Incident workflow and analyst feedback.

Groups related analyses, keeps investigation notes, tracks status changes,
confirmed findings, false-positive marks and inconclusive outcomes, and
simulates escalation. Feedback is stored for analysts only. It never changes
detector rules, weights or models automatically.
"""
from __future__ import annotations

import json
import os
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Literal, Optional

from pydantic import BaseModel, Field

DATA_FILE = Path(os.getenv("VERITAS_INCIDENTS_FILE") or (Path(__file__).resolve().parent.parent / "data" / "incidents.json"))
_lock = threading.Lock()

Status = Literal["open", "in_review", "confirmed", "false_positive", "inconclusive", "escalated"]
FindingOutcome = Literal["confirmed", "false_positive", "inconclusive"]


class Note(BaseModel):
    author: str = "analyst"
    text: str
    created_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


class FindingDecision(BaseModel):
    finding_id: str
    outcome: FindingOutcome
    note: str = ""
    created_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


class Incident(BaseModel):
    owner_id: Optional[int] = None
    incident_id: str = Field(default_factory=lambda: "INC-" + uuid.uuid4().hex[:8].upper())
    title: str
    analysis_ids: list[str] = Field(default_factory=list)
    correlations: list[dict] = Field(default_factory=list)
    status: Status = "open"
    notes: list[Note] = Field(default_factory=list)
    findings_review: list[FindingDecision] = Field(default_factory=list)
    escalation: Optional[dict] = None
    feedback_applied_to_models: bool = False
    created_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    updated_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


class IncidentCreate(BaseModel):
    title: str = Field(min_length=1, max_length=200)
    analysis_ids: list[str] = Field(default_factory=list)
    correlations: list[dict] = Field(default_factory=list)


class IncidentPatch(BaseModel):
    title: Optional[str] = None
    analysis_ids: Optional[list[str]] = None
    status: Optional[Status] = None


def _load() -> dict[str, dict]:
    try:
        return json.loads(DATA_FILE.read_text(encoding="utf-8"))
    except Exception:
        return {}


def _save(store: dict[str, dict]) -> None:
    DATA_FILE.parent.mkdir(parents=True, exist_ok=True)
    DATA_FILE.write_text(json.dumps(store, indent=2), encoding="utf-8")


def create_incident(body: IncidentCreate, owner_id: int) -> Incident:
    with _lock:
        store = _load()
        incident = Incident(owner_id=owner_id, title=body.title, analysis_ids=list(dict.fromkeys(body.analysis_ids)),
                            correlations=body.correlations)
        store[incident.incident_id] = incident.model_dump()
        _save(store)
        return incident


def list_incidents(owner_id: int) -> list[Incident]:
    with _lock:
        return [Incident.model_validate(v) for v in _load().values()
                if v.get("owner_id") == owner_id]


def get_incident(incident_id: str, owner_id: int) -> Optional[Incident]:
    with _lock:
        data = _load().get(incident_id)
    return Incident.model_validate(data) if data and data.get("owner_id") == owner_id else None


def update_incident(incident_id: str, patch: IncidentPatch, owner_id: int) -> Optional[Incident]:
    with _lock:
        store = _load()
        if incident_id not in store or store[incident_id].get("owner_id") != owner_id:
            return None
        incident = Incident.model_validate(store[incident_id])
        if patch.title is not None:
            incident.title = patch.title
        if patch.analysis_ids is not None:
            incident.analysis_ids = list(dict.fromkeys(patch.analysis_ids))
        if patch.status is not None:
            incident.status = patch.status
        incident.updated_at = datetime.now(timezone.utc).isoformat()
        store[incident_id] = incident.model_dump()
        _save(store)
        return incident


def add_note(incident_id: str, note: Note, owner_id: int) -> Optional[Incident]:
    with _lock:
        store = _load()
        if incident_id not in store or store[incident_id].get("owner_id") != owner_id:
            return None
        incident = Incident.model_validate(store[incident_id])
        incident.notes.append(note)
        incident.updated_at = datetime.now(timezone.utc).isoformat()
        store[incident_id] = incident.model_dump()
        _save(store)
        return incident


def record_feedback(incident_id: str, decision: FindingDecision, owner_id: int) -> Optional[Incident]:
    """Store analyst feedback. It is never applied to scoring automatically."""
    with _lock:
        store = _load()
        if incident_id not in store or store[incident_id].get("owner_id") != owner_id:
            return None
        incident = Incident.model_validate(store[incident_id])
        incident.findings_review = [d for d in incident.findings_review
                                    if d.finding_id != decision.finding_id]
        incident.findings_review.append(decision)
        incident.updated_at = datetime.now(timezone.utc).isoformat()
        store[incident_id] = incident.model_dump()
        _save(store)
        return incident


def escalate(incident_id: str, owner_id: int) -> Optional[Incident]:
    """Simulated escalation only. No message or ticket is sent outside VERITAS."""
    with _lock:
        store = _load()
        if incident_id not in store or store[incident_id].get("owner_id") != owner_id:
            return None
        incident = Incident.model_validate(store[incident_id])
        incident.escalation = {
            "simulated": True,
            "ticket_id": "SIM-" + uuid.uuid4().hex[:8].upper(),
            "channel": "simulation",
            "message": "Escalation was recorded inside VERITAS only. No external system was contacted.",
            "created_at": datetime.now(timezone.utc).isoformat(),
        }
        incident.status = "escalated"
        incident.updated_at = datetime.now(timezone.utc).isoformat()
        store[incident_id] = incident.model_dump()
        _save(store)
        return incident
