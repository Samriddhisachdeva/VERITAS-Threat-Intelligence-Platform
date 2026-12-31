"""Incident workflow API routes."""
from auth import current
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

from intelligence_engine import investigation as store
from intelligence_engine.contradictions import compare_items
from intelligence_engine.investigation import (
    FindingDecision,
    IncidentCreate,
    IncidentPatch,
    Note,
)

router = APIRouter(prefix="/api/v1", tags=["investigation"], dependencies=[Depends(current)])


class NoteRequest(BaseModel):
    author: str = Field(default="analyst", max_length=80)
    text: str = Field(min_length=1, max_length=4000)


class CompareItem(BaseModel):
    id: str
    content_type: str = "text"
    text: str = Field(min_length=1, max_length=100000)


class CompareRequest(BaseModel):
    items: list[CompareItem] = Field(min_length=2, max_length=10)


def _get(incident_id: str, owner_id: int):
    incident = store.get_incident(incident_id, owner_id)
    if not incident:
        raise HTTPException(404, {"error": "not_found", "message": "Incident not found."})
    return incident


@router.post("/compare")
def compare(body: CompareRequest):
    """Compare two or more related documents/emails and return conflicting claims."""
    return compare_items([item.model_dump() for item in body.items])


@router.post("/incidents")
def create_incident(body: IncidentCreate, user=Depends(current)):
    return store.create_incident(body, user["id"]).model_dump()


@router.get("/incidents")
def list_incidents(user=Depends(current)):
    return {"incidents": [i.model_dump() for i in store.list_incidents(user["id"])]}


@router.get("/incidents/{incident_id}")
def get_incident(incident_id: str, user=Depends(current)):
    return _get(incident_id, user["id"]).model_dump()


@router.patch("/incidents/{incident_id}")
def patch_incident(incident_id: str, body: IncidentPatch, user=Depends(current)):
    incident = store.update_incident(incident_id, body, user["id"])
    if not incident:
        raise HTTPException(404, {"error": "not_found", "message": "Incident not found."})
    return incident.model_dump()


@router.post("/incidents/{incident_id}/notes")
def add_note(incident_id: str, body: NoteRequest, user=Depends(current)):
    incident = store.add_note(incident_id, Note(author=body.author, text=body.text), user["id"])
    if not incident:
        raise HTTPException(404, {"error": "not_found", "message": "Incident not found."})
    return incident.model_dump()


@router.post("/incidents/{incident_id}/feedback")
def feedback(incident_id: str, body: FindingDecision, user=Depends(current)):
    """Record analyst feedback. The response states clearly that no model was changed."""
    incident = store.record_feedback(incident_id, body, user["id"])
    if not incident:
        raise HTTPException(404, {"error": "not_found", "message": "Incident not found."})
    data = incident.model_dump()
    data["note"] = "Feedback saved for analysts. No detector, weight or model was changed automatically."
    return data


@router.post("/incidents/{incident_id}/escalate")
def escalate(incident_id: str, user=Depends(current)):
    incident = store.escalate(incident_id, user["id"])
    if not incident:
        raise HTTPException(404, {"error": "not_found", "message": "Incident not found."})
    return incident.model_dump()
