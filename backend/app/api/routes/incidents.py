"""Incident routes."""

from fastapi import APIRouter

router = APIRouter()


@router.get("")
def list_incidents():
    """List investigated incidents with evidence and explanations."""
    return {"items": [], "status": "stub"}


@router.post("/{incident_id}/investigate")
def run_investigation(incident_id: int):
    """Trigger LangGraph closed-loop investigation for an incident."""
    return {"incident_id": incident_id, "status": "stub"}
