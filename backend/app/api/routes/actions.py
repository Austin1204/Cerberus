"""Response action and HITL approval routes."""

from fastapi import APIRouter

router = APIRouter()


@router.get("")
def list_actions():
    """List proposed, approved, and executed response actions."""
    return {"items": [], "status": "stub"}


@router.post("/{action_id}/approve")
def approve_action(action_id: int):
    """Explicit human approval for high-risk actions (Approver / SOC Lead)."""
    return {"action_id": action_id, "decision": "approved", "status": "stub"}


@router.post("/{action_id}/reject")
def reject_action(action_id: int):
    """Explicit human rejection for high-risk actions."""
    return {"action_id": action_id, "decision": "rejected", "status": "stub"}
