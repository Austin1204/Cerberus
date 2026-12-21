"""Alert routes."""

from fastapi import APIRouter

router = APIRouter()


@router.get("")
def list_alerts():
    """List generated alerts."""
    return {"items": [], "status": "stub"}
