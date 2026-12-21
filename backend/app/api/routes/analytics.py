"""Analytics and reporting routes."""

from fastapi import APIRouter

router = APIRouter()


@router.get("/summary")
def analytics_summary():
    """Return MTTR, alert counts, and response outcome analytics."""
    return {"mttr_seconds": None, "status": "stub"}
