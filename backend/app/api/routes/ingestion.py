"""Telemetry ingestion routes."""

from fastapi import APIRouter

router = APIRouter()


@router.post("/events")
def ingest_events():
    """Normalise incoming telemetry events, quarantine malformed records, and store in Data Lake."""
    return {"status": "stub", "endpoint": "ingestion.events"}
