"""Telemetry ingestion routes (FR 1.1)."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Body, Depends
from sqlalchemy.orm import Session

from app.api.deps import require_roles
from app.core.security import Role
from app.db.models import User
from app.db.session import get_db
from app.ingestion.normalizer import ingest_event_batch

router = APIRouter()


@router.post("/events")
def ingest_events(
    payload: Any = Body(...),
    _user: User = Depends(require_roles(Role.SOC_ANALYST, Role.ADMIN)),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Normalise incoming telemetry events, quarantine malformed records, and run hybrid detection."""
    if isinstance(payload, dict) and "records" in payload and isinstance(payload["records"], list):
        records = payload["records"]
    elif isinstance(payload, list):
        records = payload
    else:
        records = [payload]

    return ingest_event_batch(db, records)
