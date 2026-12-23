"""Analytics and reporting routes (FR 1.8.4)."""

from __future__ import annotations

from fastapi import APIRouter, Depends
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.api.deps import require_roles
from app.core.security import Role
from app.db.models import Alert, Event, Incident, ResponseAction, User, Verification
from app.db.session import get_db

router = APIRouter()


@router.get("/summary")
def analytics_summary(
    _user: User = Depends(
        require_roles(Role.SOC_ANALYST, Role.APPROVER, Role.ADMIN, Role.MANAGEMENT)
    ),
    db: Session = Depends(get_db),
) -> dict:
    """Return counts of events, alerts, incidents, actions, and verified outcomes."""
    events_count = db.execute(select(func.count(Event.event_id))).scalar_one()
    alerts_count = db.execute(select(func.count(Alert.alert_id))).scalar_one()
    incidents_count = db.execute(select(func.count(Incident.incident_id))).scalar_one()
    actions_count = db.execute(select(func.count(ResponseAction.action_id))).scalar_one()
    verified_count = db.execute(
        select(func.count(Verification.verification_id)).where(Verification.outcome == "verified")
    ).scalar_one()

    return {
        "events_count": events_count,
        "alerts_count": alerts_count,
        "incidents_count": incidents_count,
        "actions_count": actions_count,
        "verified_actions_count": verified_count,
    }
