"""Analytics and reporting routes including MTTR computation (FR 1.8.4)."""

from __future__ import annotations

from datetime import timezone

from fastapi import APIRouter, Depends
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.api.deps import require_roles
from app.core.security import Role
from app.db.models import Alert, Approval, Event, Incident, ResponseAction, User, Verification
from app.db.session import get_db

router = APIRouter()


def _compute_mttr_seconds(db: Session) -> float | None:
    rows = db.execute(
        select(Alert.timestamp, Approval.decided_at)
        .join(Incident, Incident.alert_id == Alert.alert_id)
        .join(ResponseAction, ResponseAction.incident_id == Incident.incident_id)
        .join(Approval, Approval.action_id == ResponseAction.action_id)
    ).all()
    if not rows:
        return None

    deltas: list[float] = []
    for alert_ts, decided_ts in rows:
        if alert_ts is None or decided_ts is None:
            continue
        a_ts = alert_ts if alert_ts.tzinfo else alert_ts.replace(tzinfo=timezone.utc)
        d_ts = decided_ts if decided_ts.tzinfo else decided_ts.replace(tzinfo=timezone.utc)
        deltas.append(max(0.0, (d_ts - a_ts).total_seconds()))
    return round(sum(deltas) / len(deltas), 2) if deltas else None


@router.get("/summary")
def analytics_summary(
    _user: User = Depends(
        require_roles(Role.SOC_ANALYST, Role.APPROVER, Role.ADMIN, Role.MANAGEMENT)
    ),
    db: Session = Depends(get_db),
) -> dict:
    """Return counts of events, alerts, incidents, actions, verified outcomes, and MTTR."""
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
        "mttr_seconds": _compute_mttr_seconds(db),
    }
