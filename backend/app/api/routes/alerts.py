"""Alert routes (FR 1.2, FR 1.8.2)."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Query
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import require_roles
from app.core.security import Role
from app.db.models import Alert, User
from app.db.session import get_db

router = APIRouter()


@router.get("")
def list_alerts(
    limit: int = Query(default=50, ge=1, le=200),
    _user: User = Depends(
        require_roles(Role.SOC_ANALYST, Role.APPROVER, Role.ADMIN, Role.MANAGEMENT)
    ),
    db: Session = Depends(get_db),
) -> dict:
    """List generated alerts ordered by newest first."""
    alerts = db.execute(
        select(Alert).order_by(Alert.alert_id.desc()).limit(limit)
    ).scalars().all()

    return {
        "items": [
            {
                "alert_id": a.alert_id,
                "event_id": a.event_id,
                "timestamp": a.timestamp.isoformat(),
                "source": a.source,
                "method": a.method,
                "score": a.score,
                "status": a.status,
            }
            for a in alerts
        ],
        "count": len(alerts),
    }
