"""Incident routes: list, detail with Evidence, and sync/async closed-loop investigation (FR 1.3, FR 1.8.2)."""

from __future__ import annotations

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Query, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.agents.graph import run_closed_loop
from app.api.deps import require_roles
from app.core.security import Role
from app.db.audit import append_audit_entry
from app.db.models import Alert, Asset, Event, Evidence, Incident, ResponseAction, User
from app.db.session import SessionLocal, get_db

router = APIRouter()


def _persist_investigation(db: Session, alert: Alert, event: Event, actor_username: str) -> dict:
    host_name = event.payload.get("host") if isinstance(event.payload, dict) else None
    asset_criticality = 0.5
    if host_name:
        asset = db.execute(select(Asset).where(Asset.name == str(host_name))).scalar_one_or_none()
        if asset is not None:
            asset_criticality = float(asset.criticality)

    state = run_closed_loop(
        {
            "timestamp": event.timestamp,
            "source": event.source,
            "event_type": event.payload.get("event_type", "generic"),
            "severity": event.payload.get("severity", "medium"),
            "payload": event.payload,
        },
        asset_criticality=asset_criticality,
    )

    inv = state.get("investigation_result") or {}
    risk = state.get("risk_assessment") or {}
    proposed = state.get("proposed_action") or {}

    incident = Incident(
        alert_id=alert.alert_id,
        source=event.source,
        explanation=str(inv.get("explanation", "")),
        risk_score=float(risk.get("risk_score", 0.0)),
        status=str(inv.get("status", "investigated")),
    )
    db.add(incident)
    db.commit()
    db.refresh(incident)

    db.add(Evidence(incident_id=incident.incident_id, ref_type="telemetry", ref_id=f"event:{event.event_id}"))
    for ref in (inv.get("citations") or {}).get("knowledge_refs", []):
        db.add(
            Evidence(
                incident_id=incident.incident_id,
                ref_type="knowledge",
                ref_id=str(ref.get("id", "unknown")),
            )
        )
    for path in (inv.get("citations") or {}).get("graph_paths", []):
        db.add(
            Evidence(
                incident_id=incident.incident_id,
                ref_type="graph",
                ref_id=" -> ".join(str(n) for n in path),
            )
        )

    action = ResponseAction(
        incident_id=incident.incident_id,
        action_type=str(proposed.get("action_type", "monitor_only")),
        target=str(proposed.get("target", event.source)),
        parameters=dict(proposed.get("parameters") or {}),
        status=str((state.get("execution_result") or {}).get("status", "proposed")),
        policy_decision=str(risk.get("policy_decision", "require_approval")),
    )
    db.add(action)
    alert.status = "investigated"
    db.commit()
    db.refresh(action)

    append_audit_entry(db, actor=actor_username, action=f"incident.investigate:{incident.incident_id}")
    return {
        "incident_id": incident.incident_id,
        "action_id": action.action_id,
        "explanation": incident.explanation,
        "risk_score": incident.risk_score,
        "policy_decision": action.policy_decision,
        "action_type": action.action_type,
        "execution_status": action.status,
    }


def _background_investigate(alert_id: int, actor_username: str) -> None:
    with SessionLocal() as db:
        alert = db.execute(select(Alert).where(Alert.alert_id == alert_id)).scalar_one_or_none()
        if alert is None:
            return
        event = db.execute(select(Event).where(Event.event_id == alert.event_id)).scalar_one_or_none()
        if event is None:
            return
        _persist_investigation(db, alert, event, actor_username)


@router.get("")
def list_incidents(
    limit: int = Query(default=50, ge=1, le=200),
    _user: User = Depends(require_roles(Role.SOC_ANALYST, Role.APPROVER, Role.ADMIN)),
    db: Session = Depends(get_db),
) -> dict:
    """List investigated incidents with explanations and risk scores."""
    incidents = db.execute(
        select(Incident).order_by(Incident.incident_id.desc()).limit(limit)
    ).scalars().all()
    return {
        "items": [
            {
                "incident_id": i.incident_id,
                "alert_id": i.alert_id,
                "timestamp": i.timestamp.isoformat(),
                "source": i.source,
                "explanation": i.explanation,
                "risk_score": i.risk_score,
                "status": i.status,
            }
            for i in incidents
        ],
        "count": len(incidents),
    }


@router.get("/{incident_id}")
def get_incident_detail(
    incident_id: int,
    _user: User = Depends(require_roles(Role.SOC_ANALYST, Role.APPROVER, Role.ADMIN)),
    db: Session = Depends(get_db),
) -> dict:
    """Return full incident details with linked Evidence (telemetry, graph paths, knowledge)."""
    incident = db.execute(
        select(Incident).where(Incident.incident_id == incident_id)
    ).scalar_one_or_none()
    if incident is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found")

    evidence_rows = db.execute(
        select(Evidence).where(Evidence.incident_id == incident_id).order_by(Evidence.evidence_id.asc())
    ).scalars().all()

    return {
        "incident_id": incident.incident_id,
        "alert_id": incident.alert_id,
        "timestamp": incident.timestamp.isoformat(),
        "source": incident.source,
        "explanation": incident.explanation,
        "risk_score": incident.risk_score,
        "status": incident.status,
        "evidence": [
            {"evidence_id": ev.evidence_id, "ref_type": ev.ref_type, "ref_id": ev.ref_id}
            for ev in evidence_rows
        ],
    }


@router.post("/{alert_id}/investigate")
def investigate_alert(
    alert_id: int,
    background_tasks: BackgroundTasks,
    async_run: bool = Query(default=False),
    user: User = Depends(require_roles(Role.SOC_ANALYST, Role.APPROVER, Role.ADMIN)),
    db: Session = Depends(get_db),
) -> dict:
    """Trigger the 8-agent LangGraph closed loop synchronously or via background worker."""
    alert = db.execute(select(Alert).where(Alert.alert_id == alert_id)).scalar_one_or_none()
    if alert is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Alert not found")

    event = db.execute(select(Event).where(Event.event_id == alert.event_id)).scalar_one_or_none()
    if event is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Source event not found")

    if async_run:
        alert.status = "queued"
        db.commit()
        background_tasks.add_task(_background_investigate, alert_id, user.username)
        return {"alert_id": alert_id, "status": "queued"}

    return _persist_investigation(db, alert, event, user.username)
