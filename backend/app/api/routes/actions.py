"""Response action and HITL approval routes (FR 1.5, FR 1.6)."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import require_roles
from app.core.security import Role
from app.db.audit import append_audit_entry
from app.db.models import Approval, Incident, ResponseAction, User, Verification
from app.db.session import get_db
from app.execution.n8n_dispatcher import dispatch_n8n_workflow
from app.execution.verifier import verify_action_outcome

router = APIRouter()


@router.get("")
def list_actions(
    limit: int = Query(default=50, ge=1, le=200),
    _user: User = Depends(
        require_roles(Role.SOC_ANALYST, Role.APPROVER, Role.ADMIN)
    ),
    db: Session = Depends(get_db),
) -> dict:
    """List proposed, approved, and executed response actions."""
    actions = db.execute(
        select(ResponseAction).order_by(ResponseAction.action_id.desc()).limit(limit)
    ).scalars().all()
    return {
        "items": [
            {
                "action_id": a.action_id,
                "incident_id": a.incident_id,
                "action_type": a.action_type,
                "target": a.target,
                "status": a.status,
                "policy_decision": a.policy_decision,
            }
            for a in actions
        ],
        "count": len(actions),
    }


@router.post("/{action_id}/approve")
def approve_action(
    action_id: int,
    approver: User = Depends(require_roles(Role.APPROVER)),
    db: Session = Depends(get_db),
) -> dict:
    """Record explicit human approval, execute via n8n, and verify outcome."""
    action = db.execute(
        select(ResponseAction).where(ResponseAction.action_id == action_id)
    ).scalar_one_or_none()
    if action is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="ResponseAction not found")
    if action.status not in {"proposed", "awaiting_approval"}:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Action already finalized with status={action.status}",
        )
    if action.policy_decision == "deny":
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Action was denied by Zero-Trust policy and cannot be approved",
        )
    if action.status not in {"proposed", "awaiting_approval"}:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Action already finalized with status={action.status}",
        )

    approval = Approval(action_id=action.action_id, user_id=approver.user_id, decision="approved")
    db.add(approval)

    incident = db.execute(
        select(Incident).where(Incident.incident_id == action.incident_id)
    ).scalar_one_or_none()
    target = action.target or (incident.source if incident else "unknown")

    exec_result = dispatch_n8n_workflow(
        action.action_type,
        target,
        action.parameters,
        idempotency_key=f"action:{action.action_id}",
    )
    observed = exec_result.get("observed_state")
    if observed is None and isinstance(exec_result.get("response"), dict):
        observed = exec_result["response"].get("observed_state")
    ver_result = verify_action_outcome(action.action_type, target, exec_result, observed_state=observed)

    action.status = str(exec_result.get("status", "executed"))
    verification = Verification(
        action_id=action.action_id,
        outcome=str(ver_result["outcome"]),
        details=dict(ver_result["details"]),
    )
    db.add(verification)
    db.commit()

    append_audit_entry(db, actor=approver.username, action=f"action.approve:{action.action_id}")
    return {
        "action_id": action.action_id,
        "decision": "approved",
        "approver": approver.username,
        "execution": exec_result,
        "verification": ver_result,
    }


@router.post("/{action_id}/reject")
def reject_action(
    action_id: int,
    approver: User = Depends(require_roles(Role.APPROVER)),
    db: Session = Depends(get_db),
) -> dict:
    """Record explicit human rejection for a proposed response action."""
    action = db.execute(
        select(ResponseAction).where(ResponseAction.action_id == action_id)
    ).scalar_one_or_none()
    if action is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="ResponseAction not found")
    if action.status not in {"proposed", "awaiting_approval"}:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Action already finalized with status={action.status}",
        )

    approval = Approval(action_id=action.action_id, user_id=approver.user_id, decision="rejected")
    action.status = "rejected"
    db.add(approval)
    db.commit()

    append_audit_entry(db, actor=approver.username, action=f"action.reject:{action.action_id}")
    return {
        "action_id": action.action_id,
        "decision": "rejected",
        "approver": approver.username,
    }
