"""Administrator routes: users and hash-chained audit verification (FR 1.7.5, FR 1.9.2, FR 1.9.3)."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import require_roles
from app.core.security import Role, hash_password
from app.db.audit import append_audit_entry, verify_audit_log
from app.db.models import AuditEntry, User
from app.db.session import get_db

router = APIRouter()


class CreateUserRequest(BaseModel):
    username: str
    password: str
    role: Role


@router.get("/users")
def list_users(
    _admin: User = Depends(require_roles(Role.ADMIN)),
    db: Session = Depends(get_db),
) -> dict:
    """List users without exposing password hashes."""
    users = db.execute(select(User).order_by(User.user_id.asc())).scalars().all()
    return {
        "items": [
            {"user_id": u.user_id, "username": u.username, "role": u.role}
            for u in users
        ],
        "count": len(users),
    }


@router.post("/users", status_code=status.HTTP_201_CREATED)
def create_user(
    payload: CreateUserRequest,
    admin_user: User = Depends(require_roles(Role.ADMIN)),
    db: Session = Depends(get_db),
) -> dict:
    """Create a new user with a salted Argon2 password hash."""
    existing = db.execute(
        select(User).where(User.username == payload.username)
    ).scalar_one_or_none()
    if existing is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Username already exists",
        )

    user = User(
        username=payload.username,
        password_hash=hash_password(payload.password),
        role=str(payload.role),
    )
    db.add(user)
    db.commit()
    db.refresh(user)
    append_audit_entry(db, actor=admin_user.username, action=f"admin.user_created:{user.username}")
    return {"user_id": user.user_id, "username": user.username, "role": user.role}


@router.get("/audit")
def list_audit_entries(
    limit: int = Query(default=100, ge=1, le=500),
    _admin: User = Depends(require_roles(Role.ADMIN)),
    db: Session = Depends(get_db),
) -> dict:
    """Return hash-chained audit log entries."""
    entries = db.execute(
        select(AuditEntry).order_by(AuditEntry.entry_id.asc()).limit(limit)
    ).scalars().all()
    return {
        "items": [
            {
                "entry_id": e.entry_id,
                "actor": e.actor,
                "action": e.action,
                "timestamp": e.timestamp.isoformat(),
                "prev_hash": e.prev_hash,
                "hash": e.hash,
            }
            for e in entries
        ],
        "count": len(entries),
    }


@router.post("/audit/verify")
def verify_audit_chain_endpoint(
    admin_user: User = Depends(require_roles(Role.ADMIN)),
    db: Session = Depends(get_db),
) -> dict:
    """Verify SHA-256 hash-chain integrity of the entire audit log."""
    valid, broken_entry_id = verify_audit_log(db)
    append_audit_entry(
        db,
        actor=admin_user.username,
        action=f"admin.audit_verify:valid={valid}",
    )
    return {
        "valid": valid,
        "broken_at_entry_id": broken_entry_id,
    }
