"""Authentication routes: login, current user, and failed-attempt audit logging (FR 1.7)."""

from __future__ import annotations

import logging

from fastapi import APIRouter, Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import get_current_user
from app.core.security import create_access_token, decode_access_token, verify_password
from app.db.audit import append_audit_entry
from app.db.models import RevokedToken, User
from app.db.session import get_db

logger = logging.getLogger("cerberus.auth")
router = APIRouter()
_bearer = HTTPBearer(auto_error=False)


class LoginRequest(BaseModel):
    username: str
    password: str


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    username: str
    role: str


@router.post("/login", response_model=TokenResponse)
def login(payload: LoginRequest, db: Session = Depends(get_db)) -> TokenResponse:
    """Verify credentials against salted Argon2 hashes and issue a signed JWT."""
    user = db.execute(
        select(User).where(User.username == payload.username)
    ).scalar_one_or_none()

    if user is None or not verify_password(payload.password, user.password_hash):
        logger.warning("Failed login attempt for username=%s", payload.username)
        append_audit_entry(db, actor=payload.username or "anonymous", action="auth.login_failed")
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid username or password",
        )

    token = create_access_token(subject=user.username, role=user.role)
    append_audit_entry(db, actor=user.username, action="auth.login_success")
    return TokenResponse(
        access_token=token,
        username=user.username,
        role=user.role,
    )


@router.post("/logout")
def logout(
    credentials: HTTPAuthorizationCredentials | None = Depends(_bearer),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict[str, str]:
    """Revoke the current JWT by recording its JTI."""
    if credentials is not None:
        payload = decode_access_token(credentials.credentials)
        jti = payload.get("jti")
        if jti:
            existing = db.execute(select(RevokedToken).where(RevokedToken.jti == jti)).scalar_one_or_none()
            if existing is None:
                db.add(RevokedToken(jti=str(jti)))
                db.commit()
    append_audit_entry(db, actor=current_user.username, action="auth.logout")
    return {"status": "logged_out"}


@router.get("/me")
def me(current_user: User = Depends(get_current_user)) -> dict:
    """Return authenticated user profile and role."""
    return {
        "user_id": current_user.user_id,
        "username": current_user.username,
        "role": current_user.role,
    }
