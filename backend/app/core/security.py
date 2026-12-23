"""Salted Argon2 password hashing, JWT issuance/verification, and RBAC roles (FR 1.7)."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from enum import StrEnum
from typing import Any
from uuid import uuid4

import jwt
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError

from app.core.config import get_settings

_password_hasher = PasswordHasher()


class Role(StrEnum):
    SOC_ANALYST = "SOC Analyst"
    APPROVER = "Approver / SOC Lead"
    ADMIN = "Administrator"
    MANAGEMENT = "Management"


def hash_password(plain_password: str) -> str:
    """Hash a plaintext password with Argon2 (automatically salted)."""
    return _password_hasher.hash(plain_password)


def verify_password(plain_password: str, password_hash: str) -> bool:
    """Verify a plaintext password against a stored salted Argon2 hash."""
    try:
        return _password_hasher.verify(password_hash, plain_password)
    except (VerifyMismatchError, Exception):  # noqa: BLE001
        return False


def create_access_token(
    subject: str,
    role: Role | str,
    expires_minutes: int | None = None,
) -> str:
    """Issue a signed JWT with an expiry claim."""
    settings = get_settings()
    ttl = expires_minutes if expires_minutes is not None else settings.jwt_expire_minutes
    now = datetime.now(timezone.utc)
    payload = {
        "sub": subject,
        "role": str(role),
        "jti": uuid4().hex,
        "iat": now,
        "exp": now + timedelta(minutes=ttl),
    }
    return jwt.encode(payload, settings.jwt_secret, algorithm=settings.jwt_algorithm)


def decode_access_token(token: str) -> dict[str, Any]:
    """Decode and validate a JWT signature and expiration."""
    settings = get_settings()
    return jwt.decode(
        token,
        settings.jwt_secret,
        algorithms=[settings.jwt_algorithm],
    )
