"""Salted password hashing, JWT issuance/verification, and RBAC role definitions."""

from enum import StrEnum


class Role(StrEnum):
    SOC_ANALYST = "SOC Analyst"
    APPROVER = "Approver / SOC Lead"
    ADMIN = "Administrator"
    MANAGEMENT = "Management"


def verify_password(plain_password: str, password_hash: str) -> bool:
    """Verify a plaintext password against a stored salted hash."""
    raise NotImplementedError("Implement Argon2/salted hash verification")


def create_access_token(subject: str, role: Role) -> str:
    """Issue a signed JWT with expiry."""
    raise NotImplementedError("Implement JWT issuance")
