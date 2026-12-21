"""Administrator routes: users, policies, and hash-chained audit verification."""

from fastapi import APIRouter

router = APIRouter()


@router.get("/users")
def list_users():
    return {"items": [], "status": "stub"}


@router.get("/audit")
def list_audit_entries():
    return {"items": [], "status": "stub"}


@router.post("/audit/verify")
def verify_audit_chain():
    """Verify SHA-256 hash chain integrity of the audit log."""
    return {"valid": True, "status": "stub"}
