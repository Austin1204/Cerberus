"""Authentication routes: login, logout, current user."""

from fastapi import APIRouter

router = APIRouter()


@router.post("/login")
def login():
    """Verify credentials against salted hashes and return JWT."""
    return {"status": "stub", "endpoint": "auth.login"}


@router.get("/me")
def me():
    """Return authenticated user profile and role."""
    return {"status": "stub", "endpoint": "auth.me"}
