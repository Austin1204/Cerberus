"""FastAPI dependencies for JWT authentication and RBAC enforcement."""

from app.core.security import Role


def require_roles(*allowed_roles: Role):
    """Dependency factory enforcing least-privilege RBAC on API routes."""
    def _dependency():
        raise NotImplementedError("Implement JWT decode and RBAC check")

    return _dependency
