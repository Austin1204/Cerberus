"""Integration tests for FastAPI API Gateway: health/ready, logout revocation, assets/policies, evidence."""

from __future__ import annotations

from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.core.security import Role, hash_password
from app.db.models import User
from app.db.session import Base, get_db
from app.main import app


def _setup_client():
    engine = create_engine(
        "sqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
        future=True,
    )
    Base.metadata.create_all(bind=engine)
    TestingSession = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)

    def _override_get_db():
        db = TestingSession()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = _override_get_db
    with TestingSession() as db:
        db.add(User(username="admin", password_hash=hash_password("Admin123!"), role=str(Role.ADMIN)))
        db.commit()
    return TestClient(app)


def test_health_ready_logout_and_admin_crud() -> None:
    client = _setup_client()
    try:
        assert client.get("/health").json() == {"status": "ok"}
        assert client.get("/ready").status_code == 200

        token = client.post(
            "/api/v1/auth/login", json={"username": "admin", "password": "Admin123!"}
        ).json()["access_token"]
        headers = {"Authorization": f"Bearer {token}"}

        asset_resp = client.post(
            "/api/v1/admin/assets",
            headers=headers,
            json={"name": "srv-auth-01", "type": "server", "criticality": 0.9},
        )
        assert asset_resp.status_code == 201
        assert asset_resp.json()["criticality"] == 0.9

        pol_resp = client.post(
            "/api/v1/admin/policies",
            headers=headers,
            json={"action_type": "block_ip", "max_auto_risk": 0.3, "deny_above": 0.95, "enabled": True},
        )
        assert pol_resp.status_code == 201

        logout_resp = client.post("/api/v1/auth/logout", headers=headers)
        assert logout_resp.status_code == 200

        reused = client.get("/api/v1/auth/me", headers=headers)
        assert reused.status_code == 401
    finally:
        app.dependency_overrides.clear()
