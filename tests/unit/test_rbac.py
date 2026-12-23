"""Unit tests for Argon2 hashing, JWT authentication, RBAC, and admin audit endpoints (FR 1.7)."""

from __future__ import annotations

from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.core.security import Role, create_access_token, hash_password, verify_password
from app.db.models import AuditEntry, User
from app.db.session import Base, get_db
from app.main import app


def _setup_test_client():
    engine = create_engine(
        "sqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
        future=True,
    )
    Base.metadata.create_all(bind=engine)
    TestingSessionLocal = sessionmaker(
        bind=engine, autoflush=False, autocommit=False, expire_on_commit=False
    )

    def _override_get_db():
        db = TestingSessionLocal()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = _override_get_db

    with TestingSessionLocal() as db:
        db.add_all(
            [
                User(username="admin", password_hash=hash_password("AdminPass123!"), role=str(Role.ADMIN)),
                User(username="analyst", password_hash=hash_password("AnalystPass123!"), role=str(Role.SOC_ANALYST)),
                User(username="lead", password_hash=hash_password("LeadPass123!"), role=str(Role.APPROVER)),
                User(username="manager", password_hash=hash_password("MgrPass123!"), role=str(Role.MANAGEMENT)),
            ]
        )
        db.commit()

    return TestClient(app), TestingSessionLocal


def test_argon2_salted_hashing() -> None:
    h1 = hash_password("Secret!123")
    h2 = hash_password("Secret!123")
    assert h1 != h2
    assert verify_password("Secret!123", h1) is True
    assert verify_password("WrongPassword", h1) is False


def test_login_failed_attempt_is_audited_and_valid_jwt_works() -> None:
    client, SessionMaker = _setup_test_client()
    try:
        bad = client.post("/api/v1/auth/login", json={"username": "analyst", "password": "wrong"})
        assert bad.status_code == 401

        with SessionMaker() as db:
            entries = db.execute(select(AuditEntry)).scalars().all()
            assert any(e.action == "auth.login_failed" and e.actor == "analyst" for e in entries)

        ok = client.post("/api/v1/auth/login", json={"username": "analyst", "password": "AnalystPass123!"})
        assert ok.status_code == 200
        token = ok.json()["access_token"]

        me = client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {token}"})
        assert me.status_code == 200
        assert me.json()["role"] == Role.SOC_ANALYST
    finally:
        app.dependency_overrides.clear()


def test_expired_and_missing_jwt_rejected() -> None:
    client, _ = _setup_test_client()
    try:
        no_auth = client.get("/api/v1/alerts")
        assert no_auth.status_code == 401

        expired_token = create_access_token("analyst", Role.SOC_ANALYST, expires_minutes=-5)
        expired_resp = client.get(
            "/api/v1/alerts",
            headers={"Authorization": f"Bearer {expired_token}"},
        )
        assert expired_resp.status_code == 401
    finally:
        app.dependency_overrides.clear()


def test_rbac_blocks_non_admin_and_allows_admin_audit_verify() -> None:
    client, _ = _setup_test_client()
    try:
        analyst_login = client.post(
            "/api/v1/auth/login", json={"username": "analyst", "password": "AnalystPass123!"}
        )
        analyst_token = analyst_login.json()["access_token"]

        forbidden_audit = client.get(
            "/api/v1/admin/audit",
            headers={"Authorization": f"Bearer {analyst_token}"},
        )
        assert forbidden_audit.status_code == 403

        forbidden_verify = client.post(
            "/api/v1/admin/audit/verify",
            headers={"Authorization": f"Bearer {analyst_token}"},
        )
        assert forbidden_verify.status_code == 403

        admin_login = client.post(
            "/api/v1/auth/login", json={"username": "admin", "password": "AdminPass123!"}
        )
        admin_token = admin_login.json()["access_token"]

        audit_list = client.get(
            "/api/v1/admin/audit",
            headers={"Authorization": f"Bearer {admin_token}"},
        )
        assert audit_list.status_code == 200
        assert audit_list.json()["count"] >= 2

        verify_resp = client.post(
            "/api/v1/admin/audit/verify",
            headers={"Authorization": f"Bearer {admin_token}"},
        )
        assert verify_resp.status_code == 200
        assert verify_resp.json() == {"valid": True, "broken_at_entry_id": None}
    finally:
        app.dependency_overrides.clear()
