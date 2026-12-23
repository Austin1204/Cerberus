"""Integration tests for Detect -> Investigate -> Propose -> Assess -> Execute -> Verify."""

from __future__ import annotations

from unittest.mock import patch

from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.agents.graph import run_closed_loop
from app.core.security import Role, hash_password
from app.db.models import User
from app.db.session import Base, get_db
from app.detection.rules_ioc import load_ioc_ips
from app.main import app


def test_closed_loop_pipeline_end_to_end() -> None:
    bad_ip = next(iter(load_ioc_ips()))
    event = {
        "source": "linux-auth-gw",
        "event_type": "auth_failure",
        "severity": "high",
        "payload": {"src_ip": bad_ip, "host": "srv-auth-01", "failed_attempts": 15},
    }

    # Without human approval, high-risk action stops at awaiting_approval
    pending_state = run_closed_loop(event, asset_criticality=0.8, approval_granted=False)
    assert pending_state["alert"]["alert_triggered"] is True
    assert pending_state["proposed_action"]["action_type"] == "block_ip"
    assert pending_state["proposed_action"]["has_execution_authority"] is False
    assert pending_state["risk_assessment"]["policy_decision"] == "require_approval"
    assert pending_state["execution_result"]["status"] == "awaiting_approval"

    # With explicit approval + confirmed n8n observed_state, execution is verified
    mocked_n8n = {
        "status": "executed",
        "mode": "n8n_webhook",
        "observed_state": {"blocked": True},
    }
    with patch("app.agents.verification_agent.dispatch_n8n_workflow", return_value=mocked_n8n):
        approved_state = run_closed_loop(event, asset_criticality=0.8, approval_granted=True)
    assert approved_state["execution_result"]["status"] == "executed"
    assert approved_state["verification_result"]["outcome"] == "verified"


def test_closed_loop_via_api_gateway() -> None:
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
        db.add_all(
            [
                User(username="analyst", password_hash=hash_password("Analyst123!"), role=str(Role.SOC_ANALYST)),
                User(username="lead", password_hash=hash_password("Lead123!"), role=str(Role.APPROVER)),
                User(username="admin", password_hash=hash_password("Admin123!"), role=str(Role.ADMIN)),
            ]
        )
        db.commit()

    client = TestClient(app)
    try:
        analyst_token = client.post(
            "/api/v1/auth/login", json={"username": "analyst", "password": "Analyst123!"}
        ).json()["access_token"]
        lead_token = client.post(
            "/api/v1/auth/login", json={"username": "lead", "password": "Lead123!"}
        ).json()["access_token"]
        admin_token = client.post(
            "/api/v1/auth/login", json={"username": "admin", "password": "Admin123!"}
        ).json()["access_token"]

        bad_ip = next(iter(load_ioc_ips()))
        ingest_resp = client.post(
            "/api/v1/ingestion/events",
            headers={"Authorization": f"Bearer {analyst_token}"},
            json={
                "source": "fw-edge-01",
                "event_type": "auth_failure",
                "severity": "high",
                "payload": {"src_ip": bad_ip, "host": "app-01", "failed_attempts": 10},
            },
        )
        assert ingest_resp.status_code == 200
        alert_id = ingest_resp.json()["alert_ids"][0]

        inv_resp = client.post(
            f"/api/v1/incidents/{alert_id}/investigate",
            headers={"Authorization": f"Bearer {analyst_token}"},
        )
        assert inv_resp.status_code == 200
        action_id = inv_resp.json()["action_id"]
        assert inv_resp.json()["policy_decision"] == "require_approval"

        mocked_n8n = {
            "status": "executed",
            "mode": "n8n_webhook",
            "observed_state": {"blocked": True},
        }
        with patch("app.api.routes.actions.dispatch_n8n_workflow", return_value=mocked_n8n) as mock_dispatch:
            approve_resp = client.post(
                f"/api/v1/actions/{action_id}/approve",
                headers={"Authorization": f"Bearer {lead_token}"},
            )
            assert approve_resp.status_code == 200
            assert approve_resp.json()["verification"]["outcome"] == "verified"
            assert mock_dispatch.call_args.args[1] == bad_ip

        dup_resp = client.post(
            f"/api/v1/actions/{action_id}/approve",
            headers={"Authorization": f"Bearer {lead_token}"},
        )
        assert dup_resp.status_code == 409

        summary = client.get(
            "/api/v1/analytics/summary",
            headers={"Authorization": f"Bearer {analyst_token}"},
        ).json()
        assert summary["verified_actions_count"] == 1

        audit_ok = client.post(
            "/api/v1/admin/audit/verify",
            headers={"Authorization": f"Bearer {admin_token}"},
        ).json()
        assert audit_ok["valid"] is True
    finally:
        app.dependency_overrides.clear()
