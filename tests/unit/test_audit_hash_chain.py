"""Unit tests for SHA-256 hash-chained audit log and tamper detection (FR 1.9.2, FR 1.9.3)."""

from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.orm import sessionmaker

from app.db.audit import append_audit_entry, verify_audit_chain
from app.db.models import AuditEntry
from app.db.session import create_db_engine, init_db


def _make_session():
    engine = create_db_engine("sqlite:///:memory:")
    init_db(engine)
    return sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)()


def test_valid_audit_chain() -> None:
    db = _make_session()
    try:
        append_audit_entry(db, "admin", "user.login")
        append_audit_entry(db, "analyst", "incident.investigate")
        append_audit_entry(db, "lead", "action.approve")

        entries = db.execute(select(AuditEntry).order_by(AuditEntry.entry_id.asc())).scalars().all()
        assert len(entries) == 3
        assert verify_audit_chain(entries) == (True, None)
    finally:
        db.close()


def test_tampered_payload_and_hash_detected() -> None:
    db = _make_session()
    try:
        e1 = append_audit_entry(db, "admin", "user.login")
        e2 = append_audit_entry(db, "analyst", "alert.triage")
        e3 = append_audit_entry(db, "lead", "action.approve")

        original_action = e2.action
        e2.action = "action.bypass"
        assert verify_audit_chain([e1, e2, e3]) == (False, e2.entry_id)

        e2.action = original_action
        e2.hash = "f" * 64
        assert verify_audit_chain([e1, e2, e3]) == (False, e2.entry_id)
    finally:
        db.close()


def test_deleted_and_reordered_middle_entry_detected() -> None:
    db = _make_session()
    try:
        e1 = append_audit_entry(db, "admin", "user.login")
        e2 = append_audit_entry(db, "analyst", "alert.triage")
        e3 = append_audit_entry(db, "lead", "action.approve")

        assert verify_audit_chain([e1, e3]) == (False, e3.entry_id)
        assert verify_audit_chain([e1, e3, e2]) == (False, e3.entry_id)
    finally:
        db.close()
