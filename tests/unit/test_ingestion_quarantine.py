"""Unit tests for ingestion normalization, malformed-record quarantine, and retries (FR 1.1)."""

from __future__ import annotations

import json
from pathlib import Path

from sqlalchemy import select
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import sessionmaker

from app.db.models import Alert, Event
from app.db.session import create_db_engine, init_db
from app.ingestion.normalizer import ingest_event_batch, normalize_event


def _make_session():
    engine = create_db_engine("sqlite:///:memory:")
    init_db(engine)
    return sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)()


def test_normalize_event_valid_and_defaults() -> None:
    normalized = normalize_event(
        {
            "source": "linux-auth",
            "payload": {"src_ip": "10.0.0.5", "username": "alice"},
        }
    )
    assert normalized["source"] == "linux-auth"
    assert normalized["event_type"] == "generic"
    assert normalized["severity"] == "info"
    assert normalized["timestamp"].tzinfo is not None


def test_malformed_record_is_quarantined_and_valid_stored(tmp_path: Path) -> None:
    db = _make_session()
    quarantine_file = tmp_path / "quarantine.jsonl"
    try:
        records = [
            "not-a-dict",
            {"source": "", "payload": {"msg": "missing source"}},
            {"source": "fw-01", "payload": "not-a-dict"},
            {
                "timestamp": "2026-10-28T10:15:00Z",
                "source": "linux-auth",
                "event_type": "auth_failure",
                "severity": "high",
                "payload": {"src_ip": "185.220.101.45", "failed_attempts": 10},
            },
        ]
        result = ingest_event_batch(db, records, quarantine_path=quarantine_file)

        assert result["ingested_count"] == 1
        assert result["quarantined_count"] == 3
        assert result["alerts_created"] == 1
        assert quarantine_file.exists()

        lines = quarantine_file.read_text(encoding="utf-8").strip().splitlines()
        assert len(lines) == 3
        assert json.loads(lines[0])["reason"] == "Record must be a JSON object"

        events = db.execute(select(Event)).scalars().all()
        alerts = db.execute(select(Alert)).scalars().all()
        assert len(events) == 1
        assert len(alerts) == 1
    finally:
        db.close()


def test_transient_storage_failure_retries_and_succeeds(tmp_path: Path, monkeypatch) -> None:
    db = _make_session()
    quarantine_file = tmp_path / "quarantine.jsonl"
    original_commit = db.commit
    attempts = {"count": 0}

    def flaky_commit() -> None:
        attempts["count"] += 1
        if attempts["count"] == 1:
            raise OperationalError("SELECT 1", {}, Exception("transient lock"))
        original_commit()

    monkeypatch.setattr(db, "commit", flaky_commit)
    try:
        result = ingest_event_batch(
            db,
            [{"source": "sensor-1", "payload": {"src_ip": "10.0.0.1"}}],
            quarantine_path=quarantine_file,
            max_retries=3,
        )
        assert result["ingested_count"] == 1
        assert attempts["count"] >= 2
    finally:
        db.close()
