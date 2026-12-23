"""Common event schema normalizer with transient storage retry logic (FR 1.1.2, FR 1.1.4)."""

from __future__ import annotations

import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from sqlalchemy import select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.db.models import Alert, Event
from app.detection.hybrid_detector import detect_threat
from app.ingestion.quarantine import quarantine_record

VALID_SEVERITIES = {"info", "low", "medium", "high", "critical"}


def _parse_timestamp(value: Any) -> datetime:
    if value is None:
        return datetime.now(timezone.utc)
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    if isinstance(value, str):
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)
    raise ValueError(f"Invalid timestamp type: {type(value).__name__}")


def normalize_event(raw_record: Any) -> dict[str, Any]:
    """Normalize a raw telemetry record into the common Cerberus event schema."""
    if not isinstance(raw_record, dict):
        raise ValueError("Record must be a JSON object")

    source = raw_record.get("source")
    if not isinstance(source, str) or not source.strip():
        raise ValueError("Missing or invalid 'source' field")

    payload = raw_record.get("payload")
    if not isinstance(payload, dict):
        raise ValueError("Missing or invalid 'payload' object")

    timestamp = _parse_timestamp(raw_record.get("timestamp"))
    event_type = str(raw_record.get("event_type") or payload.get("event_type") or "generic").strip()
    severity = str(raw_record.get("severity") or payload.get("severity") or "info").strip().lower()
    if severity not in VALID_SEVERITIES:
        severity = "info"

    enriched_payload = dict(payload)
    enriched_payload.setdefault("event_type", event_type)
    enriched_payload.setdefault("severity", severity)

    return {
        "timestamp": timestamp,
        "source": source.strip(),
        "event_type": event_type,
        "severity": severity,
        "payload": enriched_payload,
    }


def _store_with_retry(
    db: Session,
    event: Event,
    *,
    max_retries: int = 3,
    backoff_seconds: float = 0.05,
) -> Event:
    last_exc: Exception | None = None
    for attempt in range(1, max_retries + 1):
        try:
            db.add(event)
            db.commit()
            db.refresh(event)
            return event
        except SQLAlchemyError as exc:
            db.rollback()
            last_exc = exc
            if attempt < max_retries:
                time.sleep(backoff_seconds * (2 ** (attempt - 1)))
    raise RuntimeError(f"Failed to persist event after {max_retries} attempts: {last_exc}")


def _is_duplicate_open_alert(
    db: Session,
    source: str,
    method: str,
    window_seconds: int = 300,
) -> bool:
    cutoff = datetime.now(timezone.utc) - timedelta(seconds=window_seconds)
    existing = db.execute(
        select(Alert.alert_id)
        .where(
            Alert.source == source,
            Alert.method == method,
            Alert.status == "open",
            Alert.timestamp >= cutoff,
        )
        .limit(1)
    ).scalar_one_or_none()
    return existing is not None


def ingest_event_batch(
    db: Session,
    records: list[Any],
    *,
    quarantine_path: Path | None = None,
    max_retries: int = 3,
    dedup_window_seconds: int = 300,
) -> dict[str, Any]:
    """Normalize, store, and run hybrid detection on a batch of telemetry records."""
    event_ids: list[int] = []
    alert_ids: list[int] = []
    deduplicated_count = 0
    quarantined: list[dict[str, Any]] = []

    for raw in records:
        source_hint = raw.get("source", "unknown") if isinstance(raw, dict) else "unknown"
        try:
            normalized = normalize_event(raw)
        except Exception as exc:  # noqa: BLE001
            quarantined.append(
                quarantine_record(
                    raw,
                    source=str(source_hint),
                    reason=str(exc),
                    quarantine_path=quarantine_path,
                )
            )
            continue

        event_row = Event(
            timestamp=normalized["timestamp"],
            source=normalized["source"],
            payload=normalized["payload"],
        )
        stored_event = _store_with_retry(db, event_row, max_retries=max_retries)
        event_ids.append(stored_event.event_id)

        detection = detect_threat(normalized)
        if detection["alert_triggered"]:
            if dedup_window_seconds > 0 and _is_duplicate_open_alert(
                db, stored_event.source, detection["method"], window_seconds=dedup_window_seconds
            ):
                deduplicated_count += 1
                continue
            alert_row = Alert(
                event_id=stored_event.event_id,
                timestamp=stored_event.timestamp,
                source=stored_event.source,
                method=detection["method"],
                score=detection["score"],
                status="open",
            )
            db.add(alert_row)
            db.commit()
            db.refresh(alert_row)
            alert_ids.append(alert_row.alert_id)

    return {
        "ingested_count": len(event_ids),
        "quarantined_count": len(quarantined),
        "alerts_created": len(alert_ids),
        "deduplicated_count": deduplicated_count,
        "event_ids": event_ids,
        "alert_ids": alert_ids,
        "quarantined": quarantined,
    }
