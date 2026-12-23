"""Append-only SHA-256 hash-chained audit log helpers (FR 1.9.2, FR 1.9.3)."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Sequence
from datetime import datetime, timezone

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.models import AuditEntry

GENESIS_HASH = "0" * 64


def _normalize_timestamp(timestamp: datetime) -> str:
    if timestamp.tzinfo is None:
        timestamp = timestamp.replace(tzinfo=timezone.utc)
    else:
        timestamp = timestamp.astimezone(timezone.utc)
    return timestamp.isoformat()


def canonical_serialize(
    actor: str,
    action: str,
    timestamp: datetime,
    prev_hash: str,
) -> str:
    """Return deterministic canonical JSON representation of an audit entry."""
    return json.dumps(
        {
            "actor": actor,
            "action": action,
            "timestamp": _normalize_timestamp(timestamp),
            "prev_hash": prev_hash,
        },
        sort_keys=True,
        separators=(",", ":"),
    )


def compute_entry_hash(
    actor: str,
    action: str,
    timestamp: datetime,
    prev_hash: str,
) -> str:
    """Compute SHA-256 hex digest for a canonicalized audit entry."""
    serialized = canonical_serialize(actor, action, timestamp, prev_hash)
    return hashlib.sha256(serialized.encode("utf-8")).hexdigest()


def append_audit_entry(
    db: Session,
    actor: str,
    action: str,
    timestamp: datetime | None = None,
) -> AuditEntry:
    """Append a new hash-chained AuditEntry to the database."""
    last_entry = db.execute(
        select(AuditEntry).order_by(AuditEntry.entry_id.desc()).limit(1)
    ).scalar_one_or_none()

    prev_hash = last_entry.hash if last_entry is not None else GENESIS_HASH
    ts = timestamp or datetime.now(timezone.utc)
    entry_hash = compute_entry_hash(actor, action, ts, prev_hash)

    entry = AuditEntry(
        actor=actor,
        action=action,
        timestamp=ts,
        prev_hash=prev_hash,
        hash=entry_hash,
    )
    db.add(entry)
    db.commit()
    db.refresh(entry)
    return entry


def verify_audit_chain(entries: Sequence[AuditEntry]) -> tuple[bool, int | None]:
    """Verify hash-chain integrity; return (True, None) or (False, broken_entry_id)."""
    expected_prev = GENESIS_HASH
    for entry in entries:
        if entry.prev_hash != expected_prev:
            return False, entry.entry_id
        expected_hash = compute_entry_hash(
            entry.actor,
            entry.action,
            entry.timestamp,
            entry.prev_hash,
        )
        if entry.hash != expected_hash:
            return False, entry.entry_id
        expected_prev = entry.hash
    return True, None


def verify_audit_log(db: Session) -> tuple[bool, int | None]:
    """Load all AuditEntry rows in order and verify the hash chain."""
    entries = db.execute(
        select(AuditEntry).order_by(AuditEntry.entry_id.asc())
    ).scalars().all()
    return verify_audit_chain(entries)
