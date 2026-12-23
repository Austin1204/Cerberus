"""Lightweight telemetry collectors (Syslog parser & JSONL file tailer) (FR 1.1.1)."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from sqlalchemy.orm import Session

from app.ingestion.normalizer import ingest_event_batch

_SYSLOG_IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


def parse_syslog_line(line: str, source: str = "syslog-udp") -> dict[str, Any]:
    """Parse a raw syslog line into a Cerberus-compatible raw telemetry dict."""
    ip_match = _SYSLOG_IP_RE.search(line)
    lowered = line.lower()
    event_type = "auth_failure" if ("failed password" in lowered or "auth" in lowered) else "syslog"
    severity = "high" if ("failed" in lowered or "error" in lowered or "denied" in lowered) else "info"
    return {
        "source": source,
        "event_type": event_type,
        "severity": severity,
        "payload": {
            "message": line.strip(),
            "src_ip": ip_match.group(0) if ip_match else None,
        },
    }


def collect_from_jsonl_file(db: Session, file_path: Path) -> dict[str, Any]:
    """Read raw JSONL telemetry records from disk and ingest them."""
    if not file_path.exists():
        return {"ingested_count": 0, "quarantined_count": 0, "alerts_created": 0}
    records: list[Any] = []
    for line in file_path.read_text(encoding="utf-8", errors="ignore").splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        try:
            records.append(json.loads(stripped))
        except json.JSONDecodeError:
            records.append(stripped)
    return ingest_event_batch(db, records)
