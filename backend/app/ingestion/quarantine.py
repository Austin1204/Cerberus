"""Malformed-record quarantine handler (FR 1.1.3)."""

from __future__ import annotations

import json
import logging
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

logger = logging.getLogger("cerberus.ingestion.quarantine")

REPO_ROOT = Path(__file__).resolve().parents[3]
DEFAULT_QUARANTINE_PATH = REPO_ROOT / "data/processed/quarantine.jsonl"


def quarantine_record(
    raw_record: Any,
    source: str = "unknown",
    reason: str = "malformed record",
    quarantine_path: Path | None = None,
) -> dict[str, Any]:
    """Flag, log, and persist a malformed record rather than silently dropping it."""
    target_path = quarantine_path or DEFAULT_QUARANTINE_PATH
    target_path.parent.mkdir(parents=True, exist_ok=True)

    entry = {
        "quarantined_at": datetime.now(timezone.utc).isoformat(),
        "source": source,
        "reason": reason,
        "raw_record": raw_record,
    }
    logger.warning("Quarantined malformed record from source=%s reason=%s", source, reason)

    with target_path.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(entry, default=str) + "\n")

    return entry
