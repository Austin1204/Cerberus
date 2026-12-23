"""Detection Agent: hybrid rules/IOCs + UNSW-NB15 ML detection with rule fallback (FR 1.2)."""

from __future__ import annotations

from app.agents.state import CerberusState
from app.detection.hybrid_detector import detect_threat


def run_detection_agent(state: CerberusState) -> CerberusState:
    event = state.get("event") or {}
    detection = detect_threat(event)
    return {"alert": detection}
