"""Analysis Agent: analyses alerts and passes structured findings to Investigation Agent (FR 1.3.2)."""

from __future__ import annotations

from app.agents.state import CerberusState


def run_analysis_agent(state: CerberusState) -> CerberusState:
    event = state.get("event") or {}
    alert = state.get("alert") or {}
    payload = event.get("payload") if isinstance(event.get("payload"), dict) else {}

    findings = {
        "source": event.get("source", "unknown"),
        "event_type": event.get("event_type", "generic"),
        "severity": event.get("severity", "info"),
        "detection_method": alert.get("method", "unknown"),
        "detection_score": float(alert.get("score", 0.0)),
        "src_ip": payload.get("src_ip"),
        "host": payload.get("host"),
        "username": payload.get("username"),
        "cve_id": payload.get("cve_id"),
    }
    return {"analysis_findings": findings}
