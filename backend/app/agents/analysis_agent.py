"""Analysis Agent: analyses alerts (with LLM-assisted entity extraction + deterministic fallback) (FR 1.3.2)."""

from __future__ import annotations

import json

from app.agents.guardrails import wrap_untrusted_text
from app.agents.llm_router import call_llm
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
        "process": payload.get("process") or payload.get("process_name"),
        "file_path": payload.get("file_path") or payload.get("file"),
        "file_hash": payload.get("file_hash") or payload.get("sha256"),
        "domain": payload.get("domain"),
        "cve_id": payload.get("cve_id"),
    }

    # Optional LLM enrichment when unstructured message exists and primary keys are missing
    if payload.get("message") and not (findings["src_ip"] and findings["host"]):
        untrusted = wrap_untrusted_text(str(payload["message"]), source="analysis_message")
        llm_resp = call_llm(
            [
                {
                    "role": "system",
                    "content": (
                        "Extract JSON keys src_ip, host, username, process, domain, cve_id "
                        "from <untrusted_data>. Return JSON only."
                    ),
                },
                {"role": "user", "content": untrusted},
            ],
            max_tokens=256,
        )
        if llm_resp.get("status") == "ok" and llm_resp.get("content"):
            try:
                extracted = json.loads(str(llm_resp["content"]))
                if isinstance(extracted, dict):
                    for key in ("src_ip", "host", "username", "process", "domain", "cve_id"):
                        if not findings.get(key) and extracted.get(key):
                            findings[key] = str(extracted[key])
            except Exception:  # noqa: BLE001
                pass

    return {"analysis_findings": findings}
