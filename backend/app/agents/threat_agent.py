"""Threat Agent: enriches detections with MITRE ATT&CK and CISA KEV context (FR 1.3.1)."""

from __future__ import annotations

from app.agents.state import CerberusState
from app.knowledge.neo4j_store import extract_attack_techniques, extract_kev_cves


def run_threat_agent(state: CerberusState) -> CerberusState:
    event = state.get("event") or {}
    alert = state.get("alert") or {}
    payload = event.get("payload") if isinstance(event.get("payload"), dict) else {}

    rule_hits = alert.get("rule_hits") or []
    techniques = extract_attack_techniques(limit=50)
    cves = extract_kev_cves(limit=50)

    matched_techniques: list[dict] = []
    if any("brute_force" in str(h) for h in rule_hits):
        matched_techniques.extend(
            t for t in techniques if "brute" in t["name"].lower() or t["id"].startswith("T1110")
        )
    if not matched_techniques and techniques:
        matched_techniques = techniques[:2]

    cve_id = payload.get("cve_id")
    matched_cves = [c for c in cves if cve_id and c["id"] == cve_id]

    return {
        "threat_context": {
            "techniques": matched_techniques[:3],
            "cves": matched_cves[:3],
            "rule_hits": rule_hits,
        }
    }
