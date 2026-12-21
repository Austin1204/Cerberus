"""Threat Agent: enriches detections with MITRE ATT&CK, Sigma, and CVE context (FR 1.3.1)."""

from app.agents.state import CerberusState


def run_threat_agent(state: CerberusState) -> CerberusState:
    raise NotImplementedError("Implement Threat Agent")
