"""Risk Agent: Zero-Trust policy validation (allow / require_approval / deny); fail-closed (FR 1.5, NFR 1.3.3)."""

from app.agents.state import CerberusState


def run_risk_agent(state: CerberusState) -> CerberusState:
    raise NotImplementedError("Implement Risk Agent")
