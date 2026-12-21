"""Analysis Agent: analyses alerts and passes structured findings to Investigation Agent (FR 1.3.2)."""

from app.agents.state import CerberusState


def run_analysis_agent(state: CerberusState) -> CerberusState:
    raise NotImplementedError("Implement Analysis Agent")
