"""Detection Agent: hybrid rules/IOCs + ML detection with rule fallback (FR 1.2)."""

from app.agents.state import CerberusState


def run_detection_agent(state: CerberusState) -> CerberusState:
    raise NotImplementedError("Implement Detection Agent")
