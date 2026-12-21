"""Investigation Agent: correlates Neo4j graph + LLM reasoning -> evidence-backed explanation (FR 1.3.3-1.3.7)."""

from app.agents.state import CerberusState


def run_investigation_agent(state: CerberusState) -> CerberusState:
    raise NotImplementedError("Implement Investigation Agent")
