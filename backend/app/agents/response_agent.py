"""Response Agent: proposes remediation from permitted actions; NO direct execution authority (FR 1.4)."""

from app.agents.state import CerberusState


def run_response_agent(state: CerberusState) -> CerberusState:
    raise NotImplementedError("Implement Response Agent")
