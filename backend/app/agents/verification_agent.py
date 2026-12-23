"""Verification Agent: confirms executed action outcomes and feeds back to loop (FR 1.6.2, FR 1.6.3)."""

from __future__ import annotations

from app.agents.state import CerberusState
from app.execution.n8n_dispatcher import dispatch_n8n_workflow
from app.execution.verifier import verify_action_outcome


def run_execution_step(state: CerberusState) -> CerberusState:
    risk = state.get("risk_assessment") or {}
    decision = risk.get("policy_decision", "deny")
    approved = bool(state.get("approval_granted", False))

    if decision == "deny" or (decision == "require_approval" and not approved):
        return {
            "execution_result": {
                "status": "blocked_by_policy" if decision == "deny" else "awaiting_approval",
                "policy_decision": decision,
            }
        }

    proposed = state.get("proposed_action") or {}
    res = dispatch_n8n_workflow(
        str(proposed.get("action_type", "monitor_only")),
        str(proposed.get("target", "")),
        proposed.get("parameters"),
    )
    return {"execution_result": res}


def run_verification_agent(state: CerberusState) -> CerberusState:
    proposed = state.get("proposed_action") or {}
    exec_result = state.get("execution_result") or {}
    if exec_result.get("status") in {"awaiting_approval", "blocked_by_policy"}:
        return {
            "verification_result": {
                "outcome": "skipped",
                "details": {"reason": exec_result.get("status")},
            }
        }

    ver = verify_action_outcome(
        str(proposed.get("action_type", "monitor_only")),
        str(proposed.get("target", "")),
        exec_result,
        observed_state=exec_result.get("observed_state"),
    )
    return {"verification_result": ver}
