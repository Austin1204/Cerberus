"""Risk Agent: Zero-Trust policy validation (allow / require_approval / deny); fail-closed (FR 1.5, NFR 1.3.3)."""

from __future__ import annotations

from typing import Any

from app.agents.response_agent import PERMITTED_ACTIONS
from app.agents.state import CerberusState

ACTION_IMPACT_WEIGHTS = {
    "monitor_only": 0.10,
    "block_ip": 0.65,
    "disable_user": 0.80,
    "isolate_host": 0.90,
}


def evaluate_risk_and_policy(
    proposed_action: dict[str, Any],
    *,
    detection_score: float,
    asset_criticality: float = 0.5,
    kev_exploited: bool = False,
    max_auto_risk: float = 0.35,
    deny_above: float = 0.95,
    verification_penalty: float = 0.0,
) -> dict[str, Any]:
    """Compute risk score and Zero-Trust policy decision; fail closed on any invalid input."""
    try:
        action_type = str(proposed_action.get("action_type", ""))
        if action_type not in PERMITTED_ACTIONS:
            return {
                "risk_score": 1.0,
                "policy_decision": "deny",
                "reason": f"Action '{action_type}' is not in permitted action set.",
            }

        impact = ACTION_IMPACT_WEIGHTS[action_type]
        crit = max(0.0, min(1.0, float(asset_criticality)))
        det = max(0.0, min(1.0, float(detection_score)))
        kev_boost = 0.10 if kev_exploited else 0.0
        risk_score = round(
            min(1.0, 0.5 * impact + 0.3 * crit + 0.2 * det + kev_boost + verification_penalty),
            4,
        )

        if action_type == "monitor_only" and risk_score < max_auto_risk:
            decision = "allow"
            reason = "Low-impact monitoring action permitted automatically."
        elif risk_score > deny_above:
            decision = "deny"
            reason = f"Risk score {risk_score:.2f} exceeds maximum automated/approval threshold."
        else:
            decision = "require_approval"
            reason = f"Zero-Trust policy requires explicit human approval (risk={risk_score:.2f})."

        return {
            "risk_score": risk_score,
            "policy_decision": decision,
            "reason": reason,
        }
    except Exception as exc:  # noqa: BLE001
        return {
            "risk_score": 1.0,
            "policy_decision": "deny",
            "reason": f"Fail-closed Risk Agent error: {exc}",
        }


def run_risk_agent(state: CerberusState) -> CerberusState:
    proposed = state.get("proposed_action")
    if not isinstance(proposed, dict):
        return {
            "risk_assessment": {
                "risk_score": 1.0,
                "policy_decision": "deny",
                "reason": "Missing proposed_action; fail-closed deny.",
            }
        }
    alert = state.get("alert") or {}
    threat_ctx = state.get("threat_context") or {}
    det_score = float(alert.get("score", 0.5))
    crit = float(state.get("asset_criticality", 0.5))
    kev_exploited = bool(threat_ctx.get("cves"))
    return {
        "risk_assessment": evaluate_risk_and_policy(
            proposed,
            detection_score=det_score,
            asset_criticality=crit,
            kev_exploited=kev_exploited,
        )
    }
