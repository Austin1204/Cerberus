"""Post-action verification loop comparing expected vs. observed state (FR 1.6.2, FR 1.6.3)."""

from __future__ import annotations

from typing import Any


def verify_action_outcome(
    action_type: str,
    target: str,
    execution_result: dict[str, Any],
    observed_state: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Compare expected vs observed state; unverifiable actions are treated as failed."""
    exec_status = str(execution_result.get("status", ""))
    if exec_status != "executed":
        return {
            "outcome": "failed",
            "details": {"reason": f"Execution did not succeed: {exec_status}", "target": target},
            "feedback": {"adjust_risk_weight": 0.05},
        }

    if action_type == "monitor_only":
        return {
            "outcome": "verified",
            "details": {"action_type": action_type, "target": target, "confirmed": True},
            "feedback": {"adjust_risk_weight": 0.0, "remediation_confirmed": True},
        }

    if observed_state is None:
        return {
            "outcome": "failed",
            "details": {
                "reason": "Missing observed post-action state; unverifiable actions are treated as failed",
                "target": target,
            },
            "feedback": {"adjust_risk_weight": 0.1},
        }

    expected_blocked = action_type in {"block_ip", "isolate_host", "disable_user"}
    actual_blocked = observed_state.get("blocked")
    if actual_blocked is None:
        return {
            "outcome": "failed",
            "details": {"reason": "Unverifiable observed state treated as failed", "target": target},
            "feedback": {"adjust_risk_weight": 0.1},
        }

    matched = bool(actual_blocked) == expected_blocked
    return {
        "outcome": "verified" if matched else "failed",
        "details": {"expected_blocked": expected_blocked, "actual_blocked": bool(actual_blocked), "target": target},
        "feedback": {"remediation_confirmed": matched},
    }
