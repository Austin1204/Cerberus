"""Response Agent: proposes remediation from permitted actions; NO direct execution authority (FR 1.4)."""

from __future__ import annotations

from app.agents.state import CerberusState

PERMITTED_ACTIONS = {"block_ip", "isolate_host", "disable_user", "monitor_only"}


def run_response_agent(state: CerberusState) -> CerberusState:
    findings = state.get("analysis_findings") or {}
    alert = state.get("alert") or {}
    score = float(alert.get("score", findings.get("detection_score", 0.0)))

    src_ip = findings.get("src_ip")
    host = findings.get("host")
    username = findings.get("username")

    if score >= 0.75 and src_ip:
        action_type = "block_ip"
        target = str(src_ip)
        rationale = f"High-confidence threat (score={score:.2f}); propose blocking source IP {target}."
    elif score >= 0.75 and host:
        action_type = "isolate_host"
        target = str(host)
        rationale = f"High-confidence threat (score={score:.2f}); propose isolating host {target}."
    elif score >= 0.75 and username:
        action_type = "disable_user"
        target = str(username)
        rationale = f"High-confidence threat (score={score:.2f}); propose disabling account {target}."
    else:
        action_type = "monitor_only"
        target = str(host or src_ip or "all")
        rationale = f"Score={score:.2f}; propose passive monitoring without containment."

    assert action_type in PERMITTED_ACTIONS
    return {
        "proposed_action": {
            "action_type": action_type,
            "target": target,
            "parameters": {"source": findings.get("source"), "score": score},
            "rationale": rationale,
            "has_execution_authority": False,
        }
    }
