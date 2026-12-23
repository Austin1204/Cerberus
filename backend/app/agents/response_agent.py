"""Response Agent: proposes remediation from permitted actions (LLM-assisted + deterministic fallback); NO execution authority (FR 1.4)."""

from __future__ import annotations

import json

from app.agents.guardrails import wrap_untrusted_text
from app.agents.llm_router import call_llm
from app.agents.state import CerberusState

PERMITTED_ACTIONS = {"block_ip", "isolate_host", "disable_user", "monitor_only"}


def _deterministic_proposal(findings: dict, score: float) -> tuple[str, str, str]:
    src_ip = findings.get("src_ip")
    host = findings.get("host")
    username = findings.get("username")

    if score >= 0.75 and src_ip:
        return "block_ip", str(src_ip), f"High-confidence threat (score={score:.2f}); propose blocking source IP {src_ip}."
    if score >= 0.75 and host:
        return "isolate_host", str(host), f"High-confidence threat (score={score:.2f}); propose isolating host {host}."
    if score >= 0.75 and username:
        return "disable_user", str(username), f"High-confidence threat (score={score:.2f}); propose disabling account {username}."
    target = str(host or src_ip or "all")
    return "monitor_only", target, f"Score={score:.2f}; propose passive monitoring without containment."


def run_response_agent(state: CerberusState) -> CerberusState:
    findings = state.get("analysis_findings") or {}
    alert = state.get("alert") or {}
    inv = state.get("investigation_result") or {}
    score = float(alert.get("score", findings.get("detection_score", 0.0)))

    action_type, target, rationale = _deterministic_proposal(findings, score)

    if inv.get("explanation"):
        untrusted_ctx = wrap_untrusted_text(
            json.dumps({"findings": findings, "explanation": inv.get("explanation")}, default=str),
            source="response_context",
        )
        llm_resp = call_llm(
            [
                {
                    "role": "system",
                    "content": (
                        "You are a SOC Response Agent with NO execution authority. "
                        "Select one action_type from [block_ip, isolate_host, disable_user, monitor_only] "
                        "and return JSON: {\"action_type\": ..., \"target\": ..., \"rationale\": ...}."
                    ),
                },
                {"role": "user", "content": untrusted_ctx},
            ],
            max_tokens=256,
        )
        if llm_resp.get("status") == "ok" and llm_resp.get("content"):
            try:
                parsed = json.loads(str(llm_resp["content"]))
                candidate_action = str(parsed.get("action_type", ""))
                candidate_target = str(parsed.get("target", "")).strip()
                if candidate_action in PERMITTED_ACTIONS and candidate_target:
                    action_type = candidate_action
                    target = candidate_target
                    rationale = str(parsed.get("rationale") or rationale)
            except Exception:  # noqa: BLE001
                pass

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
