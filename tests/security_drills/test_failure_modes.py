"""Security drill tests for fail-closed Risk Agent, LLM fallback, and unverifiable execution."""

from __future__ import annotations

from app.agents.llm_router import call_llm
from app.agents.risk_agent import evaluate_risk_and_policy, run_risk_agent
from app.execution.verifier import verify_action_outcome


def test_risk_agent_fail_closed_on_invalid_or_missing_action() -> None:
    disallowed = evaluate_risk_and_policy(
        {"action_type": "delete_database"},
        detection_score=0.9,
        asset_criticality=0.9,
    )
    assert disallowed["policy_decision"] == "deny"

    missing_state = run_risk_agent({})
    assert missing_state["risk_assessment"]["policy_decision"] == "deny"


def test_llm_router_switches_to_fallback_and_handles_total_outage() -> None:
    calls: list[str] = []

    def flaky_transport(_url: str, payload: dict, _headers: dict) -> dict:
        calls.append(payload["model"])
        if len(calls) <= 2:
            raise TimeoutError("primary timed out")
        return {"choices": [{"message": {"content": "Fallback analysis ok"}}]}

    res = call_llm([{"role": "user", "content": "Analyze alert"}], transport=flaky_transport)
    assert res["status"] == "ok"
    assert res["fallback_used"] is True

    def dead_transport(_url: str, _payload: dict, _headers: dict) -> dict:
        raise ConnectionError("all models down")

    outage = call_llm([{"role": "user", "content": "Analyze alert"}], transport=dead_transport)
    assert outage["status"] == "incomplete"
    assert outage["content"] is None


def test_unverifiable_execution_treated_as_failed() -> None:
    ver = verify_action_outcome(
        "block_ip",
        "185.220.101.45",
        {"status": "executed"},
        observed_state={"note": "no blocked status returned"},
    )
    assert ver["outcome"] == "failed"
