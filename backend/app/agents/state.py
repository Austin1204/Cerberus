"""Shared LangGraph state definition for the Cerberus closed loop."""

from typing import Any, TypedDict


class CerberusState(TypedDict, total=False):
    event: dict[str, Any]
    alert: dict[str, Any]
    threat_context: dict[str, Any]
    analysis_findings: dict[str, Any]
    knowledge_evidence: list[dict[str, Any]]
    investigation_result: dict[str, Any]
    proposed_action: dict[str, Any]
    risk_assessment: dict[str, Any]
    execution_result: dict[str, Any]
    verification_result: dict[str, Any]
