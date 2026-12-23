"""LangGraph closed-loop orchestration: Detect -> Investigate -> Propose -> Assess -> Execute -> Verify."""

from __future__ import annotations

from typing import Any

try:
    from langgraph.graph import END, START, StateGraph
except ImportError:  # pragma: no cover
    START = "__start__"
    END = "__end__"
    StateGraph = None  # type: ignore[assignment]

from app.agents.analysis_agent import run_analysis_agent
from app.agents.detection_agent import run_detection_agent
from app.agents.investigation_agent import run_investigation_agent
from app.agents.knowledge_agent import run_knowledge_agent
from app.agents.response_agent import run_response_agent
from app.agents.risk_agent import run_risk_agent
from app.agents.state import CerberusState
from app.agents.threat_agent import run_threat_agent
from app.agents.verification_agent import run_execution_step, run_verification_agent


class _SequentialCompiledGraph:
    """Lightweight StateGraph fallback when langgraph is not installed locally."""

    def __init__(self, steps: list[tuple[str, Any]]) -> None:
        self._steps = steps

    def invoke(self, initial_state: CerberusState) -> CerberusState:
        state: CerberusState = dict(initial_state)  # type: ignore[assignment]
        for _name, fn in self._steps:
            updates = fn(state)
            if isinstance(updates, dict):
                state.update(updates)
        return state


def build_cerberus_graph():
    """Construct and compile the LangGraph StateGraph connecting all 8 Cerberus agents."""
    steps = [
        ("detection", run_detection_agent),
        ("threat", run_threat_agent),
        ("analysis", run_analysis_agent),
        ("knowledge", run_knowledge_agent),
        ("investigation", run_investigation_agent),
        ("response", run_response_agent),
        ("risk", run_risk_agent),
        ("execute", run_execution_step),
        ("verify", run_verification_agent),
    ]
    if StateGraph is None:
        return _SequentialCompiledGraph(steps)

    graph = StateGraph(CerberusState)
    for name, fn in steps:
        graph.add_node(name, fn)

    graph.add_edge(START, "detection")
    for idx in range(len(steps) - 1):
        graph.add_edge(steps[idx][0], steps[idx + 1][0])
    graph.add_edge("verify", END)

    return graph.compile()


def run_closed_loop(
    event: dict[str, Any],
    *,
    asset_criticality: float = 0.5,
    approval_granted: bool = False,
) -> CerberusState:
    """Execute the full Cerberus closed-loop pipeline for a normalized event."""
    compiled = build_cerberus_graph()
    return compiled.invoke(
        {
            "event": event,
            "asset_criticality": asset_criticality,
            "approval_granted": approval_granted,
        }
    )
