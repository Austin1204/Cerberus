"""Knowledge Agent: provenance-aware RAG over Qdrant using local BGE embeddings (FR 1.3.6)."""

from __future__ import annotations

from functools import lru_cache

from app.agents.state import CerberusState
from app.knowledge.qdrant_store import QdrantKnowledgeStore, build_knowledge_documents


@lru_cache
def _get_seeded_store() -> QdrantKnowledgeStore:
    store = QdrantKnowledgeStore(use_remote=True, allow_model_load=False)
    docs = build_knowledge_documents(limit_per_source=40)
    store.upsert_documents(docs)
    return store


def run_knowledge_agent(state: CerberusState) -> CerberusState:
    findings = state.get("analysis_findings") or {}
    alert = state.get("alert") or {}

    query_parts = [
        str(findings.get("event_type", "")),
        str(findings.get("severity", "")),
        " ".join(str(h) for h in alert.get("rule_hits", [])),
        str(findings.get("cve_id") or ""),
    ]
    query = " ".join(p for p in query_parts if p).strip() or "security incident mitigation"
    evidence = _get_seeded_store().search_knowledge_with_provenance(query, top_k=3)
    return {"knowledge_evidence": evidence}
