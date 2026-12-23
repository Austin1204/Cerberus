"""Unit tests for Qdrant + BGE RAG provenance and Neo4j attack-path correlation (FR 1.3.4, FR 1.3.6)."""

from __future__ import annotations

from app.knowledge.neo4j_store import Neo4jKnowledgeStore
from app.knowledge.qdrant_store import QdrantKnowledgeStore, build_knowledge_documents


def test_build_knowledge_documents_preserves_provenance() -> None:
    docs = build_knowledge_documents(limit_per_source=5)
    assert len(docs) >= 15
    sources = {d["source"] for d in docs}
    assert {"MITRE ATT&CK", "CISA KEV", "MITRE D3FEND", "FIRST EPSS"}.issubset(sources)

    for doc in docs:
        assert doc["source"]
        assert doc["provenance"]["file"]
        assert doc["provenance"]["record_id"]
        assert 0.0 < doc["reliability"] <= 1.0
        assert doc["retrieved_at"]


def test_rag_reliability_weighted_ranking_and_provenance() -> None:
    store = QdrantKnowledgeStore(use_remote=False, allow_model_load=False)
    docs = [
        {
            "id": "untrusted:1",
            "title": "Unverified Blog",
            "content": "SSH brute force mitigation block source IP",
            "source": "Unverified Blog",
            "provenance": {"file": "blog.txt", "record_id": "1"},
            "reliability": 0.20,
            "retrieved_at": "2026-12-23T00:00:00+00:00",
        },
        {
            "id": "official:1",
            "title": "MITRE D3FEND",
            "content": "SSH brute force mitigation block source IP",
            "source": "MITRE D3FEND",
            "provenance": {"file": "data/raw/d3fend.json", "record_id": "D3-HB"},
            "reliability": 0.98,
            "retrieved_at": "2026-12-23T00:00:00+00:00",
        },
    ]
    store.upsert_documents(docs)

    results = store.search_knowledge_with_provenance("SSH brute force mitigation", top_k=2)
    assert len(results) == 2
    assert results[0]["source"] == "MITRE D3FEND"
    assert results[0]["provenance"]["record_id"] == "D3-HB"
    assert results[0]["score"] > results[1]["score"]


def test_rag_search_over_real_datasets() -> None:
    docs = build_knowledge_documents(limit_per_source=15)
    store = QdrantKnowledgeStore(use_remote=False, allow_model_load=False)
    inserted = store.upsert_documents(docs)
    assert inserted == len(docs)

    results = store.search_knowledge_with_provenance("command injection vulnerability CISA", top_k=3)
    assert len(results) == 3
    for item in results:
        assert "source" in item and "provenance" in item and "retrieved_at" in item


def test_neo4j_store_correlates_attack_paths() -> None:
    store = Neo4jKnowledgeStore(use_driver=False)
    try:
        counts = store.load_threat_intel(limit_per_source=10)
        assert counts["techniques"] > 0
        assert counts["cves"] > 0
        assert counts["defenses"] > 0

        first_tech = next(k for k, v in store._nodes.items() if v["label"] == "Technique")
        first_cve = next(k for k, v in store._nodes.items() if v["label"] == "CVE")
        first_def = next(k for k, v in store._nodes.items() if v["label"] == "Defense")

        store.link_incident_entities(
            "INC-101",
            host="srv-auth-01",
            ip="185.220.101.45",
            technique_ids=[first_tech],
            cve_ids=[first_cve],
            defense_ids=[first_def],
        )

        paths = store.correlate_attack_paths("INC-101", max_hops=2)
        assert len(paths) >= 4
        flattened_targets = {p["path"][-1] for p in paths}
        assert {"srv-auth-01", "185.220.101.45", first_tech, first_cve}.issubset(flattened_targets)
    finally:
        store.close()
