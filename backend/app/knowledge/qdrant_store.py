"""Qdrant vector store loader/search with local BGE embeddings and provenance (FR 1.3.6)."""

from __future__ import annotations

import csv
import gzip
import hashlib
import json
import logging
import math
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from app.core.config import get_settings

try:
    from qdrant_client import QdrantClient
    from qdrant_client.models import Distance, PointStruct, VectorParams
except ImportError:  # pragma: no cover
    QdrantClient = None  # type: ignore[assignment]

try:
    from sentence_transformers import SentenceTransformer
except ImportError:  # pragma: no cover
    SentenceTransformer = None  # type: ignore[assignment]

logger = logging.getLogger("cerberus.knowledge.qdrant")

REPO_ROOT = Path(__file__).resolve().parents[3]
DEFAULT_ATTACK_JSON = REPO_ROOT / "data/raw/enterprise-attack.json"
DEFAULT_KEV_JSON = REPO_ROOT / "data/raw/cisa_kev.json"
DEFAULT_D3FEND_JSON = REPO_ROOT / "data/raw/d3fend.json"
DEFAULT_EPSS_GZ = REPO_ROOT / "data/raw/epss_scores-current.csv.gz"

VECTOR_DIM = 384
_EMBEDDER_CACHE: dict[str, Any] = {}


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _deterministic_fallback_embed(text: str, dim: int = VECTOR_DIM) -> list[float]:
    """Lightweight normalized token-hash embedding when local BGE weights are unavailable."""
    vec = [0.0] * dim
    tokens = [tok for tok in text.lower().split() if tok]
    if not tokens:
        return vec
    for tok in tokens:
        digest = hashlib.sha256(tok.encode("utf-8")).digest()
        idx = int.from_bytes(digest[:4], "big") % dim
        sign = 1.0 if digest[4] % 2 == 0 else -1.0
        vec[idx] += sign
    norm = math.sqrt(sum(v * v for v in vec)) or 1.0
    return [v / norm for v in vec]


def embed_texts(
    texts: list[str],
    model_name: str | None = None,
    *,
    allow_model_load: bool = True,
) -> list[list[float]]:
    """Embed texts using local BGE Sentence Transformers, with offline deterministic fallback."""
    if not texts:
        return []
    name = model_name or get_settings().embedding_model

    if allow_model_load and SentenceTransformer is not None:
        try:
            if name not in _EMBEDDER_CACHE:
                _EMBEDDER_CACHE[name] = SentenceTransformer(name, local_files_only=True)
            model = _EMBEDDER_CACHE[name]
            vectors = model.encode(texts, normalize_embeddings=True)
            return [vec.tolist() for vec in vectors]
        except Exception as exc:  # noqa: BLE001
            logger.info("Local BGE model not cached (%s); using deterministic vector fallback.", exc)

    return [_deterministic_fallback_embed(t) for t in texts]


def _cosine_similarity(a: list[float], b: list[float]) -> float:
    dot = sum(x * y for x, y in zip(a, b))
    na = math.sqrt(sum(x * x for x in a)) or 1.0
    nb = math.sqrt(sum(y * y for y in b)) or 1.0
    return max(0.0, min(1.0, dot / (na * nb)))


def build_knowledge_documents(
    attack_path: Path = DEFAULT_ATTACK_JSON,
    kev_path: Path = DEFAULT_KEV_JSON,
    d3fend_path: Path = DEFAULT_D3FEND_JSON,
    epss_path: Path = DEFAULT_EPSS_GZ,
    limit_per_source: int = 100,
) -> list[dict[str, Any]]:
    """Build provenance-tagged knowledge items from ATT&CK, KEV, D3FEND, and EPSS."""
    docs: list[dict[str, Any]] = []
    now_iso = _utc_now_iso()

    if attack_path.exists():
        bundle = json.loads(attack_path.read_text(encoding="utf-8"))
        count = 0
        for obj in bundle.get("objects", []):
            if obj.get("type") != "attack-pattern" or obj.get("revoked"):
                continue
            ext_id = next(
                (
                    r.get("external_id")
                    for r in obj.get("external_references", [])
                    if r.get("source_name") == "mitre-attack"
                ),
                None,
            )
            if not ext_id:
                continue
            name = obj.get("name", ext_id)
            desc = (obj.get("description") or "")[:600]
            docs.append(
                {
                    "id": f"attack:{ext_id}",
                    "title": f"{ext_id} - {name}",
                    "content": f"MITRE ATT&CK {ext_id} ({name}): {desc}",
                    "source": "MITRE ATT&CK",
                    "provenance": {"file": attack_path.as_posix(), "record_id": ext_id},
                    "reliability": 0.98,
                    "retrieved_at": now_iso,
                }
            )
            count += 1
            if count >= limit_per_source:
                break

    if kev_path.exists():
        kev_data = json.loads(kev_path.read_text(encoding="utf-8"))
        for vuln in kev_data.get("vulnerabilities", [])[:limit_per_source]:
            cve_id = vuln.get("cveID", "")
            if not cve_id:
                continue
            docs.append(
                {
                    "id": f"kev:{cve_id}",
                    "title": f"{cve_id} - {vuln.get('vulnerabilityName', '')}",
                    "content": (
                        f"CISA KEV {cve_id} ({vuln.get('vendorProject', '')} "
                        f"{vuln.get('product', '')}): {vuln.get('shortDescription', '')} "
                        f"Required Action: {vuln.get('requiredAction', '')}"
                    ),
                    "source": "CISA KEV",
                    "provenance": {"file": kev_path.as_posix(), "record_id": cve_id},
                    "reliability": 0.99,
                    "retrieved_at": now_iso,
                }
            )

    if d3fend_path.exists():
        d3f_data = json.loads(d3fend_path.read_text(encoding="utf-8"))
        count = 0
        for node in d3f_data.get("@graph", []):
            d3f_id = node.get("d3f:d3fend-id")
            label = node.get("rdfs:label")
            if not d3f_id or not label:
                continue
            docs.append(
                {
                    "id": f"d3fend:{d3f_id}",
                    "title": f"{d3f_id} - {label}",
                    "content": f"MITRE D3FEND {d3f_id} ({label}): {node.get('d3f:definition', '')}",
                    "source": "MITRE D3FEND",
                    "provenance": {"file": d3fend_path.as_posix(), "record_id": str(d3f_id)},
                    "reliability": 0.98,
                    "retrieved_at": now_iso,
                }
            )
            count += 1
            if count >= limit_per_source:
                break

    if epss_path.exists():
        with gzip.open(epss_path, "rt", encoding="utf-8", errors="ignore") as handle:
            lines = (line for line in handle if not line.startswith("#"))
            reader = csv.DictReader(lines)
            for idx, row in enumerate(reader):
                if idx >= limit_per_source:
                    break
                cve_id = row.get("cve", "")
                if not cve_id:
                    continue
                docs.append(
                    {
                        "id": f"epss:{cve_id}",
                        "title": f"EPSS {cve_id}",
                        "content": (
                            f"FIRST EPSS {cve_id}: exploit probability={row.get('epss')}, "
                            f"percentile={row.get('percentile')}"
                        ),
                        "source": "FIRST EPSS",
                        "provenance": {"file": epss_path.as_posix(), "record_id": cve_id},
                        "reliability": 0.96,
                        "retrieved_at": now_iso,
                    }
                )

    return docs


class QdrantKnowledgeStore:
    """Qdrant vector store with reliability-weighted provenance-aware RAG retrieval."""

    def __init__(self, use_remote: bool = True, allow_model_load: bool = True) -> None:
        self._client = None
        self._collection = get_settings().qdrant_collection
        self._allow_model_load = allow_model_load
        self._local_items: list[dict[str, Any]] = []

        if use_remote and QdrantClient is not None:
            try:
                client = QdrantClient(url=get_settings().qdrant_url, timeout=3.0)
                client.get_collections()
                self._client = client
            except Exception as exc:  # noqa: BLE001
                logger.info("Qdrant not reachable (%s); using in-memory vector store.", exc)

    def _ensure_collection(self) -> None:
        if self._client is None:
            return
        existing = {c.name for c in self._client.get_collections().collections}
        if self._collection not in existing:
            self._client.create_collection(
                collection_name=self._collection,
                vectors_config=VectorParams(size=VECTOR_DIM, distance=Distance.COSINE),
            )

    def upsert_documents(self, docs: list[dict[str, Any]]) -> int:
        """Embed and store provenance-tagged knowledge items."""
        if not docs:
            return 0
        vectors = embed_texts(
            [str(d["content"]) for d in docs],
            allow_model_load=self._allow_model_load,
        )

        if self._client is not None:
            self._ensure_collection()
            points = [
                PointStruct(
                    id=idx + 1,
                    vector=vec,
                    payload=doc,
                )
                for idx, (doc, vec) in enumerate(zip(docs, vectors))
            ]
            self._client.upsert(collection_name=self._collection, points=points)

        for doc, vec in zip(docs, vectors):
            self._local_items.append({"doc": doc, "vector": vec})
        return len(docs)

    def search_knowledge_with_provenance(
        self,
        query: str,
        top_k: int = 5,
        *,
        reliability_weight: float = 0.3,
    ) -> list[dict[str, Any]]:
        """Retrieve knowledge items ranked by (1 - w)*semantic_similarity + w*reliability."""
        if not query.strip():
            return []
        query_vec = embed_texts([query], allow_model_load=self._allow_model_load)[0]

        candidates: list[tuple[float, dict[str, Any]]] = []
        if self._client is not None:
            self._ensure_collection()
            search_limit = max(top_k * 3, 10)
            if hasattr(self._client, "query_points"):
                response = self._client.query_points(
                    collection_name=self._collection,
                    query=query_vec,
                    limit=search_limit,
                )
                hits = response.points
            else:
                hits = self._client.search(
                    collection_name=self._collection,
                    query_vector=query_vec,
                    limit=search_limit,
                )
            for hit in hits:
                candidates.append((float(hit.score), dict(hit.payload or {})))
        else:
            for item in self._local_items:
                sim = _cosine_similarity(query_vec, item["vector"])
                candidates.append((sim, item["doc"]))

        scored: list[dict[str, Any]] = []
        for sim, doc in candidates:
            reliability = float(doc.get("reliability", 0.5))
            combined = (1.0 - reliability_weight) * sim + reliability_weight * reliability
            scored.append(
                {
                    "id": doc.get("id"),
                    "title": doc.get("title", ""),
                    "content": doc.get("content", ""),
                    "source": doc.get("source", "unknown"),
                    "provenance": doc.get("provenance", {}),
                    "reliability": reliability,
                    "retrieved_at": doc.get("retrieved_at"),
                    "semantic_score": round(sim, 4),
                    "score": round(combined, 4),
                }
            )

        scored.sort(key=lambda item: item["score"], reverse=True)
        return scored[:top_k]


def search_knowledge_with_provenance(query: str, top_k: int = 5) -> list[dict[str, Any]]:
    """Convenience helper loading dataset knowledge and running provenance-aware RAG."""
    store = QdrantKnowledgeStore()
    docs = build_knowledge_documents(limit_per_source=50)
    store.upsert_documents(docs)
    return store.search_knowledge_with_provenance(query, top_k=top_k)
