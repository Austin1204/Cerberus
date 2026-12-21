"""Qdrant vector store loader/search with local BGE embeddings and provenance metadata (FR 1.3.6)."""


def search_knowledge_with_provenance(query: str, top_k: int = 5) -> list[dict]:
    """Embed query with Sentence Transformers (BGE) and retrieve provenance-tagged items from Qdrant."""
    raise NotImplementedError("Implement Qdrant + BGE provenance-aware retrieval")
