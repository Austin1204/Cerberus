"""AI SOC Chat routes."""

from fastapi import APIRouter

router = APIRouter()


@router.post("")
def query_soc_chat():
    """Answer natural-language SOC queries grounded in Data Lake + RAG + Neo4j."""
    return {"answer": "stub", "references": []}
