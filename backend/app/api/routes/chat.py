"""AI SOC Chat routes grounded in provenance-tagged RAG + LLM guardrails (FR 1.8.3)."""

from __future__ import annotations

from fastapi import APIRouter, Depends
from pydantic import BaseModel

from app.agents.guardrails import wrap_untrusted_text
from app.agents.knowledge_agent import _get_seeded_store
from app.agents.llm_router import call_llm
from app.api.deps import require_roles
from app.core.security import Role
from app.db.models import User

router = APIRouter()


class ChatQuery(BaseModel):
    query: str


@router.post("")
def query_soc_chat(
    payload: ChatQuery,
    _user: User = Depends(
        require_roles(Role.SOC_ANALYST, Role.APPROVER, Role.ADMIN, Role.MANAGEMENT)
    ),
) -> dict:
    """Answer natural-language SOC queries grounded in provenance-tagged knowledge."""
    refs = _get_seeded_store().search_knowledge_with_provenance(payload.query, top_k=3)
    context_block = wrap_untrusted_text(
        "\n".join(f"[{r.get('source')}] {r.get('content')}" for r in refs),
        source="rag_chat",
    )
    llm_resp = call_llm(
        [
            {"role": "system", "content": "You are Cerberus AI SOC Chat. Cite retrieved sources only."},
            {"role": "user", "content": f"Question: {payload.query}\n\nContext:\n{context_block}"},
        ]
    )

    if llm_resp.get("status") == "ok" and llm_resp.get("content"):
        answer = str(llm_resp["content"])
    else:
        summary_lines = [f"- [{r['source']}] {r['title']}: {r['content'][:160]}" for r in refs]
        answer = "Grounded Knowledge References:\n" + ("\n".join(summary_lines) or "No matching records.")

    return {
        "answer": answer,
        "model": llm_resp.get("model"),
        "references": [
            {
                "id": r.get("id"),
                "source": r.get("source"),
                "provenance": r.get("provenance"),
                "reliability": r.get("reliability"),
            }
            for r in refs
        ],
    }
