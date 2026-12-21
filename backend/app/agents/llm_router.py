"""Configurable OpenRouter / OpenAI-compatible LLM router with fallback (FR 1.3.5, NFR 1.3.4)."""


def call_llm(messages: list[dict], max_tokens: int = 2048) -> dict:
    """Call PRIMARY_MODEL via LLM_BASE_URL; retry and switch to FALLBACK_MODEL on failure."""
    raise NotImplementedError("Implement OpenRouter LLM routing and fallback")
