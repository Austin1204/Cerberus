"""Configurable OpenRouter / OpenAI-compatible LLM router with fallback (FR 1.3.5, NFR 1.3.4)."""

from __future__ import annotations

import logging
from collections.abc import Callable
from typing import Any

import httpx

from app.agents.guardrails import enforce_token_budget, redact_sensitive_data
from app.core.config import get_settings

logger = logging.getLogger("cerberus.agents.llm_router")


def _sanitize_messages(messages: list[dict[str, str]], max_input_tokens: int) -> list[dict[str, str]]:
    sanitized: list[dict[str, str]] = []
    remaining_tokens = max_input_tokens
    for msg in messages:
        role = str(msg.get("role", "user"))
        content = redact_sensitive_data(str(msg.get("content", "")))
        if remaining_tokens <= 0:
            break
        bounded = enforce_token_budget(content, max_tokens=remaining_tokens)
        remaining_tokens -= max(1, len(bounded) // 4)
        sanitized.append({"role": role, "content": bounded})
    return sanitized


def call_llm(
    messages: list[dict[str, str]],
    *,
    max_tokens: int = 1024,
    transport: Callable[[str, dict[str, Any], dict[str, str]], dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Call PRIMARY_MODEL via LLM_BASE_URL; retry and switch to FALLBACK_MODEL on failure."""
    settings = get_settings()
    if not settings.llm_api_key and transport is None:
        return {
            "status": "incomplete",
            "model": None,
            "content": None,
            "fallback_used": True,
            "reason": "LLM_API_KEY not configured",
        }

    safe_messages = _sanitize_messages(messages, settings.llm_max_tokens)
    url = f"{settings.llm_base_url.rstrip('/')}/chat/completions"
    headers = {
        "Authorization": f"Bearer {settings.llm_api_key}",
        "Content-Type": "application/json",
    }

    models_to_try = [settings.primary_model, settings.fallback_model]
    last_error: str = "unknown error"

    for idx, model_id in enumerate(models_to_try):
        payload = {
            "model": model_id,
            "messages": safe_messages,
            "max_tokens": max_tokens,
        }
        for attempt in range(2):
            try:
                if transport is not None:
                    data = transport(url, payload, headers)
                else:
                    with httpx.Client(timeout=30.0) as client:
                        resp = client.post(url, json=payload, headers=headers)
                        resp.raise_for_status()
                        data = resp.json()

                content = data["choices"][0]["message"]["content"]
                return {
                    "status": "ok",
                    "model": model_id,
                    "content": content,
                    "fallback_used": idx > 0,
                }
            except Exception as exc:  # noqa: BLE001
                last_error = str(exc)
                logger.warning("LLM call failed (model=%s attempt=%d): %s", model_id, attempt + 1, exc)

    return {
        "status": "incomplete",
        "model": None,
        "content": None,
        "fallback_used": True,
        "reason": last_error,
    }
