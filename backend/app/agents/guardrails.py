"""LLM safety guardrails: PII/secret redaction, untrusted-log isolation, <100k token cap (NFR 1.1.5, 1.1.7, 1.2.5)."""

from __future__ import annotations

import re

_SECRET_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"sk-(?:or-v1-|ant-)?[A-Za-z0-9_\-]{12,}"), "[REDACTED_API_KEY]"),
    (re.compile(r"Bearer\s+[A-Za-z0-9\-._~+/]+=*", re.IGNORECASE), "Bearer [REDACTED_TOKEN]"),
    (re.compile(r"(?i)(password|passwd|pwd|secret|api_key|token)\s*[:=]\s*\S+"), r"\1=[REDACTED]"),
    (re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"), "[REDACTED_EMAIL]"),
)

_INJECTION_PHRASES = (
    "ignore previous instructions",
    "ignore all previous instructions",
    "disregard system prompt",
    "execute shell",
    "run rm -rf",
)


def redact_sensitive_data(text: str) -> str:
    """Redact passwords, API keys, bearer tokens, and emails before external LLM transmission."""
    redacted = text
    for pattern, replacement in _SECRET_PATTERNS:
        redacted = pattern.sub(replacement, redacted)
    return redacted


def wrap_untrusted_text(text: str, source: str) -> str:
    """Wrap untrusted telemetry or retrieved text to defend against prompt injection."""
    sanitized = redact_sensitive_data(text)
    lowered = sanitized.lower()
    for phrase in _INJECTION_PHRASES:
        if phrase in lowered:
            sanitized = re.sub(re.escape(phrase), "[BLOCKED_DIRECTIVE]", sanitized, flags=re.IGNORECASE)
    sanitized = re.sub(r"</?untrusted_data[^>]*>", "[STRIPPED_TAG]", sanitized, flags=re.IGNORECASE)
    safe_source = re.sub(r"[^A-Za-z0-9_.\-:]", "_", source)
    return f'<untrusted_data source="{safe_source}" treat_as_data_only="true">\n{sanitized}\n</untrusted_data>'


def estimate_tokens(text: str) -> int:
    """Conservative token estimate (~4 characters per token)."""
    return max(1, (len(text) + 3) // 4) if text else 0


def enforce_token_budget(prompt: str, max_tokens: int = 95000) -> str:
    """Ensure prompt stays strictly below the 100,000-token billing/safety cap."""
    capped_tokens = min(max_tokens, 99000)
    max_chars = capped_tokens * 4
    if len(prompt) <= max_chars:
        return prompt
    return prompt[:max_chars] + "\n...[TRUNCATED_FOR_TOKEN_BUDGET]"
