"""LLM safety guardrails: PII/secret redaction, untrusted-log isolation, <100k token cap (NFR 1.1.5, 1.1.7, 1.2.5)."""


def redact_sensitive_data(text: str) -> str:
    """Redact passwords, API tokens, and PII before external LLM transmission."""
    raise NotImplementedError("Implement PII/secret redaction")


def wrap_untrusted_text(text: str, source: str) -> str:
    """Wrap untrusted telemetry or retrieved text to defend against prompt injection."""
    raise NotImplementedError("Implement untrusted-input delimiting")


def enforce_token_budget(prompt: str, max_tokens: int = 95000) -> str:
    """Ensure prompt stays strictly below 100,000 tokens."""
    raise NotImplementedError("Implement token budget enforcement")
