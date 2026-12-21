"""Malformed-record quarantine handler (FR 1.1.3)."""


def quarantine_record(raw_record: str, source: str, reason: str) -> None:
    """Flag and log malformed records rather than silently dropping them."""
    raise NotImplementedError("Implement malformed-record quarantine")
