"""Hybrid detector combining rules/IOCs and ML with automatic fallback (FR 1.2.4)."""


def detect_threat(event: dict) -> dict:
    """Run hybrid detection; automatically fall back to rules/IOCs if ML fails."""
    raise NotImplementedError("Implement hybrid detection with ML fallback")
