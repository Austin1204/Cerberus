"""Deterministic rule, signature, and IOC matcher (FR 1.2.1)."""


def match_rules_and_iocs(event: dict) -> dict:
    """Evaluate normalized event against rules, signatures, and IOCs."""
    raise NotImplementedError("Implement rule/IOC matching")
