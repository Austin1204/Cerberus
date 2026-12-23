"""Hybrid detector combining rules/IOCs and ML with automatic rule fallback (FR 1.2.4)."""

from __future__ import annotations

import logging
from collections.abc import Callable
from typing import Any

from app.detection.ml_detector import score_event_ml
from app.detection.rules_ioc import match_rules_and_iocs

logger = logging.getLogger("cerberus.detection.hybrid")


def detect_threat(
    event: dict[str, Any],
    *,
    ml_scorer: Callable[[dict[str, Any]], float] | None = None,
    ioc_ips: set[str] | None = None,
    alert_threshold: float = 0.65,
) -> dict[str, Any]:
    """Run hybrid rule/IOC + ML detection; fall back to rules/IOCs if ML fails."""
    rule_result = match_rules_and_iocs(event, ioc_ips=ioc_ips)
    rule_score = float(rule_result["score"])

    scorer = ml_scorer or score_event_ml
    try:
        ml_score = float(scorer(event))
        if not 0.0 <= ml_score <= 1.0:
            raise ValueError(f"ML score out of bounds: {ml_score}")
        combined_score = max(rule_score, 0.5 * rule_score + 0.5 * ml_score)
        method = "hybrid"
        ml_fallback = False
    except Exception as exc:  # noqa: BLE001
        logger.warning("ML detection failed (%s); falling back to rule/IOC detection.", exc)
        ml_score = None
        combined_score = rule_score
        method = "rule_fallback"
        ml_fallback = True

    alert_triggered = combined_score >= alert_threshold or bool(rule_result["matched"])
    return {
        "method": method,
        "score": round(combined_score, 4),
        "alert_triggered": alert_triggered,
        "rule_hits": rule_result["hits"],
        "ml_score": round(ml_score, 4) if ml_score is not None else None,
        "ml_fallback": ml_fallback,
    }
