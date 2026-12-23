"""Unit tests for dataset-derived hybrid detection and ML-to-rule/IOC fallback (FR 1.2.4)."""

from __future__ import annotations

from app.detection.hybrid_detector import detect_threat
from app.detection.ml_detector import score_event_ml
from app.detection.rules_ioc import load_ioc_ips, load_sigma_patterns, match_rules_and_iocs


def test_rule_and_ioc_matching_uses_raw_feeds() -> None:
    ioc_ips = load_ioc_ips()
    sigma_patterns = load_sigma_patterns()
    assert len(ioc_ips) > 0
    assert len(sigma_patterns) > 0

    sample_bad_ip = next(iter(ioc_ips))
    sample_sigma_cmd = sigma_patterns[0]

    event = {
        "source": "linux-auth",
        "event_type": "auth_failure",
        "severity": "high",
        "payload": {
            "src_ip": sample_bad_ip,
            "failed_attempts": 12,
            "command": f"exec {sample_sigma_cmd}",
        },
    }
    res = match_rules_and_iocs(event, ioc_ips=ioc_ips, sigma_patterns=sigma_patterns)
    assert res["matched"] is True
    assert res["score"] >= 0.85
    assert f"ioc_compromised_ip:{sample_bad_ip}" in res["hits"]
    assert "rule_brute_force" in res["hits"]
    assert f"sigma_pattern:{sample_sigma_cmd}" in res["hits"]


def test_hybrid_detection_uses_unsw_trained_ml_and_rules() -> None:
    malicious_event = {
        "source": "edr-01",
        "event_type": "network_flow",
        "severity": "critical",
        "payload": {
            "dur": 0.000009,
            "spkts": 2,
            "dpkts": 0,
            "sbytes": 114,
            "dbytes": 0,
            "rate": 111111.1072,
            "sttl": 254,
            "dttl": 0,
        },
    }
    ml_prob = score_event_ml(malicious_event)
    assert 0.0 <= ml_prob <= 1.0

    result = detect_threat(malicious_event, ioc_ips=set())
    assert result["method"] == "hybrid"
    assert result["ml_fallback"] is False
    assert result["ml_score"] is not None
    assert result["alert_triggered"] is True


def test_ml_failure_falls_back_to_rules_and_iocs() -> None:
    sample_bad_ip = next(iter(load_ioc_ips()))
    event = {
        "source": "firewall",
        "event_type": "connection",
        "severity": "high",
        "payload": {"src_ip": sample_bad_ip},
    }

    def broken_ml(_event: dict) -> float:
        raise RuntimeError("ML model crashed")

    result = detect_threat(event, ml_scorer=broken_ml)
    assert result["method"] == "rule_fallback"
    assert result["ml_fallback"] is True
    assert result["ml_score"] is None
    assert result["alert_triggered"] is True
    assert result["score"] >= 0.85
    assert f"ioc_compromised_ip:{sample_bad_ip}" in result["rule_hits"]
