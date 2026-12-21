"""Machine-learning anomaly/threat detector (scikit-learn / XGBoost) (FR 1.2.2)."""


def score_event_ml(event: dict) -> float:
    """Return ML threat probability/anomaly score in [0.0, 1.0]."""
    raise NotImplementedError("Implement ML detection model")
