"""Machine-learning threat detector trained from UNSW-NB15 data (FR 1.2.2)."""

from __future__ import annotations

import csv
from functools import lru_cache
from pathlib import Path
from typing import Any

import joblib
import numpy as np
from sklearn.ensemble import RandomForestClassifier

try:
    from xgboost import XGBClassifier
except ImportError:  # pragma: no cover
    XGBClassifier = None  # type: ignore[assignment]

REPO_ROOT = Path(__file__).resolve().parents[3]
DEFAULT_UNSW_TRAIN_CSV = REPO_ROOT / "data/raw/unsw/UNSW_NB15_training-set.csv"
DEFAULT_MODEL_PATH = REPO_ROOT / "data/processed/ml_detector.joblib"

UNSW_FEATURE_COLUMNS = (
    "dur",
    "spkts",
    "dpkts",
    "sbytes",
    "dbytes",
    "rate",
    "sttl",
    "dttl",
    "sload",
    "dload",
    "smean",
    "dmean",
    "ct_srv_src",
    "ct_srv_dst",
)


def _to_float(val: Any, default: float = 0.0) -> float:
    try:
        return float(val)
    except (TypeError, ValueError):
        return default


def extract_features(event: dict[str, Any]) -> list[float]:
    """Map a normalized event payload onto the UNSW-NB15 numeric feature schema."""
    payload = event.get("payload") if isinstance(event.get("payload"), dict) else {}
    return [
        _to_float(payload.get("dur", 0.0)),
        _to_float(payload.get("spkts", payload.get("failed_attempts", 0.0))),
        _to_float(payload.get("dpkts", 0.0)),
        _to_float(payload.get("sbytes", payload.get("bytes_out", 0.0))),
        _to_float(payload.get("dbytes", payload.get("bytes_in", 0.0))),
        _to_float(payload.get("rate", 0.0)),
        _to_float(payload.get("sttl", 0.0)),
        _to_float(payload.get("dttl", 0.0)),
        _to_float(payload.get("sload", 0.0)),
        _to_float(payload.get("dload", 0.0)),
        _to_float(payload.get("smean", 0.0)),
        _to_float(payload.get("dmean", 0.0)),
        _to_float(payload.get("ct_srv_src", 0.0)),
        _to_float(payload.get("ct_srv_dst", 0.0)),
    ]


def load_unsw_training_data(
    csv_path: Path = DEFAULT_UNSW_TRAIN_CSV,
    max_rows_per_class: int = 5000,
) -> tuple[np.ndarray, np.ndarray]:
    """Load balanced feature matrix X and binary label y directly from UNSW_NB15_training-set.csv."""
    if not csv_path.exists():
        raise FileNotFoundError(f"UNSW-NB15 training CSV not found: {csv_path}")

    features: list[list[float]] = []
    labels: list[int] = []
    counts = {0: 0, 1: 0}

    with csv_path.open("r", encoding="utf-8-sig", newline="") as handle:
        reader = csv.DictReader(handle)
        for row in reader:
            label = int(_to_float(row.get("label"), 0.0))
            label = 1 if label > 0 else 0
            if counts[label] >= max_rows_per_class:
                if counts[0] >= max_rows_per_class and counts[1] >= max_rows_per_class:
                    break
                continue
            features.append([_to_float(row.get(col), 0.0) for col in UNSW_FEATURE_COLUMNS])
            labels.append(label)
            counts[label] += 1

    if not features:
        raise ValueError(f"No training rows loaded from {csv_path}")

    return np.array(features, dtype=float), np.array(labels, dtype=int)


class MLThreatDetector:
    """XGBoost / scikit-learn detector trained from UNSW-NB15 and cached on disk."""

    def __init__(
        self,
        train_csv: Path = DEFAULT_UNSW_TRAIN_CSV,
        model_path: Path = DEFAULT_MODEL_PATH,
    ) -> None:
        if model_path.exists():
            self.model = joblib.load(model_path)
            return

        X_train, y_train = load_unsw_training_data(train_csv)
        if XGBClassifier is not None:
            self.model = XGBClassifier(
                n_estimators=50,
                max_depth=4,
                learning_rate=0.15,
                eval_metric="logloss",
                random_state=42,
            )
        else:  # pragma: no cover
            self.model = RandomForestClassifier(n_estimators=50, random_state=42)

        self.model.fit(X_train, y_train)
        model_path.parent.mkdir(parents=True, exist_ok=True)
        joblib.dump(self.model, model_path)

    def predict_proba(self, event: dict[str, Any]) -> float:
        features = np.array([extract_features(event)], dtype=float)
        prob = float(self.model.predict_proba(features)[0][1])
        return max(0.0, min(1.0, prob))


@lru_cache
def get_default_detector() -> MLThreatDetector:
    return MLThreatDetector()


def score_event_ml(
    event: dict[str, Any],
    detector: MLThreatDetector | None = None,
) -> float:
    """Return ML threat probability in [0.0, 1.0]."""
    active_detector = detector or get_default_detector()
    return active_detector.predict_proba(event)
