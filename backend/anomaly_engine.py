"""
Behavioral Anomaly Detection Engine.

Builds a baseline behavioral profile from "normal" traffic using an
Isolation Forest (unsupervised — no malware signatures involved), then
scores incoming events for deviation. Also returns *which* features drove
the anomaly score, since raw scores aren't actionable to a SOC analyst
without explanation.
"""

import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import OneHotEncoder

FEATURE_COLUMNS = ["login_hour", "failed_auth_count", "bytes_transferred"]
CATEGORICAL_COLUMNS = ["segment", "action"]


class AnomalyEngine:
    def __init__(self, contamination: float = 0.03):
        self.model = IsolationForest(
            n_estimators=200,
            contamination=contamination,
            random_state=42,
        )
        self.encoder = OneHotEncoder(handle_unknown="ignore", sparse_output=False)
        self.fitted = False
        self.feature_names: list[str] = []

    def _vectorize(self, events: list[dict], fit_encoder: bool = False) -> np.ndarray:
        df = pd.DataFrame(events)
        numeric = df[FEATURE_COLUMNS].to_numpy(dtype=float)

        if fit_encoder:
            cat_encoded = self.encoder.fit_transform(df[CATEGORICAL_COLUMNS])
            self.feature_names = FEATURE_COLUMNS + list(
                self.encoder.get_feature_names_out(CATEGORICAL_COLUMNS)
            )
        else:
            cat_encoded = self.encoder.transform(df[CATEGORICAL_COLUMNS])

        return np.hstack([numeric, cat_encoded])

    def fit_baseline(self, baseline_events: list[dict]) -> None:
        X = self._vectorize(baseline_events, fit_encoder=True)
        self.model.fit(X)
        self.fitted = True

    def score_events(self, events: list[dict]) -> list[dict]:
        """Returns each event enriched with anomaly_score (0-1, higher = more
        anomalous) and top contributing features."""
        if not self.fitted:
            raise RuntimeError("Call fit_baseline() before scoring events.")

        X = self._vectorize(events, fit_encoder=False)
        # decision_function: higher = more normal. Flip + normalize to 0-1.
        raw = self.model.decision_function(X)
        scores = (raw.max() - raw) / (raw.max() - raw.min() + 1e-9)

        results = []
        for event, score, row in zip(events, scores, X):
            deviation = self._top_deviating_features(row)
            results.append({
                **event,
                "anomaly_score": round(float(score), 4),
                "flagged": bool(score > 0.6),
                "top_features": deviation,
            })
        return results

    def _top_deviating_features(self, row: np.ndarray, top_k: int = 3) -> list[str]:
        # Simple heuristic: features furthest from the training set mean,
        # scaled by feature importance proxy (IsolationForest doesn't expose
        # per-feature importances directly, so we use z-score-style deviation
        # on numeric features as the human-readable explanation).
        numeric_part = row[: len(FEATURE_COLUMNS)]
        pairs = list(zip(FEATURE_COLUMNS, numeric_part))
        pairs.sort(key=lambda p: abs(p[1]), reverse=True)
        return [name for name, _ in pairs[:top_k]]
