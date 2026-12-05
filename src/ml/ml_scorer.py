import json
import math
from dataclasses import dataclass
from pathlib import Path
from typing import List, Optional, Sequence

from src.ingestion.flow_aggregator import FlowFeatures
from src.ml.threat_scorer import ThreatAssessment, ThreatScorer

FEATURE_NAMES: List[str] = [
    "short_pkt_rate",
    "long_pkt_count",
    "syn_ratio",
    "rst_ratio",
    "ack_ratio",
    "abs_byte_asymmetry",
]


def extract_feature_vector(features: FlowFeatures) -> List[float]:
    """Converts FlowFeatures into a fixed-length numeric feature vector."""
    return [
        float(getattr(features, "short_pkt_rate", 0.0)),
        float(getattr(features, "long_pkt_count", 0.0)),
        float(getattr(features, "syn_ratio", 0.0)),
        float(getattr(features, "rst_ratio", 0.0)),
        float(getattr(features, "ack_ratio", 0.0)),
        abs(float(getattr(features, "byte_asymmetry", 0.0))),
    ]


def _sigmoid(z: float) -> float:
    if z >= 0:
        exp_neg = math.exp(-min(z, 60.0))
        return 1.0 / (1.0 + exp_neg)
    exp_pos = math.exp(min(z, 60.0))
    return exp_pos / (1.0 + exp_pos)


@dataclass
class LogisticFlowModel:
    """Lightweight standard-scaled logistic regression classifier with zero external dependencies."""

    weights: List[float]
    bias: float
    means: List[float]
    stds: List[float]

    @classmethod
    def default_model(cls) -> "LogisticFlowModel":
        return cls(
            weights=[1.6, 0.7, 1.8, 1.3, -1.2, 0.9],
            bias=-1.4,
            means=[5.0, 10.0, 0.2, 0.05, 0.6, 0.25],
            stds=[12.0, 15.0, 0.35, 0.2, 0.4, 0.35],
        )

    def _standardize(self, vec: Sequence[float]) -> List[float]:
        out: List[float] = []
        for idx, val in enumerate(vec):
            mean = self.means[idx] if idx < len(self.means) else 0.0
            std = self.stds[idx] if idx < len(self.stds) else 1.0
            safe_std = std if abs(std) > 1e-6 else 1.0
            out.append((float(val) - mean) / safe_std)
        return out

    def predict_proba(self, features: FlowFeatures) -> float:
        raw = extract_feature_vector(features)
        scaled = self._standardize(raw)
        z = self.bias + sum(w * x for w, x in zip(self.weights, scaled))
        return round(_sigmoid(z), 4)

    def fit(
        self,
        samples: Sequence[FlowFeatures],
        labels: Sequence[int],
        lr: float = 0.05,
        epochs: int = 80,
    ) -> "LogisticFlowModel":
        if not samples or len(samples) != len(labels):
            raise ValueError("samples and labels must be non-empty and equal length")

        raw_vecs = [extract_feature_vector(s) for s in samples]
        n_features = len(FEATURE_NAMES)
        n_samples = len(raw_vecs)

        self.means = [
            sum(row[j] for row in raw_vecs) / n_samples for j in range(n_features)
        ]
        self.stds = []
        for j in range(n_features):
            variance = sum((row[j] - self.means[j]) ** 2 for row in raw_vecs) / n_samples
            std = math.sqrt(variance)
            self.stds.append(std if std > 1e-6 else 1.0)

        if len(self.weights) != n_features:
            self.weights = [0.0] * n_features

        scaled_rows = [self._standardize(row) for row in raw_vecs]
        for _ in range(epochs):
            grad_w = [0.0] * n_features
            grad_b = 0.0
            for x_row, y_val in zip(scaled_rows, labels):
                y_target = 1.0 if int(y_val) else 0.0
                z = self.bias + sum(w * x for w, x in zip(self.weights, x_row))
                err = _sigmoid(z) - y_target
                for j in range(n_features):
                    grad_w[j] += err * x_row[j]
                grad_b += err

            for j in range(n_features):
                self.weights[j] -= lr * (grad_w[j] / n_samples)
            self.bias -= lr * (grad_b / n_samples)

        return self

    def save(self, path: str) -> None:
        target = Path(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "feature_names": FEATURE_NAMES,
            "weights": self.weights,
            "bias": self.bias,
            "means": self.means,
            "stds": self.stds,
        }
        target.write_text(json.dumps(payload, indent=2), encoding="utf-8")

    @classmethod
    def load(cls, path: str) -> "LogisticFlowModel":
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        return cls(
            weights=list(data["weights"]),
            bias=float(data["bias"]),
            means=list(data["means"]),
            stds=list(data["stds"]),
        )


class HybridThreatScorer:
    """Blends heuristic ThreatScorer rules with a LogisticFlowModel probability score."""

    def __init__(
        self,
        heuristic_scorer: Optional[ThreatScorer] = None,
        model: Optional[LogisticFlowModel] = None,
        ml_weight: float = 0.35,
    ) -> None:
        self.heuristic_scorer = heuristic_scorer or ThreatScorer()
        self.model = model or LogisticFlowModel.default_model()
        self.ml_weight = max(0.0, min(1.0, ml_weight))

    def score(self, features: FlowFeatures) -> ThreatAssessment:
        base = self.heuristic_scorer.score(features)
        ml_prob = self.model.predict_proba(features)

        blended = (1.0 - self.ml_weight) * base.score + self.ml_weight * ml_prob
        reasons = list(base.reasons)
        if ml_prob >= 0.85:
            blended = max(blended, self.heuristic_scorer.alert_threshold)
            reasons.append(f"ML anomaly probability elevated ({ml_prob:.2f})")
        elif ml_prob >= 0.65:
            reasons.append(f"ML anomaly probability elevated ({ml_prob:.2f})")

        score = round(min(1.0, blended), 4)
        if score >= self.heuristic_scorer.block_threshold:
            verdict = "block"
        elif score >= self.heuristic_scorer.alert_threshold:
            verdict = "alert"
        else:
            verdict = "allow"

        return ThreatAssessment(
            flow_key=base.flow_key,
            score=score,
            verdict=verdict,
            reasons=reasons,
        )
