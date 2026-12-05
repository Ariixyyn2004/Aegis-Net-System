from dataclasses import dataclass
from typing import List

from src.ingestion.flow_aggregator import FlowFeatures


@dataclass(frozen=True)
class ThreatAssessment:
    flow_key: tuple
    score: float  # 0.0 (benign) to 1.0 (high threat)
    verdict: str  # "allow", "alert", or "block"
    reasons: List[str]


class ThreatScorer:
    """Rule- and heuristic-based scorer over FlowFeatures before ML models are trained."""

    def __init__(
        self,
        high_short_rate: float = 25.0,
        high_syn_ratio: float = 0.8,
        high_rst_ratio: float = 0.5,
        alert_threshold: float = 0.4,
        block_threshold: float = 0.75,
    ) -> None:
        self.high_short_rate = high_short_rate
        self.high_syn_ratio = high_syn_ratio
        self.high_rst_ratio = high_rst_ratio
        self.alert_threshold = alert_threshold
        self.block_threshold = block_threshold

    def score(self, features: FlowFeatures) -> ThreatAssessment:
        risk = 0.0
        reasons: List[str] = []

        if features.short_pkt_rate >= self.high_short_rate:
            risk += 0.4
            reasons.append(f"high short packet rate ({features.short_pkt_rate:.2f}/s)")

        if features.long_pkt_count >= 5 and features.syn_ratio >= self.high_syn_ratio and features.ack_ratio < 0.2:
            risk += 0.35
            reasons.append(f"elevated SYN ratio ({features.syn_ratio:.2f}) with low ACK")

        if features.long_pkt_count >= 3 and features.rst_ratio >= self.high_rst_ratio:
            risk += 0.25
            reasons.append(f"elevated RST ratio ({features.rst_ratio:.2f})")

        if features.long_pkt_count >= 4 and abs(features.byte_asymmetry) >= 0.9:
            risk += 0.15
            reasons.append(f"strong byte asymmetry ({features.byte_asymmetry:.2f})")

        score = round(min(1.0, risk), 4)
        if score >= self.block_threshold:
            verdict = "block"
        elif score >= self.alert_threshold:
            verdict = "alert"
        else:
            verdict = "allow"

        return ThreatAssessment(
            flow_key=features.flow_key,
            score=score,
            verdict=verdict,
            reasons=reasons,
        )
