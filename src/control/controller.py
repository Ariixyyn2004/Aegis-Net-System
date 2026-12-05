from dataclasses import dataclass
from typing import List, Optional, Tuple

from src.ingestion import FlowAggregator, FlowFeatures, PacketEvent
from src.mitigation import EnforcementAction, FirewallEnforcer
from src.ml import ThreatAssessment, ThreatScorer

FiveTuple = Tuple[str, str, int, int, str]


@dataclass(frozen=True)
class PipelineCycleResult:
    features: FlowFeatures
    assessment: ThreatAssessment
    action: EnforcementAction
    evicted_flows: List[FiveTuple]


class AegisController:
    """Coordinates packet aggregation, threat scoring, and dry-run mitigation."""

    def __init__(
        self,
        aggregator: Optional[FlowAggregator] = None,
        scorer: Optional[ThreatScorer] = None,
        enforcer: Optional[FirewallEnforcer] = None,
    ) -> None:
        self.aggregator = aggregator or FlowAggregator()
        self.scorer = scorer or ThreatScorer()
        self.enforcer = enforcer or FirewallEnforcer(dry_run=True)

    def process_packet(self, pkt: PacketEvent) -> PipelineCycleResult:
        evicted = self.aggregator.evict_idle(now=pkt.timestamp)
        features = self.aggregator.ingest(pkt)
        assessment = self.scorer.score(features)
        action = self.enforcer.enforce(assessment)

        return PipelineCycleResult(
            features=features,
            assessment=assessment,
            action=action,
            evicted_flows=evicted,
        )
