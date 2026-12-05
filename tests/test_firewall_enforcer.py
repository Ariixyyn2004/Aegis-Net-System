from src.ingestion import FlowAggregator, PacketEvent
from src.mitigation import FirewallEnforcer
from src.ml import ThreatScorer


def test_dry_run_allow_and_block_lifecycle():
    agg = FlowAggregator(short_window_sec=10.0, long_window_sec=60.0)
    scorer = ThreatScorer(high_short_rate=0.5, alert_threshold=0.4, block_threshold=0.75)
    enforcer = FirewallEnforcer(dry_run=True)

    benign_feat = agg.ingest(
        PacketEvent(1.0, "192.168.1.10", "1.1.1.1", 51000, 443, "TCP", 150, syn=True)
    )
    benign_action = enforcer.enforce(scorer.score(benign_feat))
    assert benign_action.action == "allow"
    assert benign_action.dry_run is True
    assert len(enforcer.blocked_flows) == 0

    latest = None
    for i in range(12):
        latest = agg.ingest(
            PacketEvent(
                timestamp=10.0 + i * 0.1,
                src_ip="10.10.10.50",
                dst_ip="10.0.0.1",
                src_port=40000,
                dst_port=80,
                protocol="TCP",
                length=60,
                syn=True,
            )
        )

    assert latest is not None
    block_action = enforcer.enforce(scorer.score(latest))
    assert block_action.action in ("alert", "block")
    assert block_action.dry_run is True
    assert len(enforcer.history) == 2

    if block_action.action == "block":
        assert block_action.flow_key in enforcer.blocked_flows
        assert enforcer.release(block_action.flow_key) is True
        assert block_action.flow_key not in enforcer.blocked_flows
