from src.ingestion import FlowAggregator, PacketEvent
from src.ml import ThreatScorer


def test_benign_flow_allowed():
    agg = FlowAggregator(short_window_sec=10.0, long_window_sec=60.0)
    scorer = ThreatScorer()

    agg.ingest(PacketEvent(1.0, "192.168.1.20", "1.1.1.1", 50000, 443, "TCP", 120, syn=True))
    features = agg.ingest(PacketEvent(1.2, "1.1.1.1", "192.168.1.20", 443, 50000, "TCP", 200, syn=True, ack=True))
    result = scorer.score(features)

    assert result.verdict == "allow"
    assert result.score < 0.4


def test_syn_flood_burst_flagged_or_blocked():
    agg = FlowAggregator(short_window_sec=10.0, long_window_sec=60.0)
    scorer = ThreatScorer(high_short_rate=0.5)

    latest = None
    for i in range(10):
        latest = agg.ingest(
            PacketEvent(
                timestamp=10.0 + i * 0.2,
                src_ip="10.10.10.99",
                dst_ip="10.0.0.1",
                src_port=40000,
                dst_port=80,
                protocol="TCP",
                length=60,
                syn=True,
            )
        )

    assert latest is not None
    result = scorer.score(latest)
    assert result.verdict in ("alert", "block")
    assert result.score >= 0.4
