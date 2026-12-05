from pathlib import Path

from src.ingestion.flow_aggregator import FlowAggregator, FlowFeatures, PacketEvent
from src.mitigation.firewall_enforcer import FirewallEnforcer
from src.ml import HybridThreatScorer, LogisticFlowModel, ThreatAssessment, extract_feature_vector


def _make_flow_features(
    src_ip: str = "10.0.0.5",
    dst_ip: str = "10.0.0.1",
    src_port: int = 50000,
    dst_port: int = 80,
    packet_count: int = 3,
    start_ts: float = 10.0,
    interval: float = 0.5,
    length: int = 120,
    syn: bool = False,
    rst: bool = False,
    ack: bool = True,
    short_window_sec: float = 10.0,
) -> FlowFeatures:
    agg = FlowAggregator(short_window_sec=short_window_sec, long_window_sec=60.0)
    latest = None
    for i in range(packet_count):
        latest = agg.ingest(
            PacketEvent(
                timestamp=start_ts + i * interval,
                src_ip=src_ip,
                dst_ip=dst_ip,
                src_port=src_port,
                dst_port=dst_port,
                protocol="TCP",
                length=length,
                syn=syn,
                rst=rst,
                ack=ack,
            )
        )
    assert latest is not None
    return latest


def test_allowlist_and_block_ttl_expiry():
    enforcer = FirewallEnforcer(dry_run=True, allowlist={"127.0.0.1"}, block_ttl_sec=10.0)

    loopback_block = ThreatAssessment(
        flow_key=("127.0.0.1", "127.0.0.1", 1234, 80, "TCP"),
        score=0.95,
        verdict="block",
        reasons=["test"],
    )
    res_loopback = enforcer.enforce(loopback_block, now=100.0)
    assert res_loopback.action == "alert"
    assert ("127.0.0.1", "127.0.0.1", 1234, 80, "TCP") not in enforcer.blocked_flows

    remote_block = ThreatAssessment(
        flow_key=("198.51.100.20", "10.0.0.1", 4444, 22, "TCP"),
        score=0.9,
        verdict="block",
        reasons=["syn flood"],
    )
    enforcer.enforce(remote_block, now=100.0)
    assert ("198.51.100.20", "10.0.0.1", 4444, 22, "TCP") in enforcer.blocked_flows

    expired = enforcer.expire_blocks(now=111.0)
    assert ("198.51.100.20", "10.0.0.1", 4444, 22, "TCP") in expired
    assert enforcer.blocked_flows == {}


def test_hybrid_scorer_fit_save_load_and_predict(tmp_path: Path):
    benign = _make_flow_features(
        src_ip="10.0.0.5",
        src_port=50001,
        packet_count=4,
        start_ts=10.0,
        interval=0.5,
        length=200,
        syn=False,
        rst=False,
        ack=True,
        short_window_sec=10.0,
    )
    attack = _make_flow_features(
        src_ip="198.51.100.99",
        src_port=50002,
        packet_count=30,
        start_ts=10.0,
        interval=0.01,
        length=64,
        syn=True,
        rst=False,
        ack=False,
        short_window_sec=1.0,
    )

    assert len(extract_feature_vector(benign)) == 6

    model = LogisticFlowModel.default_model().fit(
        [benign, benign, attack, attack],
        [0, 0, 1, 1],
        lr=0.1,
        epochs=150,
    )
    model_path = tmp_path / "model.json"
    model.save(str(model_path))
    reloaded = LogisticFlowModel.load(str(model_path))

    scorer = HybridThreatScorer(model=reloaded, ml_weight=0.4)
    benign_assessment = scorer.score(benign)
    attack_assessment = scorer.score(attack)

    assert benign_assessment.verdict == "allow"
    assert attack_assessment.verdict in ("alert", "block")
    assert attack_assessment.score > benign_assessment.score
