from src.control import AegisController
from src.ingestion import FlowAggregator, PacketEvent
from src.mitigation import FirewallEnforcer
from src.ml import ThreatScorer


def test_controller_end_to_end_cycle():
    controller = AegisController(
        aggregator=FlowAggregator(short_window_sec=10.0, long_window_sec=60.0, idle_timeout_sec=30.0),
        scorer=ThreatScorer(high_short_rate=0.5, alert_threshold=0.4, block_threshold=0.75),
        enforcer=FirewallEnforcer(dry_run=True),
    )

    res1 = controller.process_packet(
        PacketEvent(1.0, "192.168.1.15", "1.1.1.1", 52000, 443, "TCP", 140, syn=True)
    )
    assert res1.action.action == "allow"
    assert res1.evicted_flows == []

    latest = None
    for i in range(12):
        latest = controller.process_packet(
            PacketEvent(
                timestamp=10.0 + i * 0.1,
                src_ip="10.10.10.77",
                dst_ip="10.0.0.1",
                src_port=41000,
                dst_port=80,
                protocol="TCP",
                length=60,
                syn=True,
            )
        )

    assert latest is not None
    assert latest.action.action in ("alert", "block")
    assert latest.action.dry_run is True

    res_after_idle = controller.process_packet(
        PacketEvent(
            timestamp=200.0,
            src_ip="192.168.1.15",
            dst_ip="1.1.1.1",
            src_port=52000,
            dst_port=443,
            protocol="TCP",
            length=120,
            ack=True,
        )
    )
    assert len(res_after_idle.evicted_flows) >= 1
