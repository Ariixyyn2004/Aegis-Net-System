from src.ingestion import FlowAggregator, PacketEvent


def test_single_packet_and_syn_ratio():
    agg = FlowAggregator(short_window_sec=10.0, long_window_sec=60.0)
    pkt = PacketEvent(
        timestamp=10.0,
        src_ip="192.168.1.10",
        dst_ip="192.168.1.1",
        src_port=44112,
        dst_port=80,
        protocol="TCP",
        length=60,
        syn=True,
    )
    features = agg.ingest(pkt)

    assert features.flow_key == ("192.168.1.10", "192.168.1.1", 44112, 80, "TCP")
    assert features.short_pkt_count == 1
    assert features.long_pkt_count == 1
    assert features.total_bytes == 60
    assert features.syn_ratio == 1.0
    assert features.ack_ratio == 0.0
    assert features.unique_dst_ports == 1


def test_window_pruning_and_idle_eviction():
    agg = FlowAggregator(
        short_window_sec=10.0,
        long_window_sec=60.0,
        idle_timeout_sec=30.0,
    )
    agg.ingest(
        PacketEvent(
            timestamp=100.0,
            src_ip="10.0.0.5",
            dst_ip="10.0.0.1",
            src_port=51234,
            dst_port=22,
            protocol="TCP",
            length=64,
            syn=True,
        )
    )
    later = agg.ingest(
        PacketEvent(
            timestamp=115.0,
            src_ip="10.0.0.5",
            dst_ip="10.0.0.1",
            src_port=51234,
            dst_port=22,
            protocol="TCP",
            length=64,
            ack=True,
        )
    )

    assert later.short_pkt_count == 1
    assert later.long_pkt_count == 2
    assert later.total_bytes == 128
    assert later.syn_ratio == 0.5
    assert later.ack_ratio == 0.5

    expired = agg.evict_idle(now=150.0)
    assert ("10.0.0.5", "10.0.0.1", 51234, 22, "TCP") in expired


def test_bidirectional_asymmetry_and_iat():
    agg = FlowAggregator(short_window_sec=10.0, long_window_sec=60.0)
    agg.ingest(
        PacketEvent(
            timestamp=10.0,
            src_ip="10.0.0.5",
            dst_ip="10.0.0.1",
            src_port=51234,
            dst_port=443,
            protocol="TCP",
            length=300,
            syn=True,
        )
    )
    reply = agg.ingest(
        PacketEvent(
            timestamp=12.0,
            src_ip="10.0.0.1",
            dst_ip="10.0.0.5",
            src_port=443,
            dst_port=51234,
            protocol="TCP",
            length=100,
            syn=True,
            ack=True,
        )
    )

    assert reply.flow_key == ("10.0.0.5", "10.0.0.1", 51234, 443, "TCP")
    assert reply.long_pkt_count == 2
    assert reply.fwd_bytes == 300
    assert reply.rev_bytes == 100
    assert reply.total_bytes == 400
    assert reply.byte_asymmetry == 0.5
    assert reply.mean_iat == 2.0
    assert reply.max_iat == 2.0
