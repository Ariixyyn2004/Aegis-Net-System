import json
import socket
import struct
from collections import deque
from pathlib import Path

from src.control.cli import _parse_ethernet_frame, render_dashboard
from src.ingestion import FlowAggregator, PacketEvent
from src.mitigation import FirewallEnforcer
from src.ml import ThreatScorer


def test_audit_log_writes_only_threats_when_configured(tmp_path: Path):
    log_file = tmp_path / "audit.jsonl"
    agg = FlowAggregator(short_window_sec=10.0, long_window_sec=60.0)
    scorer = ThreatScorer(high_short_rate=0.5, alert_threshold=0.4, block_threshold=0.75)
    enforcer = FirewallEnforcer(dry_run=True, log_path=str(log_file), log_only_threats=True)

    benign_feat = agg.ingest(
        PacketEvent(1.0, "192.168.1.10", "1.1.1.1", 51000, 443, "TCP", 120, syn=True)
    )
    enforcer.enforce(scorer.score(benign_feat))
    assert not log_file.exists()

    latest = None
    for i in range(12):
        latest = agg.ingest(
            PacketEvent(
                timestamp=10.0 + i * 0.1,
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
    action = enforcer.enforce(scorer.score(latest))
    assert action.action in ("alert", "block")
    assert log_file.exists()

    lines = log_file.read_text(encoding="utf-8").strip().splitlines()
    assert len(lines) == 1
    entry = json.loads(lines[0])
    assert entry["action"] == action.action
    assert entry["dry_run"] is True
    assert "recorded_at" in entry


def test_parse_ipv4_icmp_and_ipv6_tcp():
    # Ethernet (14B) + IPv4 (20B, proto=1 ICMP) + ICMP echo request (4B)
    eth_dst = b"\xff\xff\xff\xff\xff\xff"
    eth_src = b"\x00\x11\x22\x33\x44\x55"
    ipv4_hdr = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        24,
        1234,
        0,
        64,
        1,
        0,
        socket.inet_aton("192.168.1.5"),
        socket.inet_aton("192.168.1.1"),
    )
    icmp_payload = struct.pack("!BBH", 8, 0, 0)
    icmp_pkt = _parse_ethernet_frame(eth_dst + eth_src + struct.pack("!H", 0x0800) + ipv4_hdr + icmp_payload, 50.0)
    assert icmp_pkt is not None
    assert icmp_pkt.protocol == "ICMP"
    assert icmp_pkt.src_ip == "192.168.1.5"
    assert icmp_pkt.dst_ip == "192.168.1.1"

    # Ethernet (14B) + IPv6 (40B, next_hdr=6 TCP) + TCP header (20B)
    src_v6 = socket.inet_pton(socket.AF_INET6, "2001:db8::1")
    dst_v6 = socket.inet_pton(socket.AF_INET6, "2001:db8::2")
    ipv6_hdr = struct.pack("!IHBB16s16s", 6 << 28, 20, 6, 64, src_v6, dst_v6)
    tcp_hdr = struct.pack("!HHIIHHHH", 54321, 443, 1, 0, 5 << 12, 0x02, 1024, 0)
    v6_pkt = _parse_ethernet_frame(eth_dst + eth_src + struct.pack("!H", 0x86DD) + ipv6_hdr + tcp_hdr, 51.0)
    assert v6_pkt is not None
    assert v6_pkt.protocol == "TCP"
    assert v6_pkt.syn is True
    assert v6_pkt.src_port == 54321
    assert v6_pkt.dst_port == 443


def test_render_dashboard_empty_state():
    output = render_dashboard("SIMULATED LIVE", True, 0, 0, 0, deque())
    assert "AEGIS-NET-SYSTEM" in output
    assert "Waiting for packets" in output
