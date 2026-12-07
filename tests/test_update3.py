import json
from collections import deque
from pathlib import Path

from src.control.cli import render_dashboard, run_cli
from src.control.config import AegisConfig
from src.control.controller import AegisController
from src.ingestion.flow_aggregator import FlowAggregator, PacketEvent
from src.mitigation.firewall_enforcer import FirewallEnforcer
from src.ml import HybridThreatScorer, LogisticFlowModel, ThreatScorer


def test_syn_burst_and_port_scan_detection():
    agg = FlowAggregator(short_window_sec=1.0, long_window_sec=60.0)
    scorer = HybridThreatScorer(
        heuristic_scorer=ThreatScorer(high_short_rate=1.5, alert_threshold=0.4, block_threshold=0.75),
        model=LogisticFlowModel.default_model(),
        ml_weight=0.35,
    )

    burst_feat = None
    for i in range(25):
        burst_feat = agg.ingest(
            PacketEvent(
                timestamp=500.0 + i * 0.01,
                src_ip="198.51.100.200",
                dst_ip="10.0.0.5",
                src_port=40001,
                dst_port=22,
                protocol="TCP",
                length=60,
                syn=True,
                ack=False,
            )
        )
    assert burst_feat is not None
    burst_res = scorer.score(burst_feat)
    assert burst_res.verdict in ("alert", "block")

    scan_scores = []
    for port in range(1000, 1020):
        feat = agg.ingest(
            PacketEvent(
                timestamp=510.0 + (port - 1000) * 0.02,
                src_ip="203.0.113.77",
                dst_ip="10.0.0.5",
                src_port=55000,
                dst_port=port,
                protocol="TCP",
                length=60,
                syn=True,
                ack=False,
            )
        )
        scan_scores.append(scorer.score(feat).score)
    assert max(scan_scores) >= 0.4


def test_allowlist_protection_and_ttl_expiry_cycle():
    enforcer = FirewallEnforcer(dry_run=True, block_ttl_sec=10.0, allowlist=["127.0.0.1", "10.0.0.2"])
    allowlisted_action = enforcer.enforce(
        src_ip="127.0.0.1",
        verdict="block",
        reason="test_allowlist",
        now=100.0,
    )
    assert allowlisted_action.action == "allow"
    assert "127.0.0.1" not in enforcer.blocked_flows

    blocked_action = enforcer.enforce(
        src_ip="198.51.100.55",
        verdict="block",
        reason="syn_flood",
        now=100.0,
    )
    assert blocked_action.action == "block"
    assert "198.51.100.55" in enforcer.blocked_flows

    expired = enforcer.expire_blocks(now=111.0)
    assert "198.51.100.55" in expired
    assert "198.51.100.55" not in enforcer.blocked_flows


def test_config_loading_and_cli_override(tmp_path: Path):
    cfg_path = tmp_path / "cfg.json"
    payload = {"block_ttl_sec": 25.0, "high_short_rate": 2.0, "ml_weight": 0.3}
    cfg_path.write_text(json.dumps(payload), encoding="utf-8")

    cfg = AegisConfig.from_json(str(cfg_path))
    assert cfg.block_ttl_sec == 25.0
    assert cfg.high_short_rate == 2.0
    assert cfg.ml_weight == 0.3

    rc = run_cli(
        [
            "--config",
            str(cfg_path),
            "--block-ttl",
            "15.0",
            "--interval",
            "0.0",
            "--max-packets",
            "3",
        ]
    )
    assert rc == 0


def test_dashboard_renders_threat_and_offender_metrics():
    ctrl = AegisController(
        aggregator=FlowAggregator(short_window_sec=1.0, long_window_sec=60.0),
        scorer=ThreatScorer(high_short_rate=1.5, alert_threshold=0.4, block_threshold=0.75),
        enforcer=FirewallEnforcer(dry_run=True),
    )
    recent = deque(maxlen=25)
    for i in range(15):
        res = ctrl.process_packet(
            PacketEvent(
                timestamp=200.0 + i * 0.01,
                src_ip="198.51.100.9",
                dst_ip="10.0.0.1",
                src_port=40000,
                dst_port=22,
                protocol="TCP",
                length=60,
                syn=True,
                ack=False,
            )
        )
        recent.append(res)

    rendered = render_dashboard(
        mode_label="SIMULATED LIVE",
        dry_run=True,
        total_packets=15,
        evicted_total=0,
        blocked_count=len(ctrl.enforcer.blocked_flows),
        recent=recent,
        alert_total=1,
        block_total=1,
        top_offender="198.51.100.9 (2 threat events)",
    )
    assert "Top Offender: 198.51.100.9 (2 threat events)" in rendered
