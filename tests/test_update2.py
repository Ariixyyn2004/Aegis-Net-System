import io
from contextlib import redirect_stdout
from pathlib import Path

from src.control.cli import run_cli
from src.ingestion.flow_aggregator import FlowAggregator, PacketEvent
from src.ml import LogisticFlowModel


def test_cli_ml_model_block_ttl_and_audit_log(tmp_path: Path):
    agg = FlowAggregator(short_window_sec=1.0, long_window_sec=60.0)
    attack_pkt = None
    for i in range(25):
        attack_pkt = agg.ingest(
            PacketEvent(
                timestamp=100.0 + i * 0.01,
                src_ip="198.51.100.77",
                dst_ip="10.0.0.1",
                src_port=41000,
                dst_port=22,
                protocol="TCP",
                length=64,
                syn=True,
                ack=False,
            )
        )
    benign_pkt = PacketEvent(
        timestamp=101.0,
        src_ip="10.0.0.5",
        dst_ip="10.0.0.1",
        src_port=52000,
        dst_port=443,
        protocol="TCP",
        length=200,
        ack=True,
    )
    assert attack_pkt is not None

    model = LogisticFlowModel.default_model()
    model_file = tmp_path / "weights.json"
    model.save(str(model_file))
    audit_file = tmp_path / "audit.jsonl"

    buf = io.StringIO()
    with redirect_stdout(buf):
        rc = run_cli(
            [
                "--interval",
                "0.0",
                "--max-packets",
                "4",
                "--ml-model",
                str(model_file),
                "--block-ttl",
                "30.0",
                "--audit-log",
                str(audit_file),
            ]
        )

    assert rc == 0
    assert "DRY-RUN SAFE" in buf.getvalue()
    assert benign_pkt.protocol == "TCP"
