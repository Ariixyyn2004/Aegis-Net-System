import argparse
from pathlib import Path
from typing import List, Tuple

from src.ingestion.flow_aggregator import FlowAggregator, PacketEvent
from src.ml import LogisticFlowModel, extract_feature_vector


def _build_training_dataset() -> Tuple[List[List[float]], List[float]]:
    samples: List[List[float]] = []
    labels: List[float] = []

    # Benign HTTP/HTTPS/DNS-like steady flows (label 0.0)
    for session in range(6):
        agg = FlowAggregator(short_window_sec=1.0, long_window_sec=60.0)
        base_ts = 1000.0 + session * 100.0
        src_ip = f"192.168.1.{20 + session}"
        src_port = 50000 + session
        feat = None
        for i in range(8):
            feat = agg.ingest(
                PacketEvent(
                    timestamp=base_ts + i * 0.4,
                    src_ip=src_ip,
                    dst_ip="93.184.216.34",
                    src_port=src_port,
                    dst_port=443,
                    protocol="TCP",
                    length=240 + (i % 3) * 40,
                    syn=(i == 0),
                    ack=(i > 0),
                )
            )
        if feat is not None:
            samples.append(extract_feature_vector(feat))
            labels.append(0.0)

    # High-rate SYN flood / bursty port-probe flows (label 1.0)
    for burst in range(6):
        agg = FlowAggregator(short_window_sec=1.0, long_window_sec=60.0)
        base_ts = 5000.0 + burst * 100.0
        src_ip = f"198.51.100.{50 + burst}"
        dst_port = 22 if burst % 2 == 0 else 80
        feat = None
        for i in range(30):
            feat = agg.ingest(
                PacketEvent(
                    timestamp=base_ts + i * 0.01,
                    src_ip=src_ip,
                    dst_ip="10.0.0.10",
                    src_port=41000 + burst,
                    dst_port=dst_port,
                    protocol="TCP",
                    length=60,
                    syn=True,
                    ack=False,
                )
            )
        if feat is not None:
            samples.append(extract_feature_vector(feat))
            labels.append(1.0)

    return samples, labels


def main(argv: List[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Train and save Aegis-Net-System ML flow model")
    parser.add_argument(
        "--output",
        default="models/aegis_model.json",
        help="Destination path for saved LogisticFlowModel JSON (default: models/aegis_model.json)",
    )
    parser.add_argument("--epochs", type=int, default=250, help="Training epochs (default: 250)")
    parser.add_argument("--lr", type=float, default=0.2, help="Learning rate (default: 0.2)")
    args = parser.parse_args(argv)

    samples, labels = _build_training_dataset()
    model = LogisticFlowModel.default_model()
    model.fit(samples, labels, lr=args.lr, epochs=args.epochs)

    out_path = Path(args.output)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    model.save(str(out_path))

    reloaded = LogisticFlowModel.load(str(out_path))
    benign_prob = reloaded.predict_proba(samples[0])
    attack_prob = reloaded.predict_proba(samples[-1])
    print(f"Saved model to {out_path} | benign_prob={benign_prob:.4f} | attack_prob={attack_prob:.4f}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
