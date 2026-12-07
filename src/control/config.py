import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List


@dataclass
class AegisConfig:
    short_window_sec: float = 10.0
    long_window_sec: float = 60.0
    idle_timeout_sec: float = 120.0
    high_short_rate: float = 1.5
    alert_threshold: float = 0.4
    block_threshold: float = 0.75
    ml_weight: float = 0.35
    block_ttl_sec: float = 60.0
    allowlist: List[str] = field(default_factory=lambda: ["127.0.0.1", "::1"])

    @classmethod
    def from_json(cls, path: str) -> "AegisConfig":
        raw: Dict[str, Any] = json.loads(Path(path).read_text(encoding="utf-8"))
        default = cls()
        return cls(
            short_window_sec=float(raw.get("short_window_sec", default.short_window_sec)),
            long_window_sec=float(raw.get("long_window_sec", default.long_window_sec)),
            idle_timeout_sec=float(raw.get("idle_timeout_sec", default.idle_timeout_sec)),
            high_short_rate=float(raw.get("high_short_rate", default.high_short_rate)),
            alert_threshold=float(raw.get("alert_threshold", default.alert_threshold)),
            block_threshold=float(raw.get("block_threshold", default.block_threshold)),
            ml_weight=float(raw.get("ml_weight", default.ml_weight)),
            block_ttl_sec=float(raw.get("block_ttl_sec", default.block_ttl_sec)),
            allowlist=list(raw.get("allowlist", default.allowlist)),
        )
