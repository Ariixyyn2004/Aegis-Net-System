import json
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from src.ml.threat_scorer import ThreatAssessment

FiveTuple = Tuple[str, str, int, int, str]


@dataclass(frozen=True)
class EnforcementAction:
    flow_key: FiveTuple
    action: str  # "allow", "alert", or "block"
    dry_run: bool
    reasons: List[str]
    command_preview: str


class FirewallEnforcer:
    """Dry-run firewall policy enforcer that tracks blocked flows and optional JSONL audit logs."""

    def __init__(
        self,
        dry_run: bool = True,
        log_path: Optional[str] = None,
        log_only_threats: bool = True,
    ) -> None:
        self.dry_run = dry_run
        self.log_path = Path(log_path) if log_path else None
        self.log_only_threats = log_only_threats
        self._blocked_flows: Dict[FiveTuple, EnforcementAction] = {}
        self._history: List[EnforcementAction] = []

        if self.log_path is not None:
            self.log_path.parent.mkdir(parents=True, exist_ok=True)

    @property
    def blocked_flows(self) -> Dict[FiveTuple, EnforcementAction]:
        return dict(self._blocked_flows)

    @property
    def history(self) -> List[EnforcementAction]:
        return list(self._history)

    def _write_audit_log(self, record: EnforcementAction) -> None:
        if self.log_path is None:
            return
        if self.log_only_threats and record.action == "allow":
            return

        payload = asdict(record)
        payload["flow_key"] = list(record.flow_key)
        payload["recorded_at"] = time.time()
        with self.log_path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(payload) + "\n")

    def enforce(self, assessment: ThreatAssessment) -> EnforcementAction:
        src_ip, dst_ip, src_port, dst_port, proto = assessment.flow_key  # type: ignore[misc]
        flow_key: FiveTuple = (src_ip, dst_ip, src_port, dst_port, proto)

        if assessment.verdict == "block":
            action = "block"
            cmd = (
                f"[DRY-RUN] nft add rule inet filter input ip saddr {src_ip} "
                f"tcp dport {dst_port} drop"
                if self.dry_run
                else f"nft add rule inet filter input ip saddr {src_ip} tcp dport {dst_port} drop"
            )
            record = EnforcementAction(
                flow_key=flow_key,
                action=action,
                dry_run=self.dry_run,
                reasons=list(assessment.reasons),
                command_preview=cmd,
            )
            self._blocked_flows[flow_key] = record
        elif assessment.verdict == "alert":
            action = "alert"
            cmd = f"[DRY-RUN] LOG alert for flow {flow_key} (score={assessment.score})"
            record = EnforcementAction(
                flow_key=flow_key,
                action=action,
                dry_run=self.dry_run,
                reasons=list(assessment.reasons),
                command_preview=cmd,
            )
        else:
            action = "allow"
            cmd = f"[DRY-RUN] ALLOW flow {flow_key} (score={assessment.score})"
            record = EnforcementAction(
                flow_key=flow_key,
                action=action,
                dry_run=self.dry_run,
                reasons=list(assessment.reasons),
                command_preview=cmd,
            )

        self._history.append(record)
        self._write_audit_log(record)
        return record

    def release(self, flow_key: FiveTuple) -> bool:
        return self._blocked_flows.pop(flow_key, None) is not None
