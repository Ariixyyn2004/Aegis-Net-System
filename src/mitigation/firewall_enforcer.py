import json
import subprocess
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Set, Tuple

from src.ml.threat_scorer import ThreatAssessment

FiveTuple = Tuple[str, str, int, int, str]


@dataclass(frozen=True)
class EnforcementAction:
    flow_key: FiveTuple
    action: str  # "allow", "alert", or "block"
    dry_run: bool
    reasons: List[str]
    command_preview: str
    applied: bool = False
    expires_at: Optional[float] = None


class FirewallEnforcer:
    """Firewall policy enforcer with dry-run preview, allowlist protection, TTL expiry, and nftables support."""

    TABLE_NAME = "aegis_net"
    CHAIN_NAME = "input_guard"

    def __init__(
        self,
        dry_run: bool = True,
        log_path: Optional[str] = None,
        log_only_threats: bool = True,
        allowlist: Optional[Iterable[str]] = None,
        block_ttl_sec: Optional[float] = 300.0,
        nft_binary: str = "nft",
    ) -> None:
        self.dry_run = dry_run
        self.log_path = Path(log_path) if log_path else None
        self.log_only_threats = log_only_threats
        self.allowlist: Set[str] = set(allowlist) if allowlist is not None else {"127.0.0.1", "::1"}
        self.block_ttl_sec = block_ttl_sec
        self.nft_binary = nft_binary
        self._blocked_flows: Dict[FiveTuple, EnforcementAction] = {}
        self._history: List[EnforcementAction] = []
        self._table_ready = False

        if self.log_path is not None:
            self.log_path.parent.mkdir(parents=True, exist_ok=True)

    @property
    def blocked_flows(self) -> Dict[FiveTuple, EnforcementAction]:
        return dict(self._blocked_flows)

    @property
    def history(self) -> List[EnforcementAction]:
        return list(self._history)

    def _run_nft(self, args: List[str]) -> bool:
        if self.dry_run:
            return False
        subprocess.run([self.nft_binary, *args], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        return True

    def _ensure_nft_chain(self) -> None:
        if self.dry_run or self._table_ready:
            return
        self._run_nft(["add", "table", "inet", self.TABLE_NAME])
        self._run_nft([
            "add",
            "chain",
            "inet",
            self.TABLE_NAME,
            self.CHAIN_NAME,
            "{",
            "type",
            "filter",
            "hook",
            "input",
            "priority",
            "0",
            ";",
            "policy",
            "accept",
            ";",
            "}",
        ])
        self._table_ready = True

    def _build_block_command(self, src_ip: str, dst_port: int, proto: str) -> List[str]:
        family_match = "ip6 saddr" if ":" in src_ip else "ip saddr"
        proto_key = proto.lower()
        cmd = ["add", "rule", "inet", self.TABLE_NAME, self.CHAIN_NAME, *family_match.split(), src_ip]
        if proto_key in ("tcp", "udp") and dst_port > 0:
            cmd.extend([proto_key, "dport", str(dst_port)])
        cmd.append("drop")
        return cmd

    def expire_blocks(self, now: Optional[float] = None) -> List[FiveTuple]:
        if self.block_ttl_sec is None:
            return []
        current = time.time() if now is None else now
        expired = [
            key
            for key, rec in self._blocked_flows.items()
            if rec.expires_at is not None and current >= rec.expires_at
        ]
        for key in expired:
            self.release(key)
        return expired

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

    def enforce(self, assessment: ThreatAssessment, now: Optional[float] = None) -> EnforcementAction:
        current = time.time() if now is None else now
        self.expire_blocks(current)

        src_ip, dst_ip, src_port, dst_port, proto = assessment.flow_key  # type: ignore[misc]
        flow_key: FiveTuple = (src_ip, dst_ip, src_port, dst_port, proto)

        if assessment.verdict == "block":
            if src_ip in self.allowlist or dst_ip in self.allowlist:
                record = EnforcementAction(
                    flow_key=flow_key,
                    action="alert",
                    dry_run=self.dry_run,
                    reasons=[*assessment.reasons, "allowlisted IP protected from block"],
                    command_preview=f"[ALLOWLISTED] SKIP block for {src_ip}",
                    applied=False,
                    expires_at=None,
                )
            else:
                nft_args = self._build_block_command(src_ip, dst_port, proto)
                preview_cmd = f"{self.nft_binary} {' '.join(nft_args)}"
                applied = False
                if not self.dry_run:
                    self._ensure_nft_chain()
                    applied = self._run_nft(nft_args)
                else:
                    preview_cmd = f"[DRY-RUN] {preview_cmd}"

                expires_at = current + self.block_ttl_sec if self.block_ttl_sec is not None else None
                record = EnforcementAction(
                    flow_key=flow_key,
                    action="block",
                    dry_run=self.dry_run,
                    reasons=list(assessment.reasons),
                    command_preview=preview_cmd,
                    applied=applied,
                    expires_at=expires_at,
                )
                self._blocked_flows[flow_key] = record
        elif assessment.verdict == "alert":
            prefix = "[DRY-RUN] " if self.dry_run else ""
            record = EnforcementAction(
                flow_key=flow_key,
                action="alert",
                dry_run=self.dry_run,
                reasons=list(assessment.reasons),
                command_preview=f"{prefix}LOG alert for flow {flow_key} (score={assessment.score})",
                applied=not self.dry_run,
            )
        else:
            prefix = "[DRY-RUN] " if self.dry_run else ""
            record = EnforcementAction(
                flow_key=flow_key,
                action="allow",
                dry_run=self.dry_run,
                reasons=list(assessment.reasons),
                command_preview=f"{prefix}ALLOW flow {flow_key} (score={assessment.score})",
                applied=not self.dry_run,
            )

        self._history.append(record)
        self._write_audit_log(record)
        return record

    def release(self, flow_key: FiveTuple) -> bool:
        return self._blocked_flows.pop(flow_key, None) is not None

    def cleanup(self) -> None:
        if not self.dry_run and self._table_ready:
            try:
                self._run_nft(["delete", "table", "inet", self.TABLE_NAME])
            finally:
                self._table_ready = False
                self._blocked_flows.clear()
