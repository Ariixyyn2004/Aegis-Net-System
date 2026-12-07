import argparse
import socket
import struct
import sys
import time
from collections import Counter, deque
from typing import Deque, Iterator, List, Optional

from src.control.config import AegisConfig
from src.control.controller import AegisController, PipelineCycleResult
from src.ingestion import FlowAggregator, PacketEvent
from src.mitigation import FirewallEnforcer
from src.ml import HybridThreatScorer, LogisticFlowModel, ThreatScorer


class AnsiStyle:
    RESET = "\033[0m"
    BOLD = "\033[1m"
    DIM = "\033[2m"
    CYAN = "\033[36m"
    GREEN = "\033[32m"
    YELLOW = "\033[33m"
    RED = "\033[31m"
    MAGENTA = "\033[35m"
    CLEAR = "\033[2J\033[H"


def _verdict_badge(verdict: str) -> str:
    if verdict == "block":
        return f"{AnsiStyle.BOLD}{AnsiStyle.RED}[BLOCK]{AnsiStyle.RESET}"
    if verdict == "alert":
        return f"{AnsiStyle.BOLD}{AnsiStyle.YELLOW}[ALERT]{AnsiStyle.RESET}"
    return f"{AnsiStyle.BOLD}{AnsiStyle.GREEN}[ALLOW]{AnsiStyle.RESET}"


def _format_flow(flow_key: tuple) -> str:
    src_ip, dst_ip, src_port, dst_port, proto = flow_key
    return f"{src_ip}:{src_port} -> {dst_ip}:{dst_port} ({proto})"


def render_dashboard(
    mode_label: str,
    dry_run: bool,
    total_packets: int,
    evicted_total: int,
    blocked_count: int,
    recent: Deque[PipelineCycleResult],
    audit_path: Optional[str] = None,
    alert_total: int = 0,
    block_total: int = 0,
    top_offender: Optional[str] = None,
) -> str:
    mode_badge = f"{AnsiStyle.CYAN}{mode_label}{AnsiStyle.RESET}"
    safety_badge = (
        f"{AnsiStyle.MAGENTA}DRY-RUN SAFE{AnsiStyle.RESET}"
        if dry_run
        else f"{AnsiStyle.RED}LIVE FIREWALL{AnsiStyle.RESET}"
    )

    lines: List[str] = [
        AnsiStyle.CLEAR,
        f"{AnsiStyle.BOLD}{AnsiStyle.CYAN}===================================================================={AnsiStyle.RESET}",
        f"  {AnsiStyle.BOLD}AEGIS-NET-SYSTEM{AnsiStyle.RESET}  |  Mode: {mode_badge}  |  Policy: {safety_badge}",
        f"{AnsiStyle.BOLD}{AnsiStyle.CYAN}===================================================================={AnsiStyle.RESET}",
        (
            f"  Packets: {AnsiStyle.BOLD}{total_packets}{AnsiStyle.RESET}   "
            f"Alerts: {AnsiStyle.BOLD}{AnsiStyle.YELLOW}{alert_total}{AnsiStyle.RESET}   "
            f"Blocks: {AnsiStyle.BOLD}{AnsiStyle.RED}{block_total}{AnsiStyle.RESET}   "
            f"Active Blocks: {AnsiStyle.BOLD}{blocked_count}{AnsiStyle.RESET}   "
            f"Evicted: {AnsiStyle.BOLD}{evicted_total}{AnsiStyle.RESET}"
        ),
    ]
    if top_offender:
        lines.append(f"  {AnsiStyle.DIM}Top Offender: {top_offender}{AnsiStyle.RESET}")
    if audit_path:
        lines.append(f"  {AnsiStyle.DIM}Audit Log: {audit_path}{AnsiStyle.RESET}")

    lines.extend(
        [
            f"{AnsiStyle.DIM}--------------------------------------------------------------------{AnsiStyle.RESET}",
            f"  {AnsiStyle.BOLD}{'VERDICT':<16} {'SCORE':<7} {'FLOW':<34} {'ACTION / DETAIL'}{AnsiStyle.RESET}",
            f"{AnsiStyle.DIM}--------------------------------------------------------------------{AnsiStyle.RESET}",
        ]
    )

    if not recent:
        lines.append(f"  {AnsiStyle.DIM}Waiting for packets... press Ctrl+C to stop.{AnsiStyle.RESET}")
    else:
        for item in list(recent)[-12:]:
            badge = _verdict_badge(item.assessment.verdict)
            flow_str = _format_flow(item.features.flow_key)
            if len(flow_str) > 32:
                flow_str = flow_str[:29] + "..."
            reason_txt = (
                item.assessment.reasons[0]
                if item.assessment.reasons
                else item.action.command_preview
            )
            lines.append(
                f"  {badge:<25} {item.assessment.score:<7.2f} {flow_str:<34} {reason_txt}"
            )

    lines.append(
        f"{AnsiStyle.DIM}--------------------------------------------------------------------{AnsiStyle.RESET}"
    )
    lines.append(f"  {AnsiStyle.DIM}Press Ctrl+C to exit cleanly.{AnsiStyle.RESET}")
    return "\n".join(lines)


def simulated_stream(interval_sec: float = 0.25) -> Iterator[PacketEvent]:
    """Generates mixed benign and bursty SYN packets so you can see live verdicts."""
    base_ts = time.time()
    step = 0
    while True:
        now = base_ts + step * interval_sec
        yield PacketEvent(
            timestamp=now,
            src_ip="192.168.1.25",
            dst_ip="1.1.1.1",
            src_port=53000 + (step % 5),
            dst_port=443,
            protocol="TCP",
            length=180,
            syn=(step % 5 == 0),
            ack=(step % 5 != 0),
        )
        if (step % 18) >= 10:
            yield PacketEvent(
                timestamp=now + 0.02,
                src_ip="10.20.30.99",
                dst_ip="192.168.1.25",
                src_port=44444,
                dst_port=22,
                protocol="TCP",
                length=60,
                syn=True,
            )
        step += 1
        time.sleep(interval_sec)


def _parse_l4_payload(
    l4: bytes,
    ts: float,
    src_ip: str,
    dst_ip: str,
    proto_num: int,
    total_len: int,
    icmp_label: str,
) -> Optional[PacketEvent]:
    if proto_num == 6 and len(l4) >= 14:  # TCP
        src_port, dst_port, _, _, offset_flags = struct.unpack("!HHIIH", l4[:14])
        flags = offset_flags & 0x3F
        return PacketEvent(
            timestamp=ts,
            src_ip=src_ip,
            dst_ip=dst_ip,
            src_port=src_port,
            dst_port=dst_port,
            protocol="TCP",
            length=total_len,
            fin=bool(flags & 0x01),
            syn=bool(flags & 0x02),
            rst=bool(flags & 0x04),
            ack=bool(flags & 0x10),
        )
    if proto_num == 17 and len(l4) >= 4:  # UDP
        src_port, dst_port = struct.unpack("!HH", l4[:4])
        return PacketEvent(
            timestamp=ts,
            src_ip=src_ip,
            dst_ip=dst_ip,
            src_port=src_port,
            dst_port=dst_port,
            protocol="UDP",
            length=total_len,
        )
    if len(l4) >= 2:  # ICMP / ICMPv6
        icmp_type, icmp_code = l4[0], l4[1]
        port_code = (icmp_type << 8) | icmp_code
        return PacketEvent(
            timestamp=ts,
            src_ip=src_ip,
            dst_ip=dst_ip,
            src_port=icmp_type,
            dst_port=port_code,
            protocol=icmp_label,
            length=total_len,
        )
    return None


def _parse_ethernet_frame(frame: bytes, ts: float) -> Optional[PacketEvent]:
    if len(frame) < 14:
        return None
    eth_proto = struct.unpack("!H", frame[12:14])[0]

    # IPv4
    if eth_proto == 0x0800 and len(frame) >= 34:
        ip_hdr = frame[14:34]
        ihl = (ip_hdr[0] & 0x0F) * 4
        if ihl < 20 or len(frame) < 14 + ihl:
            return None
        total_len = struct.unpack("!H", ip_hdr[2:4])[0]
        proto_num = ip_hdr[9]
        src_ip = socket.inet_ntoa(ip_hdr[12:16])
        dst_ip = socket.inet_ntoa(ip_hdr[16:20])
        l4 = frame[14 + ihl :]
        if proto_num in (1, 6, 17):
            return _parse_l4_payload(l4, ts, src_ip, dst_ip, proto_num, total_len, "ICMP")
        return None

    # IPv6
    if eth_proto == 0x86DD and len(frame) >= 54:
        ipv6_hdr = frame[14:54]
        payload_len = struct.unpack("!H", ipv6_hdr[4:6])[0]
        next_hdr = ipv6_hdr[6]
        src_ip = socket.inet_ntop(socket.AF_INET6, ipv6_hdr[8:24])
        dst_ip = socket.inet_ntop(socket.AF_INET6, ipv6_hdr[24:40])
        l4 = frame[54:]
        if next_hdr in (6, 17, 58):
            return _parse_l4_payload(
                l4, ts, src_ip, dst_ip, next_hdr, 40 + payload_len, "ICMPv6"
            )
        return None

    return None


def live_interface_stream(interface: str) -> Iterator[PacketEvent]:
    """Captures live frames on a Linux interface (requires root / CAP_NET_RAW)."""
    sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(0x0003))
    sock.bind((interface, 0))
    sock.settimeout(0.5)
    try:
        while True:
            try:
                frame, _ = sock.recvfrom(65535)
            except socket.timeout:
                continue
            event = _parse_ethernet_frame(frame, time.time())
            if event is not None:
                yield event
    finally:
        sock.close()


def _build_scorer(ml_model_path: Optional[str], cfg: AegisConfig) -> HybridThreatScorer:
    base_scorer = ThreatScorer(
        high_short_rate=cfg.high_short_rate,
        alert_threshold=cfg.alert_threshold,
        block_threshold=cfg.block_threshold,
    )
    model = (
        LogisticFlowModel.load(ml_model_path)
        if ml_model_path
        else LogisticFlowModel.default_model()
    )
    return HybridThreatScorer(
        heuristic_scorer=base_scorer,
        model=model,
        ml_weight=cfg.ml_weight,
    )


def run_cli(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Aegis-Net-System Live Monitor")
    parser.add_argument(
        "--config",
        type=str,
        default=None,
        help="Optional path to a JSON configuration file",
    )
    parser.add_argument(
        "--live",
        action="store_true",
        help="Capture live packets from a network interface (requires sudo/root)",
    )
    parser.add_argument(
        "-i",
        "--interface",
        default="eth0",
        help="Network interface for --live capture (default: eth0)",
    )
    parser.add_argument(
        "--interval",
        type=float,
        default=0.25,
        help="Packet pacing interval in simulation mode (default: 0.25s)",
    )
    parser.add_argument(
        "--max-packets",
        type=int,
        default=0,
        help="Stop automatically after N packets (0 = run until Ctrl+C)",
    )
    parser.add_argument(
        "--audit-log",
        nargs="?",
        const="logs/aegis_audit.jsonl",
        default=None,
        help="Write alert/block enforcement events to a JSONL log file (default path: logs/aegis_audit.jsonl)",
    )
    parser.add_argument(
        "--enforce-live",
        action="store_true",
        help="Apply live nftables blocks instead of running in dry-run preview mode",
    )
    parser.add_argument(
        "--ml-model",
        type=str,
        default=None,
        help="Path to a saved LogisticFlowModel JSON file (defaults to built-in model)",
    )
    parser.add_argument(
        "--block-ttl",
        type=float,
        default=None,
        help="Automatic block duration in seconds before expiry (defaults to config/60.0s)",
    )
    args = parser.parse_args(argv)

    cfg = AegisConfig.from_json(args.config) if args.config else AegisConfig()
    effective_ttl = args.block_ttl if args.block_ttl is not None else cfg.block_ttl_sec

    dry_run = not args.enforce_live
    scorer = _build_scorer(args.ml_model, cfg)
    enforcer = FirewallEnforcer(
        dry_run=dry_run,
        log_path=args.audit_log,
        log_only_threats=True,
        block_ttl_sec=effective_ttl,
        allowlist=cfg.allowlist,
    )
    controller = AegisController(
        aggregator=FlowAggregator(
            short_window_sec=cfg.short_window_sec,
            long_window_sec=cfg.long_window_sec,
            idle_timeout_sec=cfg.idle_timeout_sec,
        ),
        scorer=scorer,
        enforcer=enforcer,
    )

    recent: Deque[PipelineCycleResult] = deque(maxlen=25)
    offender_counts: Counter[str] = Counter()
    total_packets = 0
    evicted_total = 0
    alert_total = 0
    block_total = 0

    if args.live:
        mode_label = f"LIVE ({args.interface})"
        stream = live_interface_stream(args.interface)
    else:
        mode_label = "SIMULATED LIVE"
        stream = simulated_stream(interval_sec=args.interval)

    exit_code = 0
    try:
        sys.stdout.write(
            render_dashboard(mode_label, dry_run, 0, 0, 0, recent, audit_path=args.audit_log) + "\n"
        )
        sys.stdout.flush()

        for pkt in stream:
            enforcer.expire_blocks(now=pkt.timestamp)
            result = controller.process_packet(pkt)
            total_packets += 1
            evicted_total += len(result.evicted_flows)
            if result.assessment.verdict == "alert":
                alert_total += 1
                offender_counts[pkt.src_ip] += 1
            elif result.assessment.verdict == "block":
                block_total += 1
                offender_counts[pkt.src_ip] += 1
            recent.append(result)

            top_offender = None
            if offender_counts:
                ip, cnt = offender_counts.most_common(1)[0]
                top_offender = f"{ip} ({cnt} threat events)"

            sys.stdout.write(
                render_dashboard(
                    mode_label=mode_label,
                    dry_run=result.action.dry_run,
                    total_packets=total_packets,
                    evicted_total=evicted_total,
                    blocked_count=len(controller.enforcer.blocked_flows),
                    recent=recent,
                    audit_path=args.audit_log,
                    alert_total=alert_total,
                    block_total=block_total,
                    top_offender=top_offender,
                )
                + "\n"
            )
            sys.stdout.flush()

            if args.max_packets > 0 and total_packets >= args.max_packets:
                break
    except PermissionError:
        print(
            f"\n{AnsiStyle.RED}PermissionError:{AnsiStyle.RESET} Live raw-socket capture or nftables requires root privileges. "
            f"Run with `sudo PYTHONPATH=. python3 main.py --live -i <iface>` or keep dry-run mode."
        )
        exit_code = 1
    except OSError as exc:
        print(f"\n{AnsiStyle.RED}OS/Interface error:{AnsiStyle.RESET} {exc}")
        exit_code = 1
    except KeyboardInterrupt:
        print(f"\n{AnsiStyle.CYAN}Stopped cleanly by user.{AnsiStyle.RESET}")
    finally:
        if not dry_run:
            enforcer.cleanup()

    return exit_code
