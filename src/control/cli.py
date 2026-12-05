import argparse
import socket
import struct
import sys
import time
from collections import deque
from typing import Deque, Iterator, List, Optional

from src.control.controller import AegisController, PipelineCycleResult
from src.ingestion import FlowAggregator, PacketEvent
from src.mitigation import FirewallEnforcer
from src.ml import ThreatScorer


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
            f"Active Flows: {AnsiStyle.BOLD}{len(recent)}{AnsiStyle.RESET}   "
            f"Blocked: {AnsiStyle.BOLD}{AnsiStyle.RED}{blocked_count}{AnsiStyle.RESET}   "
            f"Evicted: {AnsiStyle.BOLD}{evicted_total}{AnsiStyle.RESET}"
        ),
        f"{AnsiStyle.DIM}--------------------------------------------------------------------{AnsiStyle.RESET}",
        f"  {AnsiStyle.BOLD}{'VERDICT':<16} {'SCORE':<7} {'FLOW':<34} {'ACTION / DETAIL'}{AnsiStyle.RESET}",
        f"{AnsiStyle.DIM}--------------------------------------------------------------------{AnsiStyle.RESET}",
    ]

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
        # Benign HTTPS flow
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
        # Periodic SYN burst from a single source to trigger ALERT / BLOCK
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


def _parse_ethernet_ipv4(frame: bytes, ts: float) -> Optional[PacketEvent]:
    if len(frame) < 34:
        return None
    eth_proto = struct.unpack("!H", frame[12:14])[0]
    if eth_proto != 0x0800:  # IPv4 only for lightweight raw-socket inspection
        return None

    ip_hdr = frame[14:34]
    ihl = (ip_hdr[0] & 0x0F) * 4
    if ihl < 20 or len(frame) < 14 + ihl:
        return None

    total_len = struct.unpack("!H", ip_hdr[2:4])[0]
    proto_num = ip_hdr[9]
    src_ip = socket.inet_ntoa(ip_hdr[12:16])
    dst_ip = socket.inet_ntoa(ip_hdr[16:20])
    l4 = frame[14 + ihl :]

    if proto_num == 6 and len(l4) >= 14:  # TCP
        src_port, dst_port, _, offset_flags = struct.unpack("!HHII", l4[:12])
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
            event = _parse_ethernet_ipv4(frame, time.time())
            if event is not None:
                yield event
    finally:
        sock.close()


def run_cli(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Aegis-Net-System Live Monitor")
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
    args = parser.parse_args(argv)

    controller = AegisController(
        aggregator=FlowAggregator(short_window_sec=10.0, long_window_sec=60.0, idle_timeout_sec=120.0),
        scorer=ThreatScorer(high_short_rate=1.5, alert_threshold=0.4, block_threshold=0.75),
        enforcer=FirewallEnforcer(dry_run=True),
    )

    recent: Deque[PipelineCycleResult] = deque(maxlen=25)
    total_packets = 0
    evicted_total = 0

    if args.live:
        mode_label = f"LIVE ({args.interface})"
        stream = live_interface_stream(args.interface)
    else:
        mode_label = "SIMULATED LIVE"
        stream = simulated_stream(interval_sec=args.interval)

    try:
        sys.stdout.write(
            render_dashboard(mode_label, True, 0, 0, 0, recent) + "\n"
        )
        sys.stdout.flush()

        for pkt in stream:
            result = controller.process_packet(pkt)
            total_packets += 1
            evicted_total += len(result.evicted_flows)
            recent.append(result)

            sys.stdout.write(
                render_dashboard(
                    mode_label=mode_label,
                    dry_run=result.action.dry_run,
                    total_packets=total_packets,
                    evicted_total=evicted_total,
                    blocked_count=len(controller.enforcer.blocked_flows),
                    recent=recent,
                )
                + "\n"
            )
            sys.stdout.flush()

            if args.max_packets > 0 and total_packets >= args.max_packets:
                break
    except PermissionError:
        print(
            f"\n{AnsiStyle.RED}PermissionError:{AnsiStyle.RESET} Live raw-socket capture requires root privileges. "
            f"Run with `sudo PYTHONPATH=. python3 main.py --live -i {args.interface}` or omit `--live` to run simulated live traffic."
        )
        return 1
    except OSError as exc:
        print(f"\n{AnsiStyle.RED}Interface error on '{args.interface}':{AnsiStyle.RESET} {exc}")
        return 1
    except KeyboardInterrupt:
        print(f"\n{AnsiStyle.CYAN}Stopped cleanly by user.{AnsiStyle.RESET}")

    return 0
