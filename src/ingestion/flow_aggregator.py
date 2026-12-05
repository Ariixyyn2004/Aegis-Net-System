from collections import deque
from dataclasses import dataclass
from typing import Dict, List, Tuple

FiveTuple = Tuple[str, str, int, int, str]


@dataclass(frozen=True)
class PacketEvent:
    timestamp: float
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: str
    length: int
    syn: bool = False
    ack: bool = False
    rst: bool = False
    fin: bool = False


@dataclass
class FlowFeatures:
    flow_key: FiveTuple
    last_seen: float
    short_pkt_count: int
    long_pkt_count: int
    short_pkt_rate: float
    long_pkt_rate: float
    total_bytes: int
    syn_ratio: float
    ack_ratio: float
    rst_ratio: float
    fin_ratio: float
    unique_dst_ports: int


class _FlowState:
    def __init__(self, flow_key: FiveTuple, max_window: float) -> None:
        self.flow_key = flow_key
        self.max_window = max_window
        self.events: deque[Tuple[float, int, bool, bool, bool, bool, int]] = deque()
        self.last_seen: float = 0.0

    def add_event(self, pkt: PacketEvent) -> None:
        self.last_seen = pkt.timestamp
        self.events.append(
            (pkt.timestamp, pkt.length, pkt.syn, pkt.ack, pkt.rst, pkt.fin, pkt.dst_port)
        )
        self.prune(pkt.timestamp)

    def prune(self, now: float) -> None:
        cutoff = now - self.max_window
        while self.events and self.events[0][0] < cutoff:
            self.events.popleft()


class FlowAggregator:
    def __init__(
        self,
        short_window_sec: float = 10.0,
        long_window_sec: float = 60.0,
        idle_timeout_sec: float = 120.0,
    ) -> None:
        self.short_window_sec = short_window_sec
        self.long_window_sec = long_window_sec
        self.idle_timeout_sec = idle_timeout_sec
        self._flows: Dict[FiveTuple, _FlowState] = {}

    def ingest(self, pkt: PacketEvent) -> FlowFeatures:
        key: FiveTuple = (
            pkt.src_ip,
            pkt.dst_ip,
            pkt.src_port,
            pkt.dst_port,
            pkt.protocol.upper(),
        )
        state = self._flows.get(key)
        if state is None:
            state = _FlowState(key, max_window=self.long_window_sec)
            self._flows[key] = state

        state.add_event(pkt)
        return self._compute_features(state, now=pkt.timestamp)

    def evict_idle(self, now: float) -> List[FiveTuple]:
        expired = [
            key
            for key, state in self._flows.items()
            if (now - state.last_seen) >= self.idle_timeout_sec
        ]
        for key in expired:
            del self._flows[key]
        return expired

    def _compute_features(self, state: _FlowState, now: float) -> FlowFeatures:
        state.prune(now)
        short_cutoff = now - self.short_window_sec

        long_pkts = len(state.events)
        short_pkts = 0
        total_bytes = 0
        syn_c = ack_c = rst_c = fin_c = 0
        dst_ports = set()

        for ts, length, syn, ack, rst, fin, dport in state.events:
            if ts >= short_cutoff:
                short_pkts += 1
            total_bytes += length
            if syn:
                syn_c += 1
            if ack:
                ack_c += 1
            if rst:
                rst_c += 1
            if fin:
                fin_c += 1
            dst_ports.add(dport)

        denom = float(long_pkts) if long_pkts > 0 else 1.0
        return FlowFeatures(
            flow_key=state.flow_key,
            last_seen=state.last_seen,
            short_pkt_count=short_pkts,
            long_pkt_count=long_pkts,
            short_pkt_rate=short_pkts / self.short_window_sec,
            long_pkt_rate=long_pkts / self.long_window_sec,
            total_bytes=total_bytes,
            syn_ratio=round(syn_c / denom, 4),
            ack_ratio=round(ack_c / denom, 4),
            rst_ratio=round(rst_c / denom, 4),
            fin_ratio=round(fin_c / denom, 4),
            unique_dst_ports=len(dst_ports),
        )
