from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import datetime

import numpy as np

from .telemetry import TrafficRecord


@dataclass(frozen=True)
class FlaggedFlow:
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: str
    first_seen: datetime
    last_seen: datetime
    packets: int
    bytes: int
    suspicion_score: float
    reasons: tuple[str, ...]


@dataclass
class _FlowSummary:
    first_seen: datetime
    last_seen: datetime
    records: list[TrafficRecord] = field(default_factory=list)

    def add(self, record: TrafficRecord) -> None:
        self.first_seen = min(self.first_seen, record.timestamp)
        self.last_seen = max(self.last_seen, record.timestamp)
        self.records.append(record)

    @property
    def packets(self) -> int:
        return sum(record.packets for record in self.records)

    @property
    def bytes(self) -> int:
        return sum(record.bytes for record in self.records)

    def feature(self, name: str, source_port_count: int) -> float:
        packets = self.packets
        tcp_packets = sum(record.tcp_packets for record in self.records)
        values = {
            "flow_count": 1.0,
            "unique_src_ips": 1.0,
            "unique_dst_ips": 1.0,
            "unique_dst_ports": float(source_port_count),
            "syn_ratio": _ratio(sum(record.syn_packets for record in self.records), tcp_packets),
            "ack_ratio": _ratio(sum(record.ack_packets for record in self.records), tcp_packets),
            "fin_ratio": _ratio(sum(record.fin_packets for record in self.records), tcp_packets),
            "rst_ratio": _ratio(sum(record.rst_packets for record in self.records), tcp_packets),
            "psh_ratio": _ratio(sum(record.psh_packets for record in self.records), tcp_packets),
            "urg_ratio": _ratio(sum(record.urg_packets for record in self.records), tcp_packets),
            "bytes_total": float(self.bytes),
            "packets_total": float(packets),
            "mean_flow_duration_ms": max(
                max(record.duration_ms for record in self.records),
                (self.last_seen - self.first_seen).total_seconds() * 1000.0,
            ),
            "mean_iat_ms": _weighted("mean_iat_ms", self.records),
            "iat_variance_ms2": _weighted("iat_variance_ms2", self.records),
            "max_iat_ms": max(record.max_iat_ms for record in self.records),
            "bidirectional_ratio": 0.0,
            "ttl_variance": _weighted("ttl_variance", self.records),
            "mean_tcp_window": _weighted("mean_tcp_window", self.records),
            "fragment_ratio": _ratio(sum(record.fragmented_packets for record in self.records), packets),
            "mean_payload_bytes": _weighted("mean_payload_bytes", self.records),
            "payload_std_bytes": _weighted("payload_std_bytes", self.records),
            "payload_p95_bytes": max(record.payload_p95_bytes for record in self.records),
            "retransmission_rate": _ratio(sum(record.retransmissions for record in self.records), tcp_packets),
            "scan_score": float(source_port_count),
            "sequential_scan_score": float(source_port_count),
            "random_scan_score": float(source_port_count),
        }
        return values.get(name, 0.0)


def rank_flagged_flows(
    records: Iterable[TrafficRecord],
    feature_attributions: dict[str, float],
    *,
    top_k: int = 20,
) -> tuple[FlaggedFlow, ...]:
    """Trace signed state-level attributions back to the most influential flows."""
    if top_k < 1 or top_k > 1000:
        raise ValueError("top_k must be between 1 and 1000")
    flows: dict[tuple[str, str, int, int, str], _FlowSummary] = {}
    ports_by_source: dict[str, set[int]] = {}
    for record in records:
        summary = flows.get(record.flow_key)
        if summary is None:
            summary = flows[record.flow_key] = _FlowSummary(record.timestamp, record.timestamp)
        summary.add(record)
        if record.dst_port:
            ports_by_source.setdefault(record.src_ip, set()).add(record.dst_port)
    if not flows:
        return ()

    keys = list(flows)
    score = np.zeros(len(keys), dtype=np.float64)
    reasons: list[list[str]] = [[] for _ in keys]
    for feature, attribution in feature_attributions.items():
        values = np.array([
            flows[key].feature(feature, len(ports_by_source.get(key[0], ()))) for key in keys
        ])
        ranks = _percentile_ranks(values)
        directed = ranks if attribution >= 0 else 1.0 - ranks
        score += abs(attribution) * directed
        direction = "high" if attribution >= 0 else "low"
        for index in np.argsort(directed)[::-1][: min(3, len(keys))]:
            reasons[int(index)].append(f"{direction} {feature}")
    maximum = float(score.max())
    if maximum > 0:
        score /= maximum
    order = np.argsort(score)[::-1][:top_k]
    return tuple(
        FlaggedFlow(
            src_ip=flows[key].records[0].src_ip,
            dst_ip=flows[key].records[0].dst_ip,
            src_port=flows[key].records[0].src_port,
            dst_port=flows[key].records[0].dst_port,
            protocol=flows[key].records[0].protocol,
            first_seen=flows[key].first_seen, last_seen=flows[key].last_seen,
            packets=flows[key].packets, bytes=flows[key].bytes,
            suspicion_score=float(score[index]), reasons=tuple(reasons[index][:3]),
        )
        for index in order
        for key in (keys[int(index)],)
    )


def _percentile_ranks(values: np.ndarray) -> np.ndarray:
    if len(values) == 1 or np.all(values == values[0]):
        return np.full(len(values), 0.5)
    order = np.argsort(values, kind="stable")
    ranks = np.empty(len(values), dtype=np.float64)
    ranks[order] = np.linspace(0.0, 1.0, len(values))
    return ranks


def _ratio(numerator: float, denominator: float) -> float:
    return numerator / denominator if denominator else 0.0


def _weighted(name: str, records: list[TrafficRecord]) -> float:
    total_packets = sum(record.packets for record in records)
    return _ratio(sum(getattr(record, name) * record.packets for record in records), total_packets)
