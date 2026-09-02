from __future__ import annotations

import csv
import heapq
import tempfile
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from itertools import pairwise
from math import exp
from pathlib import Path
from typing import Literal

import numpy as np

from .features import FEATURE_NAMES
from .labels import ATTACK_STAGES, canonical_stage
from .state import NetworkState, StateSequence

TELEMETRY_COLUMNS: tuple[str, ...] = (
    "timestamp", "src_ip", "dst_ip", "src_port", "dst_port", "protocol",
    "bytes", "packets", "duration_ms", "tcp_packets", "syn_packets",
    "ack_packets", "fin_packets", "rst_packets", "psh_packets", "urg_packets",
    "mean_iat_ms", "iat_variance_ms2", "max_iat_ms", "ttl_mean",
    "ttl_variance", "mean_tcp_window", "fragmented_packets",
    "mean_payload_bytes", "payload_std_bytes", "payload_p95_bytes",
    "retransmissions",
)


class TelemetryError(ValueError):
    """Raised when raw telemetry violates the canonical ingestion contract."""


@dataclass(frozen=True)
class TrafficRecord:
    timestamp: datetime
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: str
    bytes: int
    packets: int = 1
    duration_ms: float = 0.0
    tcp_packets: int = 0
    syn_packets: int = 0
    ack_packets: int = 0
    fin_packets: int = 0
    rst_packets: int = 0
    psh_packets: int = 0
    urg_packets: int = 0
    mean_iat_ms: float = 0.0
    iat_variance_ms2: float = 0.0
    max_iat_ms: float = 0.0
    ttl_mean: float = 0.0
    ttl_variance: float = 0.0
    mean_tcp_window: float = 0.0
    fragmented_packets: int = 0
    mean_payload_bytes: float = 0.0
    payload_std_bytes: float = 0.0
    payload_p95_bytes: float = 0.0
    retransmissions: int = 0
    attack_stage: str | None = None
    observation: Literal["flow", "packet"] = "flow"
    flow_id: str | None = None
    attack_family: str | None = None
    dataset_id: str | None = None

    def __post_init__(self) -> None:
        if self.timestamp.tzinfo is None or self.timestamp.utcoffset() is None:
            raise TelemetryError("traffic timestamps must include a timezone")
        if not self.src_ip or not self.dst_ip:
            raise TelemetryError("source and destination IPs are required")
        if not 0 <= self.src_port <= 65535 or not 0 <= self.dst_port <= 65535:
            raise TelemetryError("ports must be between 0 and 65535")
        if self.packets < 1 or self.bytes < 0:
            raise TelemetryError("packet count must be positive and byte count non-negative")
        numeric = (
            self.duration_ms, self.mean_iat_ms, self.iat_variance_ms2, self.max_iat_ms,
            self.ttl_mean, self.ttl_variance, self.mean_tcp_window,
            self.mean_payload_bytes, self.payload_std_bytes, self.payload_p95_bytes,
        )
        counts = (
            self.tcp_packets, self.syn_packets, self.ack_packets, self.fin_packets,
            self.rst_packets, self.psh_packets, self.urg_packets,
            self.fragmented_packets, self.retransmissions,
        )
        if any(not np.isfinite(value) or value < 0 for value in numeric):
            raise TelemetryError("traffic statistics must be finite and non-negative")
        if any(value < 0 or value > self.packets for value in counts):
            raise TelemetryError("packet-derived counts must be within the packet count")
        if self.tcp_packets > self.packets:
            raise TelemetryError("TCP packet count cannot exceed total packets")
        if any(value > self.tcp_packets for value in (
            self.syn_packets, self.ack_packets, self.fin_packets,
            self.rst_packets, self.psh_packets, self.urg_packets,
        )):
            raise TelemetryError("TCP flag counts cannot exceed TCP packet count")
        object.__setattr__(self, "protocol", _normalise_protocol(self.protocol))
        object.__setattr__(self, "attack_stage", canonical_stage(self.attack_stage))

    @property
    def flow_key(self) -> tuple[str, str, int, int, str]:
        if self.flow_id:
            return f"__flow__{self.flow_id}", "", 0, 0, self.protocol
        return self.src_ip, self.dst_ip, self.src_port, self.dst_port, self.protocol


@dataclass
class _FlowStats:
    first: datetime
    last: datetime
    declared_duration_ms: float = 0.0
    previous_packet: datetime | None = None


@dataclass
class _WindowAccumulator:
    start: datetime
    src_ips: set[str] = field(default_factory=set)
    dst_ips: set[str] = field(default_factory=set)
    dst_ports: set[int] = field(default_factory=set)
    flows: dict[tuple[str, str, int, int, str], _FlowStats] = field(default_factory=dict)
    bytes_total: int = 0
    packets_total: int = 0
    tcp_packets: int = 0
    flag_counts: dict[str, int] = field(
        default_factory=lambda: {name: 0 for name in ("syn", "ack", "fin", "rst", "psh", "urg")}
    )
    bidirectional_candidates: set[tuple[str, str, int, int, str]] = field(default_factory=set)
    ttl_count: int = 0
    ttl_sum: float = 0.0
    ttl_square_sum: float = 0.0
    window_count: int = 0
    window_sum: float = 0.0
    fragment_count: int = 0
    payload_count: int = 0
    payload_sum: float = 0.0
    payload_square_sum: float = 0.0
    payload_p95_sum: float = 0.0
    payload_p95_weight: int = 0
    iat_count: int = 0
    iat_sum: float = 0.0
    iat_square_sum: float = 0.0
    iat_max: float = 0.0
    retransmissions: int = 0
    scan_ports: dict[str, list[int]] = field(default_factory=dict)
    attack_stage: str | None = None
    attack_family: str | None = None
    dataset_id: str | None = None

    def add(self, record: TrafficRecord) -> None:
        self.src_ips.add(record.src_ip)
        self.dst_ips.add(record.dst_ip)
        if record.dst_port:
            self.dst_ports.add(record.dst_port)
        self.bytes_total += record.bytes
        self.packets_total += record.packets
        self.tcp_packets += record.tcp_packets
        for name in self.flag_counts:
            self.flag_counts[name] += getattr(record, f"{name}_packets")
        self.fragment_count += record.fragmented_packets
        self.retransmissions += record.retransmissions

        key = record.flow_key
        flow = self.flows.get(key)
        if flow is None:
            flow = self.flows[key] = _FlowStats(record.timestamp, record.timestamp)
        flow.last = max(flow.last, record.timestamp)
        flow.declared_duration_ms = max(flow.declared_duration_ms, record.duration_ms)
        self.bidirectional_candidates.add(key)

        if record.ttl_mean > 0:
            self.ttl_count += record.packets
            self.ttl_sum += record.ttl_mean * record.packets
            self.ttl_square_sum += (
                record.ttl_variance + record.ttl_mean * record.ttl_mean
            ) * record.packets
        if record.mean_tcp_window > 0 and record.tcp_packets:
            self.window_count += record.tcp_packets
            self.window_sum += record.mean_tcp_window * record.tcp_packets

        self.payload_count += record.packets
        self.payload_sum += record.mean_payload_bytes * record.packets
        self.payload_square_sum += (
            record.payload_std_bytes**2 + record.mean_payload_bytes**2
        ) * record.packets
        self.payload_p95_sum += record.payload_p95_bytes * record.packets
        self.payload_p95_weight += record.packets

        if record.observation == "packet" and flow.previous_packet is not None:
            iat_ms = (record.timestamp - flow.previous_packet).total_seconds() * 1000.0
            self._add_iat(iat_ms, 0.0, iat_ms, 1)
        elif record.observation == "flow" and record.packets > 1:
            self._add_iat(
                record.mean_iat_ms,
                record.iat_variance_ms2,
                record.max_iat_ms,
                record.packets - 1,
            )
        if record.observation == "packet":
            flow.previous_packet = record.timestamp

        if record.syn_packets and record.dst_port:
            self.scan_ports.setdefault(record.src_ip, []).append(record.dst_port)
        if record.attack_stage is not None:
            if self.attack_stage is None or ATTACK_STAGES.index(record.attack_stage) > ATTACK_STAGES.index(self.attack_stage):
                self.attack_stage = record.attack_stage
                self.attack_family = record.attack_family
        if self.dataset_id is None and record.dataset_id is not None:
            self.dataset_id = record.dataset_id

    def _add_iat(self, mean: float, variance: float, maximum: float, count: int) -> None:
        self.iat_count += count
        self.iat_sum += mean * count
        self.iat_square_sum += (variance + mean * mean) * count
        self.iat_max = max(self.iat_max, maximum)

    def state(self) -> NetworkState:
        flow_durations = [
            max(stats.declared_duration_ms, (stats.last - stats.first).total_seconds() * 1000.0)
            for stats in self.flows.values()
        ]
        bidirectional = sum(
            _reverse_flow(key) in self.bidirectional_candidates for key in self.bidirectional_candidates
        )
        ttl_mean = _mean(self.ttl_sum, self.ttl_count)
        payload_mean = _mean(self.payload_sum, self.payload_count)
        scan, sequential, randomised = _scan_scores(self.scan_ports)
        features = {
            "flow_count": len(self.flows),
            "unique_src_ips": len(self.src_ips),
            "unique_dst_ips": len(self.dst_ips),
            "unique_dst_ports": len(self.dst_ports),
            "syn_ratio": _mean(self.flag_counts["syn"], self.tcp_packets),
            "ack_ratio": _mean(self.flag_counts["ack"], self.tcp_packets),
            "fin_ratio": _mean(self.flag_counts["fin"], self.tcp_packets),
            "rst_ratio": _mean(self.flag_counts["rst"], self.tcp_packets),
            "psh_ratio": _mean(self.flag_counts["psh"], self.tcp_packets),
            "urg_ratio": _mean(self.flag_counts["urg"], self.tcp_packets),
            "bytes_total": self.bytes_total,
            "packets_total": self.packets_total,
            "mean_flow_duration_ms": float(np.mean(flow_durations)) if flow_durations else 0.0,
            "mean_iat_ms": _mean(self.iat_sum, self.iat_count),
            "iat_variance_ms2": max(_mean(self.iat_square_sum, self.iat_count) - _mean(self.iat_sum, self.iat_count) ** 2, 0.0),
            "max_iat_ms": self.iat_max,
            "bidirectional_ratio": _mean(bidirectional, len(self.flows)),
            "ttl_variance": max(_mean(self.ttl_square_sum, self.ttl_count) - ttl_mean**2, 0.0),
            "mean_tcp_window": _mean(self.window_sum, self.window_count),
            "fragment_ratio": _mean(self.fragment_count, self.packets_total),
            "mean_payload_bytes": payload_mean,
            "payload_std_bytes": max(_mean(self.payload_square_sum, self.payload_count) - payload_mean**2, 0.0) ** 0.5,
            "payload_p95_bytes": _mean(self.payload_p95_sum, self.payload_p95_weight),
            "retransmission_rate": _mean(self.retransmissions, self.tcp_packets),
            "scan_score": scan,
            "sequential_scan_score": sequential,
            "random_scan_score": randomised,
        }
        return NetworkState(
            timestamp=self.start,
            values=np.array([features[name] for name in FEATURE_NAMES], dtype=np.float64),
            attack_stage=self.attack_stage,
            attack_family=self.attack_family,
            dataset_id=self.dataset_id,
        )


def load_telemetry_csv(path: str | Path) -> Iterator[TrafficRecord]:
    source = Path(path)
    with source.open(newline="", encoding="utf-8") as handle:
        reader = csv.DictReader(handle)
        missing = sorted(set(TELEMETRY_COLUMNS) - set(reader.fieldnames or ()))
        if missing:
            raise TelemetryError(f"missing raw telemetry columns: {', '.join(missing)}")
        for row_number, row in enumerate(reader, start=2):
            try:
                yield TrafficRecord(
                    timestamp=_parse_timestamp(row["timestamp"]),
                    src_ip=row["src_ip"].strip(), dst_ip=row["dst_ip"].strip(),
                    src_port=int(row["src_port"]), dst_port=int(row["dst_port"]),
                    protocol=row["protocol"], bytes=int(row["bytes"]), packets=int(row["packets"]),
                    duration_ms=float(row["duration_ms"]), tcp_packets=int(row["tcp_packets"]),
                    syn_packets=int(row["syn_packets"]), ack_packets=int(row["ack_packets"]),
                    fin_packets=int(row["fin_packets"]), rst_packets=int(row["rst_packets"]),
                    psh_packets=int(row["psh_packets"]), urg_packets=int(row["urg_packets"]),
                    mean_iat_ms=float(row["mean_iat_ms"]),
                    iat_variance_ms2=float(row["iat_variance_ms2"]), max_iat_ms=float(row["max_iat_ms"]),
                    ttl_mean=float(row["ttl_mean"]), ttl_variance=float(row["ttl_variance"]),
                    mean_tcp_window=float(row["mean_tcp_window"]),
                    fragmented_packets=int(row["fragmented_packets"]),
                    mean_payload_bytes=float(row["mean_payload_bytes"]),
                    payload_std_bytes=float(row["payload_std_bytes"]),
                    payload_p95_bytes=float(row["payload_p95_bytes"]),
                    retransmissions=int(row["retransmissions"]),
                    attack_stage=row.get("attack_stage") or None,
                    observation="flow",
                    flow_id=row.get("flow_id") or None,
                    attack_family=row.get("attack_family") or None,
                    dataset_id=row.get("dataset_id") or None,
                )
            except (KeyError, TypeError, ValueError) as exc:
                raise TelemetryError(f"invalid telemetry on CSV row {row_number}: {exc}") from exc


def write_telemetry_csv(records: Iterable[TrafficRecord], path: str | Path) -> None:
    destination = Path(path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    with destination.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(
            handle,
            fieldnames=[
                *TELEMETRY_COLUMNS,
                "flow_id",
                "attack_stage",
                "attack_family",
                "dataset_id",
            ],
        )
        writer.writeheader()
        for record in records:
            row = {name: getattr(record, name) for name in TELEMETRY_COLUMNS}
            row["timestamp"] = record.timestamp.isoformat()
            row["flow_id"] = record.flow_id or ""
            row["attack_stage"] = record.attack_stage or "Benign"
            row["attack_family"] = record.attack_family or ""
            row["dataset_id"] = record.dataset_id or ""
            writer.writerow(row)


def externally_sort_traffic(
    records: Iterable[TrafficRecord], *, chunk_size: int = 50_000
) -> Iterator[TrafficRecord]:
    """Chronologically sort large record streams using bounded temporary chunks."""
    if chunk_size < 1_000:
        raise ValueError("external-sort chunk_size must be at least 1000")
    with tempfile.TemporaryDirectory(prefix="aegis-sort-") as temporary:
        chunk_paths: list[Path] = []
        chunk: list[TrafficRecord] = []
        for record in records:
            chunk.append(record)
            if len(chunk) >= chunk_size:
                chunk_paths.append(_write_sorted_chunk(chunk, Path(temporary), len(chunk_paths)))
                chunk = []
        if chunk:
            chunk_paths.append(_write_sorted_chunk(chunk, Path(temporary), len(chunk_paths)))
        if not chunk_paths:
            return
        iterators = [load_telemetry_csv(path) for path in chunk_paths]
        yield from heapq.merge(*iterators, key=lambda record: record.timestamp)


def _write_sorted_chunk(records: list[TrafficRecord], directory: Path, index: int) -> Path:
    records.sort(key=lambda record: record.timestamp)
    path = directory / f"chunk-{index:06d}.csv"
    write_telemetry_csv(records, path)
    return path


def aggregate_traffic(
    records: Iterable[TrafficRecord],
    *,
    window_seconds: int = 60,
    max_windows: int = 1_000_000,
) -> StateSequence:
    if window_seconds < 1 or window_seconds > 86_400:
        raise ValueError("window_seconds must be between 1 and 86400")
    states: list[NetworkState] = []
    accumulator: _WindowAccumulator | None = None
    previous_timestamp: datetime | None = None
    interval = timedelta(seconds=window_seconds)

    for record in records:
        timestamp = record.timestamp.astimezone(UTC)
        if previous_timestamp is not None and timestamp < previous_timestamp:
            raise TelemetryError("raw traffic records must be ordered by timestamp")
        previous_timestamp = timestamp
        window_start = _floor_timestamp(timestamp, window_seconds)
        if accumulator is None:
            accumulator = _WindowAccumulator(window_start)
        while window_start > accumulator.start:
            states.append(accumulator.state())
            if len(states) >= max_windows:
                raise TelemetryError(f"extraction exceeded the {max_windows}-window safety limit")
            accumulator = _WindowAccumulator(accumulator.start + interval)
        accumulator.add(record)

    if accumulator is None:
        raise TelemetryError("input contains no supported traffic records")
    states.append(accumulator.state())
    if len(states) < 2:
        raise TelemetryError("traffic must span at least two time windows")
    return StateSequence(tuple(states))


def _parse_timestamp(value: str) -> datetime:
    parsed = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise TelemetryError("timestamp must include a timezone")
    return parsed


def _floor_timestamp(timestamp: datetime, seconds: int) -> datetime:
    unix = int(timestamp.timestamp())
    return datetime.fromtimestamp(unix - unix % seconds, tz=UTC)


def _normalise_protocol(value: str) -> str:
    key = value.strip().upper()
    mapping = {"6": "TCP", "17": "UDP", "1": "ICMP", "58": "ICMPV6"}
    return mapping.get(key, key or "OTHER")


def _reverse_flow(key: tuple[str, str, int, int, str]) -> tuple[str, str, int, int, str]:
    source, destination, source_port, destination_port, protocol = key
    return destination, source, destination_port, source_port, protocol


def _mean(total: float, count: int) -> float:
    return total / count if count else 0.0


def _scan_scores(scan_ports: dict[str, list[int]]) -> tuple[float, float, float]:
    best_total = best_sequential = best_random = 0.0
    for ports in scan_ports.values():
        unique_count = len(set(ports))
        if unique_count < 2:
            continue
        saturation = 1.0 - exp(-unique_count / 8.0)
        transitions = [abs(current - previous) for previous, current in pairwise(ports)]
        sequential_fraction = sum(delta == 1 for delta in transitions) / len(transitions)
        sequential = saturation * sequential_fraction
        randomised = saturation * (1.0 - sequential_fraction)
        best_total = max(best_total, saturation)
        best_sequential = max(best_sequential, sequential)
        best_random = max(best_random, randomised)
    return best_total, best_sequential, best_random
