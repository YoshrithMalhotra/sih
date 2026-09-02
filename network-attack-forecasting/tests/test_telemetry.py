from __future__ import annotations

import socket
from datetime import UTC, datetime, timedelta
from pathlib import Path

import dpkt
import numpy as np
import pytest

from attack_forecasting.features import FEATURE_INDEX
from attack_forecasting.flow_alerts import rank_flagged_flows
from attack_forecasting.io import load_state_csv, write_state_csv
from attack_forecasting.pcap import CaptureError, iter_pcap_records
from attack_forecasting.state import NetworkState, StateSequence
from attack_forecasting.telemetry import (
    TelemetryError,
    TrafficRecord,
    aggregate_traffic,
    externally_sort_traffic,
)

START = datetime(2026, 1, 1, tzinfo=UTC)


def packet_record(second: int, destination_port: int, *, flags: int = 0x02) -> TrafficRecord:
    return TrafficRecord(
        timestamp=START + timedelta(seconds=second),
        src_ip="10.0.0.1",
        dst_ip="10.0.0.2",
        src_port=45000,
        dst_port=destination_port,
        protocol="TCP",
        bytes=100,
        tcp_packets=1,
        syn_packets=int(bool(flags & dpkt.tcp.TH_SYN)),
        ack_packets=int(bool(flags & dpkt.tcp.TH_ACK)),
        ttl_mean=64,
        mean_tcp_window=8192,
        mean_payload_bytes=20,
        payload_p95_bytes=20,
        observation="packet",
    )


def test_packet_aggregation_builds_required_flow_and_packet_features() -> None:
    records = [
        packet_record(0, 20),
        packet_record(1, 21),
        packet_record(2, 22),
        packet_record(61, 80, flags=dpkt.tcp.TH_ACK),
    ]

    sequence = aggregate_traffic(records, window_seconds=60)
    first = sequence.states[0].values

    assert first[FEATURE_INDEX["flow_count"]] == 3
    assert first[FEATURE_INDEX["syn_ratio"]] == 1.0
    assert first[FEATURE_INDEX["ttl_variance"]] == 0.0
    assert first[FEATURE_INDEX["mean_tcp_window"]] == 8192
    assert first[FEATURE_INDEX["payload_p95_bytes"]] == 20
    assert first[FEATURE_INDEX["sequential_scan_score"]] > 0


def test_aggregation_fills_empty_windows_and_rejects_disordered_input() -> None:
    sequence = aggregate_traffic([packet_record(0, 80), packet_record(121, 443)])

    assert len(sequence.states) == 3
    assert np.all(sequence.states[1].values == 0)
    with pytest.raises(TelemetryError, match="ordered"):
        aggregate_traffic([packet_record(61, 80), packet_record(0, 443)])


def test_external_sort_preserves_records_and_orders_them() -> None:
    records = [packet_record(121, 443), packet_record(0, 80), packet_record(61, 22)]

    sorted_records = list(externally_sort_traffic(records, chunk_size=1_000))

    assert [record.dst_port for record in sorted_records] == [80, 22, 443]


def test_state_csv_round_trip_preserves_extracted_values(tmp_path: Path) -> None:
    states = aggregate_traffic([packet_record(0, 80), packet_record(61, 443)])
    sequence = StateSequence((
        NetworkState(
            states.states[0].timestamp,
            states.states[0].values,
            "Reconnaissance",
            "scan-family",
            "fixture-dataset",
        ),
        states.states[1],
    ))
    output = tmp_path / "states.csv"

    write_state_csv(sequence, output)
    restored = load_state_csv(output)

    np.testing.assert_allclose(restored.matrix, sequence.matrix)
    assert restored.states[0].attack_family == "scan-family"
    assert restored.states[0].dataset_id == "fixture-dataset"


def test_pcap_reader_extracts_tcp_packets_from_binary_capture(tmp_path: Path) -> None:
    capture = tmp_path / "traffic.pcap"
    with capture.open("wb") as handle:
        writer = dpkt.pcap.Writer(handle)
        writer.writepkt(_ethernet_tcp(80, dpkt.tcp.TH_SYN, 100), ts=START.timestamp())
        writer.writepkt(
            _ethernet_tcp(80, dpkt.tcp.TH_ACK | dpkt.tcp.TH_PUSH, 101, b"hello"),
            ts=(START + timedelta(seconds=61)).timestamp(),
        )
        writer.close()

    records = list(iter_pcap_records(capture))
    sequence = aggregate_traffic(records)

    assert len(records) == 2
    assert records[0].syn_packets == 1
    assert records[1].psh_packets == 1
    assert records[1].mean_payload_bytes == 5
    assert len(sequence.states) == 2


def test_pcapng_reader_uses_the_same_streaming_contract(tmp_path: Path) -> None:
    capture = tmp_path / "traffic.pcapng"
    with capture.open("wb") as handle:
        writer = dpkt.pcapng.Writer(handle)
        writer.writepkt(_ethernet_tcp(22, dpkt.tcp.TH_SYN, 100), ts=START.timestamp())
        writer.writepkt(
            _ethernet_tcp(22, dpkt.tcp.TH_ACK, 101),
            ts=(START + timedelta(seconds=61)).timestamp(),
        )
        writer.close()

    records = list(iter_pcap_records(capture))

    assert len(records) == 2
    assert records[0].dst_port == 22


def test_pcap_reader_rejects_unknown_capture(tmp_path: Path) -> None:
    source = tmp_path / "bad.pcap"
    source.write_bytes(b"not a capture")

    with pytest.raises(CaptureError, match="unsupported or corrupt"):
        list(iter_pcap_records(source))


def test_state_attributions_trace_back_to_specific_flows() -> None:
    small = packet_record(0, 80)
    large = TrafficRecord(
        **{
            **small.__dict__,
            "timestamp": START + timedelta(seconds=1),
            "dst_port": 443,
            "bytes": 100_000,
            "mean_payload_bytes": 1400,
            "payload_p95_bytes": 1400,
        }
    )

    flagged = rank_flagged_flows(
        [small, large], {"bytes_total": 0.7, "mean_payload_bytes": 0.3}
    )

    assert flagged[0].dst_port == 443
    assert flagged[0].suspicion_score == 1.0
    assert "high bytes_total" in flagged[0].reasons


def _ethernet_tcp(destination_port: int, flags: int, sequence: int, payload: bytes = b"") -> bytes:
    tcp = dpkt.tcp.TCP(
        sport=45000,
        dport=destination_port,
        seq=sequence,
        flags=flags,
        win=8192,
        data=payload,
    )
    ip = dpkt.ip.IP(
        src=socket.inet_aton("10.0.0.1"),
        dst=socket.inet_aton("10.0.0.2"),
        p=dpkt.ip.IP_PROTO_TCP,
        ttl=64,
        data=tcp,
    )
    ip.len = len(ip)
    ethernet = dpkt.ethernet.Ethernet(
        src=b"\x00\x01\x02\x03\x04\x05",
        dst=b"\x06\x07\x08\x09\x0a\x0b",
        type=dpkt.ethernet.ETH_TYPE_IP,
        data=ip,
    )
    return bytes(ethernet)
