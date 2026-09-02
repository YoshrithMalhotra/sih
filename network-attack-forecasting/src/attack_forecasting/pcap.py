from __future__ import annotations

import socket
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path

import dpkt

from .telemetry import TrafficRecord


class CaptureError(ValueError):
    """Raised when a capture cannot be safely decoded."""


_SUPPORTED_LINK_TYPES = {
    dpkt.pcap.DLT_EN10MB,
    dpkt.pcap.DLT_LINUX_SLL,
    dpkt.pcap.DLT_LINUX_SLL2,
    dpkt.pcap.DLT_RAW,
}


def iter_pcap_records(
    path: str | Path,
    *,
    max_file_bytes: int = 2 * 1024**3,
    max_packets: int = 10_000_000,
    max_tracked_tcp_flows: int = 1_000_000,
    skip_malformed: bool = False,
) -> Iterator[TrafficRecord]:
    """Stream IPv4/IPv6 observations from libpcap or pcapng without network access."""
    source = Path(path)
    size = source.stat().st_size
    if size > max_file_bytes:
        raise CaptureError(f"capture is {size} bytes; safety limit is {max_file_bytes}")
    highest_tcp_end: dict[tuple[str, str, int, int], int] = {}

    with source.open("rb") as handle:
        try:
            reader = dpkt.pcap.UniversalReader(handle)
        except (ValueError, dpkt.Error) as exc:
            raise CaptureError(f"unsupported or corrupt capture: {exc}") from exc
        link_type = reader.datalink()
        if link_type not in _SUPPORTED_LINK_TYPES:
            raise CaptureError(f"unsupported capture link type {link_type}")

        for packet_number, (timestamp, buffer) in enumerate(reader, start=1):
            if packet_number > max_packets:
                raise CaptureError(f"capture exceeded the {max_packets}-packet safety limit")
            try:
                network = _decode_network_packet(buffer, link_type)
                if network is None:
                    continue
                record = _traffic_record(timestamp, len(buffer), network, highest_tcp_end)
                if len(highest_tcp_end) > max_tracked_tcp_flows:
                    raise CaptureError(
                        f"capture exceeded the {max_tracked_tcp_flows}-flow tracking safety limit"
                    )
                yield record
            except (OSError, ValueError, IndexError, dpkt.Error) as exc:
                if skip_malformed:
                    continue
                raise CaptureError(f"malformed packet {packet_number}: {exc}") from exc


def _decode_network_packet(buffer: bytes, link_type: int) -> dpkt.ip.IP | dpkt.ip6.IP6 | None:
    if link_type == dpkt.pcap.DLT_EN10MB:
        payload = dpkt.ethernet.Ethernet(buffer).data
    elif link_type == dpkt.pcap.DLT_LINUX_SLL:
        payload = dpkt.sll.SLL(buffer).data
    elif link_type == dpkt.pcap.DLT_LINUX_SLL2:
        payload = dpkt.sll2.SLL2(buffer).data
    else:
        version = buffer[0] >> 4
        payload = dpkt.ip.IP(buffer) if version == 4 else dpkt.ip6.IP6(buffer) if version == 6 else None
    return payload if isinstance(payload, (dpkt.ip.IP, dpkt.ip6.IP6)) else None


def _traffic_record(
    timestamp: float,
    captured_bytes: int,
    network: dpkt.ip.IP | dpkt.ip6.IP6,
    highest_tcp_end: dict[tuple[str, str, int, int], int],
) -> TrafficRecord:
    ipv6 = isinstance(network, dpkt.ip6.IP6)
    family = socket.AF_INET6 if ipv6 else socket.AF_INET
    source = socket.inet_ntop(family, network.src)
    destination = socket.inet_ntop(family, network.dst)
    ttl = float(network.hlim if ipv6 else network.ttl)
    fragmented = _is_fragmented(network)
    transport = network.data
    protocol = _protocol_name(getattr(network, "p", getattr(network, "nxt", -1)))
    source_port = destination_port = 0
    tcp_packets = syn = ack = fin = rst = psh = urg = retransmissions = 0
    tcp_window = 0.0
    payload_size = len(transport) if isinstance(transport, bytes) else 0

    if isinstance(transport, dpkt.tcp.TCP):
        protocol = "TCP"
        source_port, destination_port = transport.sport, transport.dport
        tcp_packets = 1
        syn = int(bool(transport.flags & dpkt.tcp.TH_SYN))
        ack = int(bool(transport.flags & dpkt.tcp.TH_ACK))
        fin = int(bool(transport.flags & dpkt.tcp.TH_FIN))
        rst = int(bool(transport.flags & dpkt.tcp.TH_RST))
        psh = int(bool(transport.flags & dpkt.tcp.TH_PUSH))
        urg = int(bool(transport.flags & dpkt.tcp.TH_URG))
        tcp_window = float(transport.win)
        payload_size = len(transport.data)
        sequence_span = payload_size + syn + fin
        flow = source, destination, source_port, destination_port
        previous_end = highest_tcp_end.get(flow)
        retransmissions = int(sequence_span > 0 and previous_end is not None and transport.seq < previous_end)
        if sequence_span > 0:
            highest_tcp_end[flow] = max(previous_end or 0, transport.seq + sequence_span)
    elif isinstance(transport, dpkt.udp.UDP):
        protocol = "UDP"
        source_port, destination_port = transport.sport, transport.dport
        payload_size = len(transport.data)
    elif isinstance(transport, (dpkt.icmp.ICMP, dpkt.icmp6.ICMP6)):
        payload_size = len(bytes(transport))

    return TrafficRecord(
        timestamp=datetime.fromtimestamp(float(timestamp), tz=UTC),
        src_ip=source,
        dst_ip=destination,
        src_port=source_port,
        dst_port=destination_port,
        protocol=protocol,
        bytes=captured_bytes,
        packets=1,
        tcp_packets=tcp_packets,
        syn_packets=syn,
        ack_packets=ack,
        fin_packets=fin,
        rst_packets=rst,
        psh_packets=psh,
        urg_packets=urg,
        ttl_mean=ttl,
        mean_tcp_window=tcp_window,
        fragmented_packets=int(fragmented),
        mean_payload_bytes=float(payload_size),
        payload_p95_bytes=float(payload_size),
        retransmissions=retransmissions,
        observation="packet",
    )


def _is_fragmented(network: dpkt.ip.IP | dpkt.ip6.IP6) -> bool:
    if isinstance(network, dpkt.ip.IP):
        return bool(network.mf or network.offset)
    return any(
        isinstance(header, dpkt.ip6.IP6FragmentHeader)
        for header in getattr(network, "all_extension_headers", ())
    )


def _protocol_name(number: int) -> str:
    return {1: "ICMP", 6: "TCP", 17: "UDP", 58: "ICMPV6"}.get(number, f"IP_{number}")
