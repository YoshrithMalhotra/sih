#!/usr/bin/env python3
"""Live teaching demo: how packets become one row of numbers.

Builds a small capture (a minute of ordinary browsing, then a minute of someone
scanning ports) and shows it collapsing into two rows. Run it while presenting.

    python scripts/teach_networking.py
"""
from __future__ import annotations

import socket
import sys
from datetime import UTC, datetime
from pathlib import Path

# Work whether or not the package is installed - the editable install relies on a
# .pth file that this machine keeps hiding, which would otherwise break the demo.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

try:
    import dpkt
except ImportError:
    sys.exit("dpkt is missing. Run:  .venv/bin/python -m pip install dpkt")

from attack_forecasting.features import FEATURE_NAMES
from attack_forecasting.pcap import iter_pcap_records
from attack_forecasting.telemetry import _floor_timestamp, _WindowAccumulator, aggregate_traffic

START = datetime(2026, 1, 1, 10, 0, 0, tzinfo=UTC)
CAPTURE = Path("/tmp/teach-networking.pcap")
SYN, ACK, PSH, FIN = dpkt.tcp.TH_SYN, dpkt.tcp.TH_ACK, dpkt.tcp.TH_PUSH, dpkt.tcp.TH_FIN
LAPTOP, SERVER, INTRUDER = "10.0.0.10", "10.0.0.20", "10.0.0.66"

BOLD, DIM, TEAL, RUST, OFF = "\033[1m", "\033[2m", "\033[36m", "\033[31m", "\033[0m"


def rule(title: str = "") -> None:
    print(f"\n{BOLD}{'=' * 68}{OFF}")
    if title:
        print(f"{BOLD}  {title}{OFF}")
        print(f"{BOLD}{'=' * 68}{OFF}")


def packet(src, dst, sport, dport, flags, seq, payload=b""):
    tcp = dpkt.tcp.TCP(sport=sport, dport=dport, seq=seq, flags=flags, win=8192, data=payload)
    ip = dpkt.ip.IP(src=socket.inet_aton(src), dst=socket.inet_aton(dst),
                    p=dpkt.ip.IP_PROTO_TCP, ttl=64, data=tcp)
    ip.len = len(ip)
    frame = dpkt.ethernet.Ethernet(src=b"\x00\x01\x02\x03\x04\x05", dst=b"\x06\x07\x08\x09\x0a\x0b",
                                   type=dpkt.ethernet.ETH_TYPE_IP, data=ip)
    return bytes(frame)


def build_capture() -> list[tuple[float, bytes]]:
    frames = [
        (0.00, packet(LAPTOP, SERVER, 45000, 80, SYN, 100)),
        (0.05, packet(SERVER, LAPTOP, 80, 45000, SYN | ACK, 500)),
        (0.08, packet(LAPTOP, SERVER, 45000, 80, ACK, 101)),
        (0.10, packet(LAPTOP, SERVER, 45000, 80, PSH | ACK, 101, b"GET /index.html HTTP/1.1\r\n\r\n")),
        (0.30, packet(SERVER, LAPTOP, 80, 45000, PSH | ACK, 501, b"HTTP/1.1 200 OK\r\n\r\nhello")),
        (0.50, packet(LAPTOP, SERVER, 45000, 80, FIN | ACK, 130)),
        (0.55, packet(SERVER, LAPTOP, 80, 45000, FIN | ACK, 530)),
    ]
    for step, port in enumerate(range(20, 30)):
        frames.append((60.0 + step * 0.2, packet(INTRUDER, SERVER, 45001, port, SYN, 900 + step)))
    with CAPTURE.open("wb") as handle:
        writer = dpkt.pcap.Writer(handle)
        for offset, raw in frames:
            writer.writepkt(raw, ts=START.timestamp() + offset)
    return frames


def flag_letters(record) -> str:
    pairs = (("SYN", record.syn_packets), ("ACK", record.ack_packets),
             ("PSH", record.psh_packets), ("FIN", record.fin_packets))
    return "+".join(name for name, count in pairs if count) or "-"


def main() -> None:
    frames = build_capture()
    print(f"\nBuilt {CAPTURE}  -  {len(frames)} packets, two minutes of traffic")

    records = list(iter_pcap_records(CAPTURE))

    rule("STEP 1  -  every packet says who, where, and what kind")
    print(f"\n  {'time':<13}{'from':<13}{'to':<13}{'door':>6}{'saying':>12}{'bytes':>7}")
    print(f"  {'-' * 64}")
    for record in records:
        colour = RUST if record.src_ip == INTRUDER else TEAL
        print(f"  {colour}{record.timestamp.strftime('%H:%M:%S.%f')[:-3]:<13}"
              f"{record.src_ip:<13}{record.dst_ip:<13}{record.dst_port:>6}"
              f"{flag_letters(record):>12}{record.bytes:>7}{OFF}")
    print(f"\n  {TEAL}teal{OFF} = the laptop browsing     {RUST}rust{OFF} = someone knocking on every door")

    rule("STEP 2  -  packets group into conversations")
    conversations: dict[tuple, int] = {}
    for record in records:
        conversations[record.flow_key] = conversations.get(record.flow_key, 0) + 1
    print()
    for (src, dst, sport, dport, _proto), count in conversations.items():
        reverse = (dst, src, dport, sport, "TCP")
        both = "both directions" if reverse in conversations else "no reply at all"
        colour = RUST if src == INTRUDER else TEAL
        print(f"  {colour}{src}:{sport:<6} -> {dst}:{dport:<6}"
              f"{count:>4} packets   {both}{OFF}")
    print(f"\n  {len(conversations)} conversations from {len(records)} packets.")

    rule("STEP 3  -  each minute gets its own bucket")
    buckets: dict[datetime, int] = {}
    for record in records:
        start = _floor_timestamp(record.timestamp, 60)
        buckets[start] = buckets.get(start, 0) + 1
    print()
    for start, count in sorted(buckets.items()):
        print(f"  bucket {start:%H:%M:%S}   {'#' * count}  {count} packets")

    rule("STEP 4  -  a bucket keeps counters, never the packets")
    first = min(buckets)
    accumulator = _WindowAccumulator(first)
    print(f"\n  {'after packet':<14}{'talks':>7}{'SYN':>6}{'ACK':>6}{'FIN':>6}{'doors':>7}{'bytes':>8}")
    print(f"  {'-' * 54}")
    for number, record in enumerate(records, 1):
        if _floor_timestamp(record.timestamp, 60) != first:
            break
        accumulator.add(record)
        counts = accumulator.flag_counts
        print(f"  {number:<14}{len(accumulator.flows):>7}{counts['syn']:>6}{counts['ack']:>6}"
              f"{counts['fin']:>6}{len(accumulator.dst_ports):>7}{accumulator.bytes_total:>8}")
    print("\n  Seven packets in, six numbers out. The packets are gone.")

    rule("STEP 5  -  two minutes, two rows, side by side")
    sequence = aggregate_traffic(records, window_seconds=60)
    browsing, scanning = sequence.states[0], sequence.states[1]
    watch = [
        ("flow_count", "separate conversations"),
        ("unique_dst_ports", "different doors tried"),
        ("syn_ratio", "share that are knocks"),
        ("ack_ratio", "share that are answers"),
        ("fin_ratio", "share that are goodbyes"),
        ("bidirectional_ratio", "share that got a reply"),
        ("mean_payload_bytes", "average letter size"),
        ("sequential_scan_score", "doors tried in order"),
    ]
    print(f"\n  {'':<26}{'10:00 browsing':>16}{'10:01 scanning':>16}")
    print(f"  {'-' * 58}")
    for name, plain in watch:
        index = FEATURE_NAMES.index(name)
        print(f"  {plain:<26}{TEAL}{browsing.values[index]:>16.3f}{OFF}"
              f"{RUST}{scanning.values[index]:>16.3f}{OFF}")
    print(f"\n  Same shape of row every minute: {len(browsing.values)} numbers, forever.")
    print(f"  That regularity is the whole point.\n")


if __name__ == "__main__":
    main()
