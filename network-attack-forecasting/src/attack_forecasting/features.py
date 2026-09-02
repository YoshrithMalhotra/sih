from __future__ import annotations

FEATURE_NAMES: tuple[str, ...] = (
    "flow_count",
    "unique_src_ips",
    "unique_dst_ips",
    "unique_dst_ports",
    "syn_ratio",
    "ack_ratio",
    "fin_ratio",
    "rst_ratio",
    "psh_ratio",
    "urg_ratio",
    "bytes_total",
    "packets_total",
    "mean_flow_duration_ms",
    "mean_iat_ms",
    "iat_variance_ms2",
    "max_iat_ms",
    "bidirectional_ratio",
    "ttl_variance",
    "mean_tcp_window",
    "fragment_ratio",
    "mean_payload_bytes",
    "payload_std_bytes",
    "payload_p95_bytes",
    "retransmission_rate",
    "scan_score",
    "sequential_scan_score",
    "random_scan_score",
)

FEATURE_INDEX = {name: index for index, name in enumerate(FEATURE_NAMES)}
