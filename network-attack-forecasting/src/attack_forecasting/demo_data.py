from __future__ import annotations

import argparse
import csv
from datetime import UTC, datetime, timedelta
from pathlib import Path

import numpy as np

from .features import FEATURE_NAMES

_PHASES: tuple[str | None, ...] = (
    None,
    None,
    None,
    None,
    "Reconnaissance",
    "Reconnaissance",
    "Initial Access",
    "Initial Access",
    "Lateral Movement",
    "Lateral Movement",
    "Command & Control",
    "Command & Control",
    "Exfiltration",
    "Exfiltration",
    None,
    None,
)


def write_synthetic_demo(path: str | Path, windows: int = 96, seed: int = 26153) -> None:
    """Write reproducible synthetic windows for smoke tests, never model claims."""
    if windows < 32:
        raise ValueError("synthetic demo requires at least 32 windows")
    rng = np.random.default_rng(seed)
    destination = Path(path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    start = datetime(2026, 1, 1, tzinfo=UTC)

    with destination.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=["timestamp", *FEATURE_NAMES, "attack_stage"])
        writer.writeheader()
        for step in range(windows):
            stage = _PHASES[step % len(_PHASES)]
            values = _base_window(rng)
            _apply_stage(values, stage)
            row: dict[str, object] = {
                "timestamp": (start + timedelta(minutes=step)).isoformat(),
                "attack_stage": stage or "Benign",
            }
            row.update({name: round(float(values[index]), 6) for index, name in enumerate(FEATURE_NAMES)})
            writer.writerow(row)


def _base_window(rng: np.random.Generator) -> np.ndarray:
    baseline = {
        "flow_count": 50, "unique_src_ips": 8, "unique_dst_ips": 10,
        "unique_dst_ports": 6, "syn_ratio": 0.12, "ack_ratio": 0.65,
        "fin_ratio": 0.08, "rst_ratio": 0.03, "psh_ratio": 0.2,
        "urg_ratio": 0.001, "bytes_total": 40000, "packets_total": 500,
        "mean_flow_duration_ms": 180, "mean_iat_ms": 45,
        "iat_variance_ms2": 120, "max_iat_ms": 250,
        "bidirectional_ratio": 0.7, "ttl_variance": 8,
        "mean_tcp_window": 32000, "fragment_ratio": 0.01,
        "mean_payload_bytes": 600, "payload_std_bytes": 180,
        "payload_p95_bytes": 920, "retransmission_rate": 0.015,
        "scan_score": 0.05, "sequential_scan_score": 0.03,
        "random_scan_score": 0.02,
    }
    center = np.array([baseline[name] for name in FEATURE_NAMES], dtype=np.float64)
    noise = rng.normal(0.0, 0.03, len(FEATURE_NAMES))
    return np.maximum(center * (1.0 + noise), 0.0)


def _apply_stage(values: np.ndarray, stage: str | None) -> None:
    index = {name: position for position, name in enumerate(FEATURE_NAMES)}
    if stage == "Reconnaissance":
        values[index["unique_dst_ports"]] *= 8
        values[index["syn_ratio"]] = 0.82
        values[index["scan_score"]] = 0.94
        values[index["sequential_scan_score"]] = 0.9
        values[index["random_scan_score"]] = 0.65
    elif stage == "Initial Access":
        values[index["rst_ratio"]] = 0.35
        values[index["retransmission_rate"]] = 0.22
        values[index["scan_score"]] = 0.55
    elif stage == "Lateral Movement":
        values[index["unique_src_ips"]] *= 4
        values[index["unique_dst_ips"]] *= 5
        values[index["bidirectional_ratio"]] = 1.8
    elif stage == "Command & Control":
        values[index["mean_iat_ms"]] = 8
        values[index["bidirectional_ratio"]] = 2.2
        values[index["mean_payload_bytes"]] *= 1.8
    elif stage == "Exfiltration":
        values[index["bytes_total"]] *= 12
        values[index["packets_total"]] *= 5
        values[index["mean_payload_bytes"]] *= 4


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate explicitly synthetic demo state windows")
    parser.add_argument("output", type=Path)
    parser.add_argument("--windows", type=int, default=96)
    parser.add_argument("--seed", type=int, default=26153)
    args = parser.parse_args()
    write_synthetic_demo(args.output, windows=args.windows, seed=args.seed)
    print(f"wrote {args.windows} synthetic windows to {args.output}")


if __name__ == "__main__":
    main()
