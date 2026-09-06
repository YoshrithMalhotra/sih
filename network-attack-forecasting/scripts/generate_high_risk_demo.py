"""Generate a synthetic high-risk flow dataset for the AEGIS console.

Writes a canonical flow CSV that drives the world model well past its alert
threshold. Upload it with "Analyse traffic" to demonstrate the high-risk path
end to end.

Worth knowing before you use it: the bundled "Held-out attack" replay already
peaks higher (77.5% against this file's 74.8%) and it is real CSE-CIC-IDS2018
traffic, so it remains the better evidence for a high-risk forecast. What this
file adds is the upload path and raw flows - every bundled replay is aggregated
state windows, so flow investigation and topology sit empty on all of them.
This one populates both.

The traffic is fabricated. It is shaped to match the feature distribution the
model was trained on (CSE-CIC-IDS2018, 2018-03-01) so the forecast is a fair
reading rather than an out-of-distribution artefact, but nothing here is
observed traffic and it is evidence of nothing. Every row carries
dataset_id=synthetic-high-risk-v1 so it cannot be mistaken for a capture.

Scenario: three internal hosts are already compromised and are sweeping and
authenticating across a server segment - many short probe flows spread over a
wide port range, alongside long-lived sessions to SMB/RDP/WinRM.

    python scripts/generate_high_risk_demo.py
    # then upload the CSV with "Analyse traffic" in the console
"""

from __future__ import annotations

import argparse
from datetime import UTC, datetime, timedelta
from pathlib import Path

import numpy as np

from attack_forecasting.telemetry import TrafficRecord, write_telemetry_csv

DATASET_ID = "synthetic-high-risk-v1"
START = datetime(2026, 3, 12, 9, 0, tzinfo=UTC)

# Compromised internal hosts and the server segment they are working through.
BEACHHEAD = ("10.20.4.37", "10.20.4.52", "10.20.4.18")
TARGETS = ("10.20.9.21", "10.20.9.24", "10.20.9.30", "10.20.9.33", "10.20.9.41", "10.20.9.48")
BENIGN_SRC = ("10.20.4.12", "10.20.4.15", "10.20.4.22", "10.20.4.29")
BENIGN_DST = ("10.20.9.21", "10.20.9.24", "10.20.9.30")
SERVICE_PORTS = (445, 3389, 5985, 443, 80, 139, 135)

# Tuned by search against models/cicids2018-march01-candidate: these put the
# aggregated windows next to the reviewed lateral-movement windows in the
# training data, which is where the risk head is most confident. Pushing any
# single feature further lowers the forecast rather than raising it - the model
# is calibrated, so off-distribution input reads as uncertain, not as dangerous.
BULK_FLOWS = (131, 601)     # (benign floor, additional flows at full intensity)
PROBE_FLOWS = (32, 326)
FLAG_RATES = {"ack": 0.257, "fin": 0.002, "rst": 0.096, "psh": 1.038, "urg": 0.360}


def _r(rng: np.random.Generator, low: float, high: float, digits: int = 2) -> float:
    """Fabricated statistics carry no precision worth 15 significant figures,
    and full float repr triples the size of the CSV."""
    return round(float(rng.uniform(low, high)), digits)


def _session_flows(rng: np.random.Generator, start: datetime, intensity: float) -> list[TrafficRecord]:
    """Long-lived sessions: most of the packet volume, very few TCP flags."""
    records = []
    for _ in range(int(BULK_FLOWS[0] + BULK_FLOWS[1] * intensity)):
        packets = int(rng.integers(8, 34))
        hostile = rng.random() < intensity
        records.append(TrafficRecord(
            timestamp=start + timedelta(seconds=int(rng.integers(0, 60))),
            src_ip=str(rng.choice(BEACHHEAD if hostile else BENIGN_SRC)),
            dst_ip=str(rng.choice(TARGETS if hostile else BENIGN_DST)),
            src_port=int(rng.integers(1025, 65000)),
            dst_port=int(rng.choice(SERVICE_PORTS)),
            protocol="TCP",
            bytes=int(packets * rng.uniform(220, 620)),
            packets=packets,
            tcp_packets=packets,
            duration_ms=_r(rng, 2000, 42000),
            syn_packets=0,
            ack_packets=min(packets, int(rng.poisson(FLAG_RATES["ack"]))),
            fin_packets=min(packets, int(rng.poisson(FLAG_RATES["fin"]))),
            rst_packets=min(packets, int(rng.poisson(FLAG_RATES["rst"]))),
            psh_packets=min(packets, int(rng.poisson(FLAG_RATES["psh"]))),
            urg_packets=min(packets, int(rng.poisson(FLAG_RATES["urg"]))),
            mean_iat_ms=_r(rng, 400, 2600),
            iat_variance_ms2=_r(rng, 2e6, 7e7, 1),
            max_iat_ms=_r(rng, 4000, 80000),
            # The CICIDS flow export carries no TTL or retransmission signal, so
            # leaving these empty keeps the packet-level features honest.
            ttl_mean=0.0, ttl_variance=0.0, fragmented_packets=0, retransmissions=0,
            mean_tcp_window=_r(rng, 9000, 20000),
            mean_payload_bytes=_r(rng, 120, 470),
            payload_std_bytes=_r(rng, 300, 660),
            payload_p95_bytes=_r(rng, 700, 1250),
            attack_stage="Lateral Movement" if intensity > 0.5 and hostile else None,
            attack_family="synthetic-lateral-movement" if intensity > 0.5 and hostile else None,
            dataset_id=DATASET_ID,
        ))
    return records


def _probe_flows(rng: np.random.Generator, start: datetime, intensity: float) -> list[TrafficRecord]:
    """Short SYN-bearing probes across a wide port range - the scan signal."""
    records = []
    for _ in range(int(PROBE_FLOWS[0] + PROBE_FLOWS[1] * intensity)):
        packets = int(rng.integers(2, 5))
        hostile = intensity > 0.2
        records.append(TrafficRecord(
            timestamp=start + timedelta(seconds=int(rng.integers(0, 60))),
            src_ip=str(rng.choice(BEACHHEAD if hostile else BENIGN_SRC)),
            dst_ip=str(rng.choice(TARGETS)),
            src_port=int(rng.integers(1025, 65000)),
            dst_port=int(rng.integers(1, 9200)),
            protocol="TCP",
            bytes=int(rng.integers(80, 400)),
            packets=packets,
            tcp_packets=packets,
            duration_ms=_r(rng, 500, 9000),
            syn_packets=1, ack_packets=1, fin_packets=0, rst_packets=1, psh_packets=1,
            urg_packets=1 if rng.random() < 0.3 else 0,
            mean_iat_ms=_r(rng, 300, 1800),
            iat_variance_ms2=_r(rng, 1e6, 2e7, 1),
            max_iat_ms=_r(rng, 2000, 40000),
            ttl_mean=0.0, ttl_variance=0.0, fragmented_packets=0, retransmissions=0,
            mean_tcp_window=_r(rng, 8000, 18000),
            mean_payload_bytes=_r(rng, 60, 300),
            payload_std_bytes=_r(rng, 200, 520),
            payload_p95_bytes=_r(rng, 500, 1100),
            attack_stage="Lateral Movement" if intensity > 0.5 else None,
            attack_family="synthetic-lateral-movement" if intensity > 0.5 else None,
            dataset_id=DATASET_ID,
        ))
    return records


def build_records(windows: int, seed: int) -> list[TrafficRecord]:
    """Quiet baseline, a visible ramp, then a sustained intrusion.

    The forecast only reads the final context_steps windows, so the intrusion
    has to still be running at the end of the file. The quiet head and the ramp
    are what make the observed-traffic chart tell the story.
    """
    if windows < 24:
        raise ValueError("need at least 24 windows for a quiet head, a ramp, and a full context")
    rng = np.random.default_rng(seed)
    ramp_start, ramp_end = windows - 24, windows - 14
    records: list[TrafficRecord] = []
    for window in range(windows):
        if window < ramp_start:
            intensity = 0.05
        elif window < ramp_end:
            intensity = 0.05 + 0.85 * (window - ramp_start) / (ramp_end - ramp_start)
        else:
            intensity = 0.92
        start = START + timedelta(minutes=window)
        records += _session_flows(rng, start, intensity)
        records += _probe_flows(rng, start, intensity)
    records.sort(key=lambda record: record.timestamp)
    return records


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("output", nargs="?", type=Path,
                        default=Path("data/synthetic/high-risk-lateral-movement.flows.csv"))
    parser.add_argument("--windows", type=int, default=48)
    parser.add_argument("--seed", type=int, default=3)
    args = parser.parse_args()
    records = build_records(args.windows, args.seed)
    write_telemetry_csv(records, args.output)
    print(f"wrote {len(records)} synthetic flow records across {args.windows} windows to {args.output}")


if __name__ == "__main__":
    main()
