"""Generate one synthetic 24-hour day of canonical state windows.

Writes 1440 one-minute windows - a full day - that you can upload with
"Analyse traffic" and then play, scrub, and read the monitor log against. The
bundled replays are only a few hours of a single morning; this gives the replay
controls a whole day to move through, with a night trough, a working-day ramp,
and a staged intrusion spread across it.

    python scripts/generate_day_dataset.py
    # then upload the CSV with "Analyse traffic" in the console

WHAT THIS IS NOT
----------------
The traffic is fabricated. It is evidence of nothing: not of model accuracy, not
of detection rates, not of generalisation. It exists so the interface and the
inference path have a day-shaped input to work on.

WHY IT IS SHAPED THE WAY IT IS
------------------------------
The values are drawn around the distribution of the real CSE-CIC-IDS2018 day the
bundled candidate was trained on (2018-03-01), so the forecast is a fair reading
of in-distribution input rather than an artefact of feeding the model something
it has never seen. Two consequences are worth knowing:

* Four features - bidirectional_ratio, ttl_variance, fragment_ratio, and
  retransmission_rate - are held at exactly zero. The CIC adapter never
  populated them, so the trained scaler has mean 0 and scale 1.0 for each of
  them. A "realistic-looking" 0.7 there is not realism, it is a raw z-score of
  +0.7 on an axis the model has only ever seen at zero. Same reason
  unique_src_ips and unique_dst_ips stay in the 0/1 pattern the adapter emits.

* The attack windows are shaped toward the reviewed lateral-movement windows of
  that day, because that is the only attack behaviour the candidate weights have
  ever been shown.

That second point also sets expectations for the ATT&CK panel: the ground-truth
`attack_stage` column here walks through all five phases, but the candidate was
trained on a day labelled only Benign and Lateral Movement, so its predicted
stage will usually read Lateral Movement or Benign no matter which phase is
running. That gap is a property of the candidate weights, not of this file - and
seeing the reviewed label disagree with the prediction in the monitor log is a
more honest demonstration than hiding it.

WHAT THE BUNDLED CANDIDATE ACTUALLY DOES WITH IT
------------------------------------------------
Measured against models/cicids2018-march01-candidate, whose calibrated alert
line sits at 63.7%. Mean one-step risk over each episode:

    Reconnaissance      0.620   crosses the alert line
    Lateral Movement    0.554   crosses the alert line
    Exfiltration        0.508
    Initial Access      0.496
    Command & Control   0.442
    Benign            0.318

29 of 1428 scorable windows cross the line, including one benign window - the
model has a non-zero false-positive rate and this file does not hide it.

Only the two phases the model has evidence for reliably fire. Reconnaissance
carries because scan_score and the port spread are the axes the training day
varied most; the flat middle phases read as elevated-but-benign. Shaping
Command & Control or Exfiltration until they trip the alert would mean shaping
them to look like lateral movement, which would be fabricating a detection
rather than generating traffic, so they are left as what they are.
"""

from __future__ import annotations

import argparse
import csv
from datetime import UTC, datetime, timedelta
from pathlib import Path

import numpy as np

from attack_forecasting.features import FEATURE_NAMES

DATASET_ID = "synthetic-day-v1"
WINDOW_SECONDS = 60
WINDOWS_PER_DAY = 24 * 60

# Features the training day never varied. The scaler has mean 0 and scale 1.0
# for each, so anything but zero here is an out-of-distribution spike rather
# than added realism.
PINNED_ZERO = ("bidirectional_ratio", "ttl_variance", "fragment_ratio", "retransmission_rate")

# The CIC adapter emits presence flags rather than host counts, so these sit at
# 0 or 1 and nothing else.
PRESENCE = ("unique_src_ips", "unique_dst_ips")

# Benign centre of the real training day, per feature.
BENIGN = {
    "flow_count": 360.0,
    "unique_dst_ports": 66.0,
    "syn_ratio": 0.0058,
    "ack_ratio": 0.0203,
    "fin_ratio": 0.00056,
    "rst_ratio": 0.0174,
    "psh_ratio": 0.0328,
    "urg_ratio": 0.0047,
    "bytes_total": 7.0e5,
    "packets_total": 4558.0,
    "mean_flow_duration_ms": 11910.0,
    "mean_iat_ms": 1279.0,
    "iat_variance_ms2": 4.86e7,
    "max_iat_ms": 59750.0,
    "mean_tcp_window": 13370.0,
    "mean_payload_bytes": 145.0,
    "payload_std_bytes": 292.0,
    "payload_p95_bytes": 666.0,
    "scan_score": 0.483,
    "sequential_scan_score": 0.0355,
    "random_scan_score": 0.447,
}

# How each episode bends the benign centre. Values are multipliers unless the
# key appears in ABSOLUTE, where they replace the benign value outright -
# ratios and scores are bounded quantities and multiplying them is meaningless.
ABSOLUTE = {
    "syn_ratio", "ack_ratio", "fin_ratio", "rst_ratio", "psh_ratio", "urg_ratio",
    "scan_score", "sequential_scan_score", "random_scan_score",
}

PROFILES: dict[str, dict[str, float]] = {
    "benign": {},
    # A scheduled backup: heavy volume, narrow port spread, nothing else moving.
    # Present so volume alone is visibly not what drives the forecast.
    "backup": {
        "bytes_total": 9.0,
        "packets_total": 3.2,
        "mean_payload_bytes": 4.1,
        "payload_p95_bytes": 2.2,
        "unique_dst_ports": 0.25,
        "mean_flow_duration_ms": 2.4,
        "scan_score": 0.16,
        "random_scan_score": 0.11,
    },
    "Reconnaissance": {
        "unique_dst_ports": 3.6,
        "flow_count": 1.9,
        "scan_score": 0.95,
        "random_scan_score": 0.90,
        "sequential_scan_score": 0.34,
        "syn_ratio": 0.0121,
        "rst_ratio": 0.0298,
        "mean_flow_duration_ms": 0.42,
        "mean_payload_bytes": 0.55,
    },
    "Initial Access": {
        "flow_count": 1.25,
        "unique_dst_ports": 0.7,
        "rst_ratio": 0.0345,
        "psh_ratio": 0.0511,
        "ack_ratio": 0.0262,
        "scan_score": 0.58,
        "random_scan_score": 0.52,
        "mean_payload_bytes": 1.6,
        "payload_std_bytes": 1.5,
    },
    # Shaped toward the reviewed lateral-movement windows of the training day,
    # which is the one attack behaviour the candidate weights have seen.
    "Lateral Movement": {
        "flow_count": 2.29,
        "unique_dst_ports": 2.9,
        "packets_total": 1.6,
        "bytes_total": 2.8,
        "psh_ratio": 0.0626,
        "ack_ratio": 0.0271,
        "rst_ratio": 0.0243,
        "syn_ratio": 0.0093,
        "urg_ratio": 0.0072,
        "scan_score": 0.788,
        "random_scan_score": 0.739,
        "sequential_scan_score": 0.0493,
        "mean_payload_bytes": 1.46,
        "payload_std_bytes": 1.41,
        "payload_p95_bytes": 1.29,
        "mean_tcp_window": 1.18,
        "max_iat_ms": 1.19,
        "mean_iat_ms": 1.17,
    },
    # Beaconing: little traffic, but metronomic. The signature is in the timing
    # spread collapsing, not in volume.
    "Command & Control": {
        "flow_count": 0.55,
        "unique_dst_ports": 0.18,
        "bytes_total": 0.32,
        "packets_total": 0.45,
        "mean_iat_ms": 0.22,
        "iat_variance_ms2": 0.04,
        "max_iat_ms": 0.28,
        "mean_flow_duration_ms": 1.9,
        "mean_payload_bytes": 0.7,
        "payload_std_bytes": 0.35,
        "psh_ratio": 0.0454,
        "scan_score": 0.29,
        "random_scan_score": 0.24,
    },
    "Exfiltration": {
        "bytes_total": 14.0,
        "packets_total": 4.2,
        "mean_payload_bytes": 5.2,
        "payload_std_bytes": 3.1,
        "payload_p95_bytes": 3.4,
        "unique_dst_ports": 0.3,
        "flow_count": 0.8,
        "mean_flow_duration_ms": 3.1,
        "psh_ratio": 0.0712,
        "ack_ratio": 0.0301,
        "scan_score": 0.21,
        "random_scan_score": 0.17,
    },
}

# The day's script, as (start, end, profile) in minutes past midnight. Ends are
# exclusive. Gaps are ordinary business traffic, and the dwell between episodes
# is deliberate: an intrusion that runs its phases back to back is a slideshow,
# not something a forecast horizon has to reach across.
TIMELINE: tuple[tuple[str, str, str], ...] = (
    ("02:10", "02:38", "backup"),
    ("09:14", "09:48", "Reconnaissance"),
    ("10:22", "10:37", "Initial Access"),
    ("11:40", "12:34", "Lateral Movement"),
    ("13:20", "14:50", "Command & Control"),
    ("15:32", "16:04", "Exfiltration"),
    ("21:05", "21:19", "backup"),
)


def _minutes(clock: str) -> int:
    hours, minutes = clock.split(":")
    return int(hours) * 60 + int(minutes)


def _schedule() -> list[str]:
    """One profile name per window of the day."""
    day = ["benign"] * WINDOWS_PER_DAY
    for start, end, profile in TIMELINE:
        for minute in range(_minutes(start), _minutes(end)):
            day[minute] = profile
    return day


def _diurnal(minute: int) -> float:
    """Working-day shape: a night trough, a morning ramp, an evening decay.

    Without this the whole file is one flat noise band and scrubbing across it
    shows nothing, because every window looks like every other window.
    """
    hour = minute / 60.0
    # Two cosine humps - the working day and a smaller evening tail - on a night
    # floor, so the curve rises and falls smoothly instead of stepping.
    working = np.exp(-(((hour - 13.0) / 4.4) ** 2))
    evening = 0.35 * np.exp(-(((hour - 20.0) / 2.1) ** 2))
    return 0.34 + 1.25 * working + evening


def _ramp(position: float) -> float:
    """Episodes fade in and out rather than switching on for one window.

    A step change is trivially separable and makes the forecast look sharper
    than it is; real activity arrives over a few windows.
    """
    edge = 0.18
    if position < edge:
        return position / edge
    if position > 1.0 - edge:
        return (1.0 - position) / edge
    return 1.0


def build_day(
    start: datetime,
    seed: int = 26153,
) -> list[dict[str, object]]:
    rng = np.random.default_rng(seed)
    schedule = _schedule()
    rows: list[dict[str, object]] = []

    # Where each episode begins and ends, so intensity can be ramped by how far
    # through its own episode a window sits.
    spans: dict[int, tuple[int, int]] = {}
    for start_clock, end_clock, _ in TIMELINE:
        first, last = _minutes(start_clock), _minutes(end_clock)
        for minute in range(first, last):
            spans[minute] = (first, last)

    for minute in range(WINDOWS_PER_DAY):
        profile_name = schedule[minute]
        profile = PROFILES[profile_name]
        first, last = spans.get(minute, (minute, minute + 1))
        intensity = _ramp((minute - first) / max(last - first, 1)) if profile else 0.0
        daylight = _diurnal(minute)

        values: dict[str, float] = {}
        for feature, centre in BENIGN.items():
            # Ratios and scores are bounded, so an episode replaces them; counts
            # and volumes scale, and only those carry the diurnal shape.
            if feature in ABSOLUTE:
                target = profile.get(feature, centre)
                base = centre + (target - centre) * intensity
                noisy = base * (1.0 + rng.normal(0.0, 0.09))
                values[feature] = float(np.clip(noisy, 0.0, 1.0))
                continue
            multiplier = 1.0 + (profile.get(feature, 1.0) - 1.0) * intensity
            shaped = centre * daylight * multiplier
            # Traffic volumes are right-skewed, so the noise is multiplicative
            # and log-normal rather than a symmetric band around the mean.
            values[feature] = float(max(shaped * rng.lognormal(0.0, 0.16), 0.0))

        row: dict[str, object] = {
            "timestamp": (start + timedelta(minutes=minute)).isoformat(),
            "attack_stage": profile_name if profile_name in PROFILES and profile_name not in {"benign", "backup"} else "Benign",
        }
        for feature in FEATURE_NAMES:
            if feature in PINNED_ZERO:
                row[feature] = 0.0
            elif feature in PRESENCE:
                # Matches the adapter's own pattern: present in almost every
                # window, absent in the quietest ones.
                row[feature] = float(int(rng.random() < 0.72 or values["flow_count"] > 120))
            else:
                row[feature] = round(values[feature], 6)
        rows.append(row)
    return rows


def write_day(path: str | Path, *, start: datetime, seed: int = 26153) -> int:
    rows = build_day(start, seed)
    destination = Path(path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    with destination.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=["timestamp", *FEATURE_NAMES, "attack_stage"])
        writer.writeheader()
        writer.writerows(rows)
    return len(rows)


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Generate one explicitly synthetic 24-hour day of state windows",
    )
    parser.add_argument(
        "output",
        nargs="?",
        type=Path,
        default=Path("synthetic-day.csv"),
        help="where to write the CSV (default: ./synthetic-day.csv)",
    )
    parser.add_argument("--seed", type=int, default=26153)
    parser.add_argument(
        "--date",
        default="2026-04-14",
        help="calendar date for the day, ISO format (default: 2026-04-14)",
    )
    args = parser.parse_args()
    start = datetime.fromisoformat(args.date).replace(tzinfo=UTC)
    written = write_day(args.output, start=start, seed=args.seed)
    print(f"wrote {written} synthetic one-minute windows ({written / 60:.0f}h) to {args.output}")
    print("Fabricated traffic. Evidence of nothing - upload it to exercise the replay and log.")

    # Timestamps are stored in UTC, matching the real dataset, but the console
    # renders them in the viewer's own timezone - so print both, or the times
    # below will not be the times on screen.
    local = datetime.now().astimezone().tzinfo
    print(f"\n  {'UTC':<15}{'on screen':<15}episode")
    for start_clock, end_clock, profile in TIMELINE:
        first = start + timedelta(minutes=_minutes(start_clock))
        last = start + timedelta(minutes=_minutes(end_clock))
        shown = f"{first.astimezone(local):%H:%M}-{last.astimezone(local):%H:%M}"
        print(f"  {start_clock + '-' + end_clock:<15}{shown:<15}{profile}")


if __name__ == "__main__":
    main()
