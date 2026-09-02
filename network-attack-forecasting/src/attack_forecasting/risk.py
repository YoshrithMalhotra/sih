from __future__ import annotations

from dataclasses import dataclass
from math import exp

import numpy as np
from numpy.typing import NDArray

from .features import FEATURE_INDEX, FEATURE_NAMES

STAGE_PROFILES: dict[str, dict[str, float]] = {
    "Reconnaissance": {
        "unique_dst_ports": 0.8,
        "syn_ratio": 0.5,
        "scan_score": 1.0,
        "sequential_scan_score": 0.6,
        "random_scan_score": 0.4,
    },
    "Initial Access": {
        "unique_dst_ips": 0.3,
        "rst_ratio": 0.3,
        "retransmission_rate": 0.5,
        "scan_score": 0.4,
    },
    "Lateral Movement": {
        "unique_src_ips": 0.4,
        "unique_dst_ips": 0.8,
        "unique_dst_ports": 0.4,
        "bidirectional_ratio": 0.5,
    },
    "Command & Control": {
        "mean_iat_ms": -0.3,
        "bidirectional_ratio": 0.8,
        "mean_payload_bytes": 0.4,
    },
    "Exfiltration": {
        "bytes_total": 1.0,
        "packets_total": 0.5,
        "mean_payload_bytes": 0.7,
        "payload_p95_bytes": 0.5,
    },
}


@dataclass(frozen=True)
class RiskReadout:
    infiltration_probability: float
    predicted_stage: str
    driving_features: tuple[str, ...]


def _sigmoid(value: float) -> float:
    if value >= 0:
        return 1.0 / (1.0 + exp(-value))
    exp_value = exp(value)
    return exp_value / (1.0 + exp_value)


def read_risk(
    values: NDArray[np.float64],
    training_mean: NDArray[np.float64],
    training_scale: NDArray[np.float64],
) -> RiskReadout:
    z_scores = np.clip((values - training_mean) / training_scale, -8.0, 8.0)
    stage_scores: dict[str, float] = {}
    contributions: dict[str, dict[str, float]] = {}

    for stage, profile in STAGE_PROFILES.items():
        weighted = {
            name: weight * float(z_scores[FEATURE_INDEX[name]])
            for name, weight in profile.items()
        }
        normalizer = sum(abs(weight) for weight in profile.values())
        stage_scores[stage] = sum(weighted.values()) / normalizer
        contributions[stage] = weighted

    predicted_stage = max(stage_scores, key=stage_scores.__getitem__)
    ordered = sorted(
        contributions[predicted_stage],
        key=lambda name: abs(contributions[predicted_stage][name]),
        reverse=True,
    )
    probability = _sigmoid(stage_scores[predicted_stage] - 1.0)
    valid_features = tuple(name for name in ordered if name in FEATURE_NAMES)
    return RiskReadout(probability, predicted_stage, valid_features[:3])
