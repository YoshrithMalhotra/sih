from __future__ import annotations

import json
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from functools import lru_cache
from pathlib import Path
from typing import Any

from .analysis_service import AnalysisResult
from .features import FEATURE_NAMES
from .io import load_state_csv
from .neural import NeuralWorldModel
from .state import StateSequence

PROJECT_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_ARTIFACT = PROJECT_ROOT / "models" / "cicids2018-march01-candidate"
DEFAULT_REPLAY = (
    PROJECT_ROOT / "data" / "cse-cic-ids2018" / "Thursday-01-03-2018.windows.csv"
)


@dataclass(frozen=True)
class FeaturePresentation:
    label: str
    group: str
    unit: str
    explanation: str


FEATURE_PRESENTATION: dict[str, FeaturePresentation] = {
    "flow_count": FeaturePresentation("Flow count", "Flow", "flows", "How many connections appeared in the window."),
    "unique_src_ips": FeaturePresentation("Source diversity", "Flow", "hosts", "How many distinct source hosts were active."),
    "unique_dst_ips": FeaturePresentation("Target diversity", "Flow", "hosts", "How many distinct destination hosts were contacted."),
    "unique_dst_ports": FeaturePresentation("Port spread", "Flow", "ports", "How broadly traffic spread across destination ports."),
    "syn_ratio": FeaturePresentation("SYN ratio", "Flow", "%", "A rise can indicate repeated connection attempts or scanning."),
    "ack_ratio": FeaturePresentation("ACK ratio", "Flow", "%", "The share of TCP packets acknowledging established traffic."),
    "fin_ratio": FeaturePresentation("FIN ratio", "Flow", "%", "How often connections were closed normally."),
    "rst_ratio": FeaturePresentation("Reset ratio", "Flow", "%", "Frequent resets can reveal failed probes or unstable sessions."),
    "psh_ratio": FeaturePresentation("Push ratio", "Flow", "%", "How often TCP asked receivers to process data immediately."),
    "urg_ratio": FeaturePresentation("Urgent ratio", "Flow", "%", "Rare urgent flags can be unusual when they rise suddenly."),
    "bytes_total": FeaturePresentation("Traffic volume", "Flow", "bytes", "The total amount of data transferred in the window."),
    "packets_total": FeaturePresentation("Packet volume", "Flow", "packets", "The total number of packets transferred in the window."),
    "mean_flow_duration_ms": FeaturePresentation("Flow duration", "Flow", "ms", "The typical lifetime of a connection."),
    "mean_iat_ms": FeaturePresentation("Packet rhythm", "Flow", "ms", "The typical delay between traffic events."),
    "iat_variance_ms2": FeaturePresentation("Rhythm variation", "Flow", "ms²", "How irregular the gaps between traffic events became."),
    "max_iat_ms": FeaturePresentation("Longest silence", "Flow", "ms", "The longest pause between traffic events."),
    "bidirectional_ratio": FeaturePresentation("Direction balance", "Flow", "ratio", "Whether replies keep pace with outgoing traffic."),
    "ttl_variance": FeaturePresentation("TTL variation", "Packet", "variance", "Route or host diversity visible in packet time-to-live values."),
    "mean_tcp_window": FeaturePresentation("TCP window", "Packet", "bytes", "The typical receive capacity advertised by endpoints."),
    "fragment_ratio": FeaturePresentation("Fragmentation", "Packet", "%", "The share of packets split into IP fragments."),
    "mean_payload_bytes": FeaturePresentation("Payload size", "Packet", "bytes", "The typical amount of content carried by each packet."),
    "payload_std_bytes": FeaturePresentation("Payload variation", "Packet", "bytes", "How much packet payload sizes vary."),
    "payload_p95_bytes": FeaturePresentation("Large payload edge", "Packet", "bytes", "The high end of normal packet payload size."),
    "retransmission_rate": FeaturePresentation("Retransmissions", "Packet", "%", "Repeated packets can indicate loss, evasion, or unstable links."),
    "scan_score": FeaturePresentation("Scan intensity", "Packet", "score", "How strongly traffic resembles broad port discovery."),
    "sequential_scan_score": FeaturePresentation("Sequential scan", "Packet", "score", "How strongly ports were probed in numerical order."),
    "random_scan_score": FeaturePresentation("Random scan", "Packet", "score", "How strongly ports were probed in a scattered pattern."),
}

if tuple(FEATURE_PRESENTATION) != FEATURE_NAMES:
    raise RuntimeError("dashboard feature explanations must match the canonical model schema")


DEMO_SCENARIOS: dict[str, dict[str, Any]] = {
    "lead-in": {
        "label": "Pre-attack lead-in",
        "short_label": "Lead-in",
        "end_index": 59,
        "evidence_tier": "Guided real-traffic replay",
        "claim": "Real CSE-CIC-IDS2018 traffic from the training-era timeline. Use it to explain the product flow, not as held-out evidence.",
    },
    "held-out-attack": {
        "label": "Held-out attack window",
        "short_label": "Attack",
        "end_index": 580,
        "evidence_tier": "Chronologically held-out replay",
        "claim": "Real CSE-CIC-IDS2018 traffic from the later test period during reviewed lateral-movement activity.",
    },
    "held-out-clear": {
        "label": "Held-out clear window",
        "short_label": "Clear",
        "end_index": 650,
        "evidence_tier": "Chronologically held-out replay",
        "claim": "Real CSE-CIC-IDS2018 traffic from the later test period after the reviewed attack interval.",
    },
}


def list_demo_scenarios() -> list[dict[str, object]]:
    return [
        {"id": key, "label": value["label"], "short_label": value["short_label"]}
        for key, value in DEMO_SCENARIOS.items()
    ]


@lru_cache(maxsize=12)
def build_demo_payload(scenario: str = "lead-in", steps: int = 5) -> dict[str, object]:
    if scenario not in DEMO_SCENARIOS:
        raise ValueError(f"unknown replay scenario {scenario!r}")
    if not 1 <= steps <= 20:
        raise ValueError("forecast steps must be between 1 and 20")
    configuration = DEMO_SCENARIOS[scenario]
    complete = load_state_csv(DEFAULT_REPLAY)
    end_index = int(configuration["end_index"])
    sequence = StateSequence(complete.states[: end_index + 1])
    model = NeuralWorldModel.load(DEFAULT_ARTIFACT)
    context = sequence.matrix[-model.config.context_steps :]
    forecast = model.forecast(
        context,
        initial_timestamp=sequence.states[-1].timestamp,
        steps=steps,
    )
    result = AnalysisResult("state-csv", sequence, forecast, ())
    return build_analysis_payload(
        result,
        artifact_directory=DEFAULT_ARTIFACT,
        source_name=DEFAULT_REPLAY.name,
        source_kind="bundled-replay",
        provenance={
            "scenario_id": scenario,
            "scenario": configuration["label"],
            "dataset": "CSE-CIC-IDS2018 · Thursday 01 March 2018",
            "evidence_tier": configuration["evidence_tier"],
            "claim": configuration["claim"],
        },
    )


def build_analysis_payload(
    result: AnalysisResult,
    *,
    artifact_directory: str | Path = DEFAULT_ARTIFACT,
    source_name: str,
    source_kind: str = "uploaded",
    provenance: dict[str, object] | None = None,
) -> dict[str, object]:
    artifact = Path(artifact_directory)
    metadata = _read_json(artifact / "metadata.json")
    report = _read_json(artifact / "training_report.json")
    evaluation = report.get("evaluation", report)
    peak = max(result.forecast, key=lambda item: item.infiltration_probability)
    first_alert = next((item for item in result.forecast if item.alert), None)
    threshold = float(metadata.get("risk_threshold", 0.5))
    interval_seconds = float(metadata.get("interval_seconds", result.sequence.interval.total_seconds()))
    severity = _severity(peak.infiltration_probability, threshold)
    summary = _plain_summary(peak, first_alert, interval_seconds, threshold)
    latest_state = result.sequence.states[-1]

    forecast = []
    for item in result.forecast:
        drivers = []
        for feature, attribution in item.feature_attributions.items():
            presentation = FEATURE_PRESENTATION[feature]
            drivers.append({
                "feature": feature,
                "label": presentation.label,
                "group": presentation.group,
                "attribution": attribution,
                "direction": "raises risk" if attribution >= 0 else "reduces risk",
                "explanation": presentation.explanation,
            })
        forecast.append({
            "step": item.step,
            "timestamp": item.timestamp.isoformat(),
            "infiltration_probability": item.infiltration_probability,
            "alert": item.alert,
            "predicted_stage": item.predicted_stage,
            "stage_probabilities": item.stage_probabilities,
            "drivers": drivers,
        })

    observed = []
    for state in result.sequence.states[-24:]:
        values = dict(zip(FEATURE_NAMES, state.values, strict=True))
        observed.append({
            "timestamp": state.timestamp.isoformat(),
            "flow_count": float(values["flow_count"]),
            "bytes_total": float(values["bytes_total"]),
            "packets_total": float(values["packets_total"]),
            "unique_dst_ports": float(values["unique_dst_ports"]),
            "scan_score": float(values["scan_score"]),
            "syn_ratio": float(values["syn_ratio"]),
            "retransmission_rate": float(values["retransmission_rate"]),
            "mean_payload_bytes": float(values["mean_payload_bytes"]),
            "actual_stage": state.attack_stage or "Benign / unlabelled",
        })

    latest_features = []
    for feature, value in zip(FEATURE_NAMES, latest_state.values, strict=True):
        presentation = FEATURE_PRESENTATION[feature]
        latest_features.append({
            "feature": feature,
            "label": presentation.label,
            "group": presentation.group,
            "value": float(value),
            "unit": presentation.unit,
            "explanation": presentation.explanation,
        })

    flagged_flows = []
    for flow in result.flagged_flows:
        row = asdict(flow)
        row["first_seen"] = flow.first_seen.isoformat()
        row["last_seen"] = flow.last_seen.isoformat()
        row["reasons"] = list(flow.reasons)
        flagged_flows.append(row)

    config = metadata.get("config", {})
    model_status = "Candidate · checksum verified"
    return {
        "schema_version": 1,
        "generated_at": datetime.now(UTC).isoformat(),
        "source": {
            "name": source_name,
            "kind": source_kind,
            "input_format": result.input_format,
            "observed_windows": len(result.sequence.states),
            "latest_timestamp": latest_state.timestamp.isoformat(),
            "offline": True,
            "provenance": provenance or {
                "scenario": "Local traffic analysis",
                "dataset": "User-provided file",
                "evidence_tier": "Inference result",
                "claim": "This result is an offline model forecast, not a new benchmark measurement.",
            },
        },
        "headline": {
            "severity": severity,
            "peak_probability": peak.infiltration_probability,
            "peak_step": peak.step,
            "peak_stage": peak.predicted_stage,
            "stage_confidence": peak.stage_probabilities.get(peak.predicted_stage, 0.0),
            "first_probability": result.forecast[0].infiltration_probability,
            "risk_delta": result.forecast[-1].infiltration_probability - result.forecast[0].infiltration_probability,
            "first_alert_step": first_alert.step if first_alert else None,
            "time_to_alert_seconds": first_alert.step * interval_seconds if first_alert else None,
            "alert_count": sum(item.alert for item in result.forecast),
            "summary": summary,
            "recommended_action": _recommended_action(peak.predicted_stage, severity),
        },
        "forecast": forecast,
        "observed": observed,
        "latest_features": latest_features,
        "flagged_flows": flagged_flows,
        "feature_coverage": {
            "total": len(FEATURE_NAMES),
            "flow": sum(item.group == "Flow" for item in FEATURE_PRESENTATION.values()),
            "packet": sum(item.group == "Packet" for item in FEATURE_PRESENTATION.values()),
            "protocol_traceback": True,
            "formats": ["PCAP", "PCAPNG", "flow CSV", "state CSV"],
        },
        "model": {
            "name": "Probabilistic autoregressive LSTM world model",
            "artifact": artifact.name,
            "status": model_status,
            "context_steps": int(config.get("context_steps", 0)),
            "horizon_steps": len(result.forecast),
            "hidden_size": int(config.get("hidden_size", 0)),
            "risk_threshold": threshold,
            "risk_temperature": float(metadata.get("risk_temperature", 1.0)),
            "interval_seconds": interval_seconds,
            "weights_sha256": str(metadata.get("weights_sha256", "")),
            "honesty_boundary": "Bundled weights prove the offline pipeline works. They are a within-day candidate, not a cross-dataset release model.",
        },
        "benchmark": _benchmark_payload(evaluation),
    }


def _benchmark_payload(evaluation: dict[str, Any]) -> dict[str, object]:
    primary = evaluation.get("risk", {})
    baseline = evaluation.get("logistic_baseline", {})
    return {
        "status": "Candidate benchmark",
        "scope": "Real CSE-CIC-IDS2018 · chronological within-day split",
        "evaluated_samples": int(evaluation.get("evaluated_samples", primary.get("support", 0))),
        "primary": primary,
        "baseline": baseline,
        "f1_delta": float(primary.get("f1", 0.0)) - float(baseline.get("f1", 0.0)),
        "recall_delta": float(primary.get("recall", 0.0)) - float(baseline.get("recall", 0.0)),
        "stage_accuracy": float(evaluation.get("stage_accuracy", 0.0)),
        "normalized_state_mae": float(evaluation.get("normalized_state_mae", 0.0)),
        "horizons": [
            {
                "horizon": int(item["horizon"]),
                "primary": item.get("risk", {}),
                "baseline": item.get("logistic_baseline", {}),
                "stage_accuracy": float(item.get("stage_accuracy", 0.0)),
            }
            for item in evaluation.get("horizons", [])
        ],
        "explanation": "Both models see the same canonical features. The baseline predicts labels directly; AEGIS learns how network state changes and rolls that state forward.",
        "honesty_boundary": "These numbers are useful candidate evidence, not proof of unseen-dataset generalisation.",
    }


def _severity(probability: float, threshold: float) -> str:
    if probability >= max(0.85, threshold + 0.15):
        return "critical"
    if probability >= threshold:
        return "high"
    if probability >= max(0.4, threshold - 0.2):
        return "guarded"
    return "low"


def _plain_summary(peak: Any, first_alert: Any, interval_seconds: float, threshold: float) -> str:
    if first_alert is not None:
        minutes = first_alert.step * interval_seconds / 60.0
        time_label = f"{minutes:g} minute{'s' if minutes != 1 else ''}"
        return (
            f"Risk crosses the calibrated {threshold:.0%} alert line in {time_label}. "
            f"The strongest predicted phase is {peak.predicted_stage}."
        )
    return (
        f"Risk stays below the calibrated {threshold:.0%} alert line across this horizon. "
        f"The highest predicted phase is {peak.predicted_stage}."
    )


def _recommended_action(stage: str, severity: str) -> str:
    actions = {
        "Reconnaissance": "Rate-limit the scanning source and verify which exposed services it discovered.",
        "Initial Access": "Isolate the target endpoint and inspect authentication plus exploit telemetry.",
        "Lateral Movement": "Segment the suspected hosts and review east-west authentication and SMB/RDP flows.",
        "Command & Control": "Block the suspected beacon path and preserve endpoint evidence before containment.",
        "Exfiltration": "Restrict outbound transfer immediately and preserve the affected data path for review.",
        "Benign": "Keep monitoring; no automated containment is justified by this forecast alone.",
    }
    prefix = "Priority action: " if severity in {"high", "critical"} else "Recommended check: "
    return prefix + actions.get(stage, actions["Benign"])


def _read_json(path: Path) -> dict[str, Any]:
    if not path.is_file():
        return {}
    return json.loads(path.read_text(encoding="utf-8"))
