from __future__ import annotations

import json
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from functools import lru_cache
from pathlib import Path
from typing import Any

import numpy as np
import torch

from .analysis_service import AnalysisResult
from .features import FEATURE_NAMES
from .io import load_state_csv
from .neural import NeuralWorldModel
from .replay_sessions import SESSIONS, ReplaySession
from .state import StateSequence

PROJECT_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_ARTIFACT = PROJECT_ROOT / "models" / "cicids2018-march01-candidate"
DEFAULT_REPLAY = (
    PROJECT_ROOT / "data" / "cse-cic-ids2018" / "Thursday-01-03-2018.windows.csv"
)

# How many observed windows travel with a payload. The live monitor draws this
# history to the left of the forecast, so it has to be long enough to show a
# trend rather than only the current reading.
OBSERVED_WINDOW = 48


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


@lru_cache(maxsize=2)
def _replay_source() -> StateSequence:
    """The bundled replay CSV, parsed once and shared by every request.

    Live monitoring re-reads the same file on every tick, so parsing it per
    request would dominate the response time of an endpoint the interface polls
    on a timer.
    """
    return load_state_csv(DEFAULT_REPLAY)


@lru_cache(maxsize=4)
def _load_model(artifact_directory: str) -> NeuralWorldModel:
    return NeuralWorldModel.load(artifact_directory)


def replay_bounds(scenario: str) -> tuple[int, int]:
    """The scenario's own cursor and the last window the replay file holds."""
    if scenario not in DEMO_SCENARIOS:
        raise ValueError(f"unknown replay scenario {scenario!r}")
    return int(DEMO_SCENARIOS[scenario]["end_index"]), len(_replay_source().states) - 1


def build_demo_payload(scenario: str = "lead-in", steps: int = 5) -> dict[str, object]:
    """A scenario's opening frame.

    This is the live payload at the scenario's own starting window, cursor block
    included, so the interface can scrub the timeline from first paint instead of
    having to play a tick to discover where its ends are.
    """
    return build_live_payload(scenario, steps, None)


@lru_cache(maxsize=192)
def build_live_payload(
    scenario: str = "lead-in", steps: int = 5, cursor: int | None = None
) -> dict[str, object]:
    """One tick of live monitoring: the replay advanced to `cursor`.

    Every tick is a full inference pass over the real traffic up to that window,
    so the observed line and the forecast the interface draws beside it come
    from the same model call rather than from a client-side extrapolation.
    """
    start_index, last_index = replay_bounds(scenario)
    position = start_index if cursor is None else max(start_index, min(int(cursor), last_index))
    payload = _build_replay_payload(scenario, steps, position)
    return {
        **payload,
        "live": {
            "source_id": scenario,
            "cursor": position,
            "start_cursor": start_index,
            "max_cursor": last_index,
            "at_end": position >= last_index,
        },
    }


def session_bounds(session: ReplaySession) -> tuple[int, int]:
    """First and last window of an upload that the model can actually forecast from."""
    model = _load_model(str(DEFAULT_ARTIFACT))
    # A rollout needs a full context window behind it, so the earliest playable
    # position is the window where that context first exists.
    first = max(model.config.context_steps - 1, 1)
    return first, len(session.sequence.states) - 1


def build_session_payload(
    token: str, steps: int | None = None, cursor: int | None = None
) -> dict[str, object]:
    """One monitoring tick over an uploaded capture.

    Same inference path as the bundled replay - the operator's own file simply
    becomes the timeline. Landing with no cursor gives the whole-capture result
    the upload has always returned, so playback is something you step back into
    rather than something that replaces the analysis.
    """
    session = SESSIONS.get(token)
    if session is None:
        raise ValueError(
            "this replay session is no longer available; re-upload the capture to play it again"
        )
    horizon = session.steps if steps is None else steps
    if not 1 <= horizon <= 20:
        raise ValueError("forecast steps must be between 1 and 20")
    first, last = session_bounds(session)
    position = last if cursor is None else max(first, min(int(cursor), last))
    model = _load_model(str(DEFAULT_ARTIFACT))
    sequence = StateSequence(session.sequence.states[: position + 1])
    forecast = model.forecast(
        sequence.matrix[-model.config.context_steps :],
        initial_timestamp=sequence.states[-1].timestamp,
        steps=horizon,
    )
    # The flagged flows were ranked against the attributions of the forecast made
    # from the final window. They describe that cursor and no other, so playing
    # backwards reports no flow evidence instead of reusing them out of context.
    flagged = session.final_flagged_flows if position == last else ()
    result = AnalysisResult(session.input_format, sequence, forecast, flagged)
    payload = build_analysis_payload(
        result,
        artifact_directory=DEFAULT_ARTIFACT,
        source_name=session.source_name,
        source_kind="uploaded",
    )
    return {
        **payload,
        "live": {
            "source_id": token,
            "cursor": position,
            "start_cursor": first,
            "max_cursor": last,
            "at_end": position >= last,
        },
    }


def _build_replay_payload(scenario: str, steps: int, end_index: int) -> dict[str, object]:
    if not 1 <= steps <= 20:
        raise ValueError("forecast steps must be between 1 and 20")
    configuration = DEMO_SCENARIOS[scenario]
    complete = _replay_source()
    if not 1 <= end_index < len(complete.states):
        raise ValueError("replay cursor is outside the bundled traffic timeline")
    sequence = StateSequence(complete.states[: end_index + 1])
    model = _load_model(str(DEFAULT_ARTIFACT))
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


def observed_risk(
    model: NeuralWorldModel, sequence: StateSequence, count: int
) -> list[float | None]:
    """The model's calibrated one-step risk for each of the last `count` windows.

    Window i is scored from the context that ends just before it, so the number
    is what the model would have said about i without having seen it - the same
    quantity the forecast carries. That is what lets the monitor draw observed
    history and the forecast on one continuous probability axis instead of
    splicing two different measures together.
    """
    matrix = sequence.matrix
    context_steps = model.config.context_steps
    total = len(matrix)
    first = max(total - count, 0)
    scorable = [index for index in range(first, total) if index >= context_steps]
    scores: dict[int, float] = {}
    if scorable:
        contexts = np.stack([matrix[index - context_steps : index] for index in scorable])
        scaled = model.scaler.transform(contexts).astype(np.float32)
        model.network.eval()
        with torch.no_grad():
            _, _, risk_logits, _ = model.network(torch.from_numpy(scaled), 1)
        probabilities = torch.sigmoid(risk_logits[:, 0] / model.risk_temperature).cpu().numpy()
        scores = {
            index: float(probability)
            for index, probability in zip(scorable, probabilities, strict=True)
        }
    return [scores.get(index) for index in range(first, total)]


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

    observed_states = result.sequence.states[-OBSERVED_WINDOW:]
    risk_history = _observed_risk_history(artifact, result.sequence, len(observed_states))
    observed = []
    for state, risk in zip(observed_states, risk_history, strict=True):
        values = dict(zip(FEATURE_NAMES, state.values, strict=True))
        observed.append({
            "timestamp": state.timestamp.isoformat(),
            "risk": risk,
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
        "events": _monitor_events(
            observed,
            forecast,
            threshold=threshold,
            interval_seconds=interval_seconds,
            flagged_count=len(flagged_flows),
        ),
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



def _observed_risk_history(
    artifact: Path, sequence: StateSequence, count: int
) -> list[float | None]:
    """`observed_risk` for a payload, degrading to blanks instead of failing.

    An uploaded file can carry fewer windows than the model's context, and a
    swapped artifact can mismatch the schema. Neither is a reason to refuse the
    whole analysis - the monitor simply starts its line where scoring becomes
    possible.
    """
    try:
        model = _load_model(str(artifact))
        return observed_risk(model, sequence, count)
    except (ValueError, OSError, KeyError, RuntimeError):
        return [None] * count



def _monitor_events(
    observed: list[dict[str, Any]],
    forecast: list[dict[str, Any]],
    *,
    threshold: float,
    interval_seconds: float,
    flagged_count: int,
) -> list[dict[str, object]]:
    """The log lines for the window the monitor is currently sitting on.

    One tick of playback produces one batch of these. They are built from the
    payload's own numbers rather than recomputed, so the log can never disagree
    with the chart above it. The client keys them by window timestamp, which is
    what lets it append while streaming and stay stable while paused.
    """
    if not observed or not forecast:
        return []
    current = observed[-1]
    previous = observed[-2] if len(observed) > 1 else None
    timestamp = str(current["timestamp"])
    events: list[dict[str, object]] = []

    def emit(level: str, code: str, message: str) -> None:
        events.append({"timestamp": timestamp, "level": level, "code": code, "message": message})

    risk = current.get("risk")
    if risk is None:
        emit("info", "WINDOW", "Window ingested; not enough context behind it to score yet.")
    else:
        prior = previous.get("risk") if previous else None
        movement = ""
        if prior is not None:
            change = (risk - prior) * 100
            movement = f" ({change:+.1f} pts)"
        emit(
            "warn" if risk >= threshold else "info",
            "WINDOW",
            f"State window scored at {risk:.1%} infiltration risk{movement}.",
        )
        if prior is not None:
            if prior < threshold <= risk:
                emit("alert", "THRESHOLD", f"Monitored risk crossed the calibrated {threshold:.1%} alert line.")
            elif risk < threshold <= prior:
                emit("info", "THRESHOLD", f"Monitored risk fell back below the {threshold:.1%} alert line.")

    stage = str(current["actual_stage"])
    if not stage.startswith("Benign"):
        emit("warn", "LABEL", f"Reviewed ground-truth label on this window: {stage}.")

    peak = max(forecast, key=lambda step: float(step["infiltration_probability"]))
    minutes = peak["step"] * interval_seconds / 60.0
    alerts = sum(1 for step in forecast if step["alert"])
    emit(
        "alert" if alerts else "info",
        "FORECAST",
        f"Rollout peaks at {float(peak['infiltration_probability']):.1%} at +{minutes:g}m, "
        f"predicting {peak['predicted_stage']}"
        + (f"; {alerts} of {len(forecast)} steps above the alert line." if alerts else "; no step reaches the alert line."),
    )

    drivers = [
        f"{driver['label']} {'up' if float(driver['attribution']) >= 0 else 'down'}"
        for driver in peak["drivers"][:3]
    ]
    if drivers:
        emit("info", "DRIVERS", "Strongest attributions: " + ", ".join(drivers) + ".")

    if flagged_count:
        emit("info", "FLOWS", f"{flagged_count} flows ranked against this window's attributions.")
    return events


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
