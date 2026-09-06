from __future__ import annotations

import json
from asyncio import run
from datetime import UTC, datetime, timedelta
from pathlib import Path

import numpy as np
import pytest

from attack_forecasting.analysis_service import analyse_file
from attack_forecasting.dashboard import create_app
from attack_forecasting.dashboard_data import (
    build_analysis_payload,
    build_demo_payload,
    build_live_payload,
    build_session_payload,
    replay_bounds,
    session_bounds,
)
from attack_forecasting.replay_sessions import ReplaySessionStore
from attack_forecasting.features import FEATURE_NAMES
from attack_forecasting.io import write_state_csv
from attack_forecasting.neural import NeuralWorldModel, NeuralWorldModelConfig
from attack_forecasting.state import NetworkState, StateSequence
from attack_forecasting.temporal import FeatureScaler


def _sequence(count: int = 20) -> StateSequence:
    start = datetime(2026, 1, 1, tzinfo=UTC)
    return StateSequence(tuple(
        NetworkState(
            start + timedelta(minutes=index),
            np.arange(len(FEATURE_NAMES), dtype=np.float64) + index,
        )
        for index in range(count)
    ))


def test_dashboard_contract_keeps_forecasts_explanations_and_evidence_honest(
    tmp_path: Path,
) -> None:
    sequence = _sequence()
    source = tmp_path / "states.csv"
    artifact = tmp_path / "artifact"
    write_state_csv(sequence, source)
    model = NeuralWorldModel(
        NeuralWorldModelConfig(context_steps=6, horizon_steps=3, hidden_size=16),
        FeatureScaler.fit(sequence.matrix[:12]),
        sequence.interval,
    )
    model.save(artifact)
    (artifact / "training_report.json").write_text(json.dumps({
        "evaluation": {
            "risk": {"precision": 0.7, "recall": 0.6, "f1": 0.65, "false_positive_rate": 0.1, "support": 8},
            "logistic_baseline": {"precision": 0.5, "recall": 0.4, "f1": 0.44, "false_positive_rate": 0.08, "support": 8},
            "stage_accuracy": 0.75,
            "evaluated_samples": 8,
        }
    }), encoding="utf-8")

    result = analyse_file(source, artifact, steps=3)
    payload = build_analysis_payload(
        result,
        artifact_directory=artifact,
        source_name=source.name,
    )

    assert payload["source"]["offline"] is True
    assert payload["source"]["provenance"]["evidence_tier"] == "Inference result"
    assert len(payload["forecast"]) == 3
    assert payload["feature_coverage"] == {
        "total": 27,
        "flow": 17,
        "packet": 10,
        "protocol_traceback": True,
        "formats": ["PCAP", "PCAPNG", "flow CSV", "state CSV"],
    }
    assert payload["benchmark"]["status"] == "Candidate benchmark"
    assert "not a cross-dataset release model" in payload["model"]["honesty_boundary"]
    for step in payload["forecast"]:
        assert abs(sum(step["stage_probabilities"].values()) - 1.0) < 1e-6
        assert step["drivers"]


def test_bundled_real_traffic_replay_is_executable() -> None:
    payload = build_demo_payload("held-out-attack", steps=2)

    assert payload["source"]["kind"] == "bundled-replay"
    assert payload["source"]["provenance"]["evidence_tier"] == (
        "Chronologically held-out replay"
    )
    assert len(payload["forecast"]) == 2
    assert payload["model"]["status"] == "Candidate · checksum verified"


def test_observed_windows_carry_the_model_risk_that_the_forecast_continues() -> None:
    payload = build_demo_payload("held-out-attack", steps=2)
    observed = payload["observed"]

    # The monitor draws history and forecast on one probability axis, which is
    # only legitimate while both halves are the same calibrated measure.
    scored = [point["risk"] for point in observed if point["risk"] is not None]
    assert scored, "observed windows must carry a model risk for the live monitor"
    assert all(0.0 <= value <= 1.0 for value in scored)
    assert len(observed) > len(payload["forecast"])


def test_live_replay_advances_the_cursor_through_real_traffic() -> None:
    start, last = replay_bounds("held-out-attack")
    assert start < last

    opening = build_live_payload("held-out-attack", 2, None)
    assert opening["live"]["cursor"] == start
    assert opening["live"]["at_end"] is False

    advanced = build_live_payload("held-out-attack", 2, start + 3)
    assert advanced["live"]["cursor"] == start + 3
    assert advanced["source"]["observed_windows"] == opening["source"]["observed_windows"] + 3
    assert advanced["source"]["latest_timestamp"] > opening["source"]["latest_timestamp"]
    # A tick is a full inference pass, so the horizon moves with the window
    # rather than replaying a forecast made earlier.
    assert advanced["forecast"][0]["timestamp"] > opening["forecast"][0]["timestamp"]


def test_live_replay_clamps_a_cursor_outside_the_bundled_timeline() -> None:
    start, last = replay_bounds("held-out-clear")

    assert build_live_payload("held-out-clear", 2, last + 500)["live"] == {
        "source_id": "held-out-clear",
        "cursor": last,
        "start_cursor": start,
        "max_cursor": last,
        "at_end": True,
    }
    assert build_live_payload("held-out-clear", 2, 0)["live"]["cursor"] == start


def _register(sequence: StateSequence, name: str = "capture.csv"):
    from attack_forecasting.replay_sessions import SESSIONS

    return SESSIONS.register(
        sequence=sequence,
        input_format="state-csv",
        source_name=name,
        window_seconds=60,
        steps=3,
        flagged_flows=(),
    )


def test_uploaded_capture_becomes_a_replayable_timeline() -> None:
    from attack_forecasting.io import load_state_csv
    from attack_forecasting.dashboard_data import DEFAULT_REPLAY

    session = _register(load_state_csv(DEFAULT_REPLAY))
    first, last = session_bounds(session)
    assert 0 < first < last

    # Landing with no cursor keeps the whole-capture result an upload has always
    # returned, so playback is something you step back into.
    landing = build_session_payload(session.token, 3, None)
    assert landing["live"]["cursor"] == last
    assert landing["live"]["at_end"] is True
    assert landing["source"]["kind"] == "uploaded"

    earlier = build_session_payload(session.token, 3, first + 40)
    assert earlier["live"]["cursor"] == first + 40
    assert earlier["source"]["latest_timestamp"] < landing["source"]["latest_timestamp"]
    assert earlier["forecast"][0]["timestamp"] < landing["forecast"][0]["timestamp"]

    # Cursors outside the capture clamp rather than raising, so a stale link or
    # a horizon change cannot break the monitor.
    assert build_session_payload(session.token, 3, 0)["live"]["cursor"] == first
    assert build_session_payload(session.token, 3, last + 999)["live"]["cursor"] == last


def test_replayed_window_does_not_reuse_flow_evidence_from_another_window() -> None:
    from attack_forecasting.flow_alerts import FlaggedFlow
    from attack_forecasting.io import load_state_csv
    from attack_forecasting.dashboard_data import DEFAULT_REPLAY
    from attack_forecasting.replay_sessions import SESSIONS

    flow = FlaggedFlow(
        src_ip="10.0.0.1", dst_ip="10.0.0.2", src_port=1234, dst_port=445,
        protocol="TCP", first_seen=datetime(2018, 3, 1, tzinfo=UTC),
        last_seen=datetime(2018, 3, 1, tzinfo=UTC), packets=10, bytes=1000,
        suspicion_score=0.9, reasons=("test",),
    )
    session = SESSIONS.register(
        sequence=load_state_csv(DEFAULT_REPLAY), input_format="pcap",
        source_name="capture.pcap", window_seconds=60, steps=3,
        flagged_flows=(flow,),
    )
    first, last = session_bounds(session)

    # The flows were ranked against the final window's attributions, so they
    # describe that cursor and no other.
    assert len(build_session_payload(session.token, 3, last)["flagged_flows"]) == 1
    assert build_session_payload(session.token, 3, first + 30)["flagged_flows"] == []


def test_missing_replay_session_is_reported_not_guessed() -> None:
    with pytest.raises(ValueError, match="no longer available"):
        build_session_payload("not-a-real-token", 3, None)


def test_session_store_evicts_the_least_recently_used_upload() -> None:
    store = ReplaySessionStore(capacity=2)
    kwargs = dict(input_format="state-csv", window_seconds=60, steps=3, flagged_flows=())
    first = store.register(sequence=_sequence(), source_name="a.csv", **kwargs)
    second = store.register(sequence=_sequence(), source_name="b.csv", **kwargs)

    # Touching the oldest makes it the freshest, so the next upload evicts the
    # one nobody is watching rather than the one on screen.
    assert store.get(first.token) is first
    third = store.register(sequence=_sequence(), source_name="c.csv", **kwargs)
    assert store.get(second.token) is None
    assert store.get(first.token) is first
    assert store.get(third.token) is third
    assert len(store) == 2


def test_monitor_log_reports_the_window_it_was_built_from() -> None:
    payload = build_demo_payload("held-out-attack", steps=3)
    events = payload["events"]
    codes = {event["code"] for event in events}

    assert {"WINDOW", "FORECAST"} <= codes
    assert {event["level"] for event in events} <= {"info", "warn", "alert"}
    # Every line belongs to the window the monitor is sitting on, which is what
    # lets the client key them and append without duplicating.
    assert {event["timestamp"] for event in events} == {payload["observed"][-1]["timestamp"]}


def test_public_demo_removes_upload_api_and_reports_delivery_mode(tmp_path: Path) -> None:
    public_app = create_app(tmp_path, public_demo=True)
    local_app = create_app(tmp_path, public_demo=False)

    public_routes = {(route.path, frozenset(route.methods or ())) for route in public_app.routes}
    local_routes = {(route.path, frozenset(route.methods or ())) for route in local_app.routes}
    assert not any(path == "/api/analyse" for path, _ in public_routes)
    assert ("/api/analyse", frozenset({"POST"})) in local_routes
    # Live monitoring is read-only, so it stays available to a public judge,
    # but replay sessions exist only where uploads do.
    assert ("/api/live/{scenario}", frozenset({"GET"})) in public_routes
    assert not any(path.startswith("/api/session/") for path, _ in public_routes)
    assert ("/api/session/{token}/live", frozenset({"GET"})) in local_routes

    health_route = next(route for route in public_app.routes if route.path == "/api/health")
    health = run(health_route.endpoint())
    assert health["mode"] == "public-demo"
    assert health["uploads_enabled"] is False
