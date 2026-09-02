from __future__ import annotations

import json
from asyncio import run
from datetime import UTC, datetime, timedelta
from pathlib import Path

import numpy as np

from attack_forecasting.analysis_service import analyse_file
from attack_forecasting.dashboard import create_app
from attack_forecasting.dashboard_data import build_analysis_payload, build_demo_payload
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


def test_public_demo_removes_upload_api_and_reports_delivery_mode(tmp_path: Path) -> None:
    public_app = create_app(tmp_path, public_demo=True)
    local_app = create_app(tmp_path, public_demo=False)

    public_routes = {(route.path, frozenset(route.methods or ())) for route in public_app.routes}
    local_routes = {(route.path, frozenset(route.methods or ())) for route in local_app.routes}
    assert not any(path == "/api/analyse" for path, _ in public_routes)
    assert ("/api/analyse", frozenset({"POST"})) in local_routes

    health_route = next(route for route in public_app.routes if route.path == "/api/health")
    health = run(health_route.endpoint())
    assert health["mode"] == "public-demo"
    assert health["uploads_enabled"] is False
