from __future__ import annotations

from datetime import UTC, datetime, timedelta

import numpy as np
import pytest

from attack_forecasting.features import FEATURE_INDEX, FEATURE_NAMES
from attack_forecasting.state import NetworkState, StateSequence
from attack_forecasting.world_model import LinearWorldModel

START = datetime(2026, 1, 1, tzinfo=UTC)


def state(step: int, values: np.ndarray | None = None) -> NetworkState:
    if values is None:
        values = np.arange(len(FEATURE_NAMES), dtype=float) + step
    return NetworkState(START + timedelta(minutes=step), values)


def sequence(count: int = 8) -> StateSequence:
    return StateSequence(tuple(state(step) for step in range(count)))


def test_sequence_rejects_non_temporal_order() -> None:
    with pytest.raises(ValueError, match="strictly increasing"):
        StateSequence((state(1), state(0)))


def test_state_rejects_wrong_feature_shape() -> None:
    with pytest.raises(ValueError, match="expected"):
        NetworkState(START, np.zeros(2))


def test_linear_world_model_learns_simple_transition() -> None:
    model = LinearWorldModel().fit(sequence())

    predicted, uncertainty = model.predict_next(state(7).values)

    np.testing.assert_allclose(predicted, state(8).values, atol=0.03)
    assert np.all(uncertainty > 0)


def test_rollout_returns_temporal_attack_forecast() -> None:
    model = LinearWorldModel().fit(sequence())

    forecast = model.rollout(state(7), steps=3)

    assert [item.step for item in forecast] == [1, 2, 3]
    assert forecast[-1].timestamp == START + timedelta(minutes=10)
    assert all(0.0 <= item.infiltration_probability <= 1.0 for item in forecast)
    assert all(item.predicted_stage for item in forecast)
    assert all(item.driving_features for item in forecast)


def test_scan_growth_maps_to_reconnaissance() -> None:
    states = []
    for step in range(8):
        values = np.ones(len(FEATURE_NAMES))
        values[FEATURE_INDEX["unique_dst_ports"]] = 1 + step
        values[FEATURE_INDEX["syn_ratio"]] = 0.1 + step * 0.05
        values[FEATURE_INDEX["scan_score"]] = step * 2
        states.append(state(step, values))
    model = LinearWorldModel().fit(StateSequence(tuple(states)))

    forecast = model.rollout(states[-1], steps=1)

    assert forecast[0].predicted_stage == "Reconnaissance"
    assert "scan_score" in forecast[0].driving_features


def test_model_must_be_fit_before_rollout() -> None:
    with pytest.raises(RuntimeError, match="fit"):
        LinearWorldModel().rollout(state(0), steps=1)


def test_world_model_round_trips_weights(tmp_path) -> None:
    model = LinearWorldModel().fit(sequence())
    weights = tmp_path / "world.npz"
    model.save(weights)

    restored = LinearWorldModel.load(weights)
    predicted, uncertainty = restored.predict_next(state(7).values)

    np.testing.assert_allclose(predicted, state(8).values, atol=0.03)
    assert np.all(uncertainty > 0)
