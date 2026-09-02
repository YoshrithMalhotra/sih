from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

import numpy as np
import pytest
import torch

from attack_forecasting.analysis_service import analyse_file
from attack_forecasting.features import FEATURE_NAMES
from attack_forecasting.io import write_state_csv
from attack_forecasting.neural import (
    NeuralWorldModel,
    NeuralWorldModelConfig,
    ProbabilisticLSTM,
    gaussian_state_loss,
)
from attack_forecasting.neural_training import NeuralTrainingConfig, train_neural_world_model
from attack_forecasting.state import NetworkState, StateSequence
from attack_forecasting.temporal import (
    FeatureScaler,
    build_temporal_windows,
    chronological_boundaries,
)

START = datetime(2026, 1, 1, tzinfo=UTC)


def sequence(count: int = 60) -> StateSequence:
    states = []
    stages = (None, None, "Reconnaissance", "Lateral Movement", "Exfiltration")
    for index in range(count):
        values = np.arange(len(FEATURE_NAMES), dtype=np.float64) + index * 0.1
        states.append(NetworkState(START + timedelta(minutes=index), values, stages[index % 5]))
    return StateSequence(tuple(states))


def test_temporal_windows_never_cross_partition_target_boundary() -> None:
    states = sequence()
    boundaries = chronological_boundaries(len(states.states))
    scaler = FeatureScaler.fit(states.matrix[: boundaries.train_end])
    validation = build_temporal_windows(
        states,
        scaler,
        context_steps=6,
        horizon_steps=3,
        target_start=boundaries.train_end,
        target_end=boundaries.validation_end,
    )

    assert validation.target_indices.min() >= boundaries.train_end
    assert (validation.target_indices + 3).max() <= boundaries.validation_end
    assert validation.context.shape[1:] == (6, len(FEATURE_NAMES))
    assert validation.target_states.shape[1:] == (3, len(FEATURE_NAMES))


def test_probabilistic_lstm_has_forecast_head_shapes_and_gradients() -> None:
    network = ProbabilisticLSTM(len(FEATURE_NAMES), hidden_size=16, dropout=0.0)
    context = torch.randn(4, 6, len(FEATURE_NAMES))
    targets = torch.randn(4, 3, len(FEATURE_NAMES))

    mean, log_variance, risk, stages = network(context, 3, teacher_targets=targets)
    loss = gaussian_state_loss(mean, log_variance, targets) + risk.mean() + stages.mean()
    loss.backward()

    assert mean.shape == (4, 3, len(FEATURE_NAMES))
    assert log_variance.shape == mean.shape
    assert risk.shape == (4, 3)
    assert stages.shape == (4, 3, 6)
    assert network.state_head.weight.grad is not None


def test_neural_artifact_checksum_and_forecast_round_trip(tmp_path: Path) -> None:
    states = sequence(20)
    config = NeuralWorldModelConfig(context_steps=6, horizon_steps=2, hidden_size=16, dropout=0.0)
    scaler = FeatureScaler.fit(states.matrix[:12])
    model = NeuralWorldModel(config, scaler, states.interval)
    context = states.matrix[-config.context_steps :]
    expected = model.forecast(context, initial_timestamp=states.states[-1].timestamp)

    model.save(tmp_path)
    restored = NeuralWorldModel.load(tmp_path)
    actual = restored.forecast(context, initial_timestamp=states.states[-1].timestamp)

    np.testing.assert_allclose(actual[0].state_mean, expected[0].state_mean)
    assert actual[0].infiltration_probability == pytest.approx(expected[0].infiltration_probability)
    assert sum(actual[0].stage_probabilities.values()) == pytest.approx(1.0)
    assert set(actual[0].stage_probabilities) == {
        "Benign",
        "Reconnaissance",
        "Initial Access",
        "Lateral Movement",
        "Command & Control",
        "Exfiltration",
    }
    assert actual[0].driving_features == expected[0].driving_features


def test_neural_artifact_rejects_tampered_weights(tmp_path: Path) -> None:
    states = sequence(20)
    model = NeuralWorldModel(
        NeuralWorldModelConfig(context_steps=6, horizon_steps=2, hidden_size=16),
        FeatureScaler.fit(states.matrix[:12]),
        states.interval,
    )
    model.save(tmp_path)
    with (tmp_path / "model.pt").open("ab") as handle:
        handle.write(b"tampered")

    with pytest.raises(ValueError, match="checksum"):
        NeuralWorldModel.load(tmp_path)


def test_neural_training_is_temporal_and_reports_logistic_comparison() -> None:
    result = train_neural_world_model(
        sequence(80),
        NeuralTrainingConfig(
            context_steps=6,
            horizon_steps=2,
            hidden_size=12,
            dropout=0.0,
            batch_size=16,
            epochs=2,
            patience=2,
            device="cpu",
        ),
    )

    assert result.boundaries.train_end < result.boundaries.validation_end
    assert len(result.history) == 2
    assert result.evaluation.evaluated_samples > 0
    assert len(result.evaluation.horizons) == 2
    assert 0.0 <= result.evaluation.risk.f1 <= 1.0
    assert 0.0 <= result.evaluation.logistic_baseline.false_positive_rate <= 1.0


def test_offline_analysis_service_runs_state_csv_to_forecast(tmp_path: Path) -> None:
    states = sequence(20)
    source = tmp_path / "states.csv"
    artifact = tmp_path / "artifact"
    write_state_csv(states, source)
    NeuralWorldModel(
        NeuralWorldModelConfig(context_steps=6, horizon_steps=2, hidden_size=16),
        FeatureScaler.fit(states.matrix[:12]),
        states.interval,
    ).save(artifact)

    result = analyse_file(source, artifact, steps=3)

    assert result.input_format == "state-csv"
    assert len(result.forecast) == 3
    assert result.flagged_flows == ()
