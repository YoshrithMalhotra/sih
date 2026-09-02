from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

import numpy as np

from attack_forecasting.demo_data import write_synthetic_demo
from attack_forecasting.evaluation import train_and_evaluate
from attack_forecasting.features import FEATURE_INDEX, FEATURE_NAMES
from attack_forecasting.io import load_state_csv
from attack_forecasting.metrics import binary_metrics
from attack_forecasting.state import NetworkState, StateSequence
from attack_forecasting.supervised import CalibratedRiskStageModel

START = datetime(2026, 1, 1, tzinfo=UTC)


def labeled_sequence(count: int = 40) -> StateSequence:
    states = []
    stages = ("Reconnaissance", "Lateral Movement", "Exfiltration")
    for step in range(count):
        attacked = step % 4 in (2, 3)
        values = np.ones(len(FEATURE_NAMES), dtype=np.float64)
        values += step * 0.02
        values[FEATURE_INDEX["scan_score"]] = 5.0 + step * 0.1 if attacked else 0.1
        values[FEATURE_INDEX["syn_ratio"]] = 0.9 if attacked else 0.1
        values[FEATURE_INDEX["bytes_total"]] = 1000.0 + step if attacked else 20.0 + step
        stage = stages[(step // 4) % len(stages)] if attacked else None
        states.append(NetworkState(START + timedelta(minutes=step), values, stage))
    return StateSequence(tuple(states))


def test_binary_metrics_include_required_sih_measures() -> None:
    result = binary_metrics(
        np.array([1, 1, 0, 0]),
        np.array([0.9, 0.4, 0.8, 0.1]),
    )

    assert result.precision == 0.5
    assert result.recall == 0.5
    assert result.f1 == 0.5
    assert result.false_positive_rate == 0.5


def test_risk_model_uses_later_training_windows_only_for_calibration() -> None:
    model = CalibratedRiskStageModel(max_iterations=100).fit(labeled_sequence(30))

    assert model.boundary_ is not None
    assert model.boundary_.development_size == 24
    assert model.boundary_.calibration_size == 6
    assert model.boundary_.calibrated


def test_learned_risk_model_round_trips_weights(tmp_path: Path) -> None:
    sequence = labeled_sequence(30)
    model = CalibratedRiskStageModel(max_iterations=100).fit(sequence)
    expected = model.predict(sequence.states[-1].values)
    weights = tmp_path / "risk.npz"

    model.save(weights)
    restored = CalibratedRiskStageModel.load(weights)
    actual = restored.predict(sequence.states[-1].values)

    assert actual.infiltration_probability == expected.infiltration_probability
    assert actual.predicted_stage == expected.predicted_stage
    assert actual.driving_features == expected.driving_features


def test_experiment_keeps_test_windows_strictly_after_training() -> None:
    experiment = train_and_evaluate(labeled_sequence(), max_iterations=100)

    assert experiment.report.train_end < experiment.report.test_start
    assert experiment.report.test_transitions == 10
    assert experiment.report.proposed.support == 10
    assert experiment.report.logistic_baseline.support == 10
    assert experiment.report.calibration_applied


def test_synthetic_demo_is_an_executable_training_input(tmp_path: Path) -> None:
    source = tmp_path / "synthetic.csv"
    write_synthetic_demo(source, windows=48)

    sequence = load_state_csv(source)
    experiment = train_and_evaluate(sequence, max_iterations=50)

    assert len(sequence.states) == 48
    assert experiment.report.test_transitions == 12
