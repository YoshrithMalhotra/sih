from __future__ import annotations

from dataclasses import asdict, dataclass
from datetime import datetime

import numpy as np

from .labels import canonical_stage, is_attack
from .metrics import BinaryMetrics, binary_metrics
from .state import StateSequence
from .supervised import BinaryLogisticRegression, CalibratedRiskStageModel
from .world_model import LinearWorldModel


@dataclass(frozen=True)
class EvaluationReport:
    train_end: datetime
    test_start: datetime
    test_transitions: int
    proposed: BinaryMetrics
    logistic_baseline: BinaryMetrics
    attack_stage_accuracy: float
    calibration_applied: bool

    def as_dict(self) -> dict[str, object]:
        result = asdict(self)
        result["train_end"] = self.train_end.isoformat()
        result["test_start"] = self.test_start.isoformat()
        return result


@dataclass(frozen=True)
class TrainedExperiment:
    world_model: LinearWorldModel
    risk_model: CalibratedRiskStageModel
    logistic_baseline: BinaryLogisticRegression
    report: EvaluationReport


def train_and_evaluate(
    sequence: StateSequence,
    *,
    train_fraction: float = 0.75,
    ridge: float = 1e-3,
    learning_rate: float = 0.1,
    max_iterations: int = 2000,
    l2: float = 1e-3,
    calibration_fraction: float = 0.2,
    threshold: float = 0.5,
) -> TrainedExperiment:
    """Train chronologically and compare one-step forecasts on future windows."""
    if not 0.5 <= train_fraction <= 0.9:
        raise ValueError("train_fraction must be between 0.5 and 0.9")
    split = int(len(sequence.states) * train_fraction)
    if split < 6 or len(sequence.states) - split < 2:
        raise ValueError("evaluation requires at least six train and two test states")

    train_sequence = StateSequence(sequence.states[:split])
    world_model = LinearWorldModel(ridge=ridge).fit(train_sequence)
    risk_model = CalibratedRiskStageModel(
        learning_rate=learning_rate,
        max_iterations=max_iterations,
        l2=l2,
        calibration_fraction=calibration_fraction,
    ).fit(train_sequence)

    train_labels = np.array(
        [is_attack(state.attack_stage) for state in train_sequence.states], dtype=np.int64
    )
    logistic_baseline = BinaryLogisticRegression(
        learning_rate=learning_rate, max_iterations=max_iterations, l2=l2
    ).fit(train_sequence.matrix[:-1], train_labels[1:])

    origins = sequence.states[split - 1 : -1]
    targets = sequence.states[split:]
    expected = np.array([is_attack(state.attack_stage) for state in targets], dtype=np.int64)
    baseline_features = np.stack([state.values for state in origins])
    baseline_probabilities = logistic_baseline.predict_proba(baseline_features)

    forecast_probabilities: list[float] = []
    predicted_stages: list[str] = []
    for origin in origins:
        predicted_state, _ = world_model.predict_next(origin.values)
        readout = risk_model.predict(predicted_state)
        forecast_probabilities.append(readout.infiltration_probability)
        predicted_stages.append(readout.predicted_stage)

    actual_attack_stages = [canonical_stage(state.attack_stage) for state in targets]
    stage_pairs = [
        (predicted, actual)
        for predicted, actual in zip(predicted_stages, actual_attack_stages, strict=True)
        if actual is not None
    ]
    stage_accuracy = (
        sum(predicted == actual for predicted, actual in stage_pairs) / len(stage_pairs)
        if stage_pairs
        else 0.0
    )
    assert risk_model.boundary_ is not None
    report = EvaluationReport(
        train_end=train_sequence.states[-1].timestamp,
        test_start=targets[0].timestamp,
        test_transitions=len(targets),
        proposed=binary_metrics(expected, np.array(forecast_probabilities), threshold),
        logistic_baseline=binary_metrics(expected, baseline_probabilities, threshold),
        attack_stage_accuracy=stage_accuracy,
        calibration_applied=risk_model.boundary_.calibrated,
    )
    return TrainedExperiment(world_model, risk_model, logistic_baseline, report)
