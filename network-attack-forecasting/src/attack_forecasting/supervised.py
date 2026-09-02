from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

import numpy as np
from numpy.typing import NDArray

from .features import FEATURE_NAMES
from .labels import canonical_stage, is_attack
from .risk import RiskReadout
from .state import StateSequence

FloatMatrix = NDArray[np.float64]


def _sigmoid(values: NDArray[np.float64]) -> NDArray[np.float64]:
    clipped = np.clip(values, -40.0, 40.0)
    return 1.0 / (1.0 + np.exp(-clipped))


class BinaryLogisticRegression:
    """Small deterministic NumPy logistic baseline for offline operation."""

    def __init__(
        self,
        learning_rate: float = 0.1,
        max_iterations: int = 2000,
        l2: float = 1e-3,
    ) -> None:
        if learning_rate <= 0 or max_iterations < 1 or l2 < 0:
            raise ValueError("invalid logistic-regression hyperparameters")
        self.learning_rate = learning_rate
        self.max_iterations = max_iterations
        self.l2 = l2
        self.mean_: NDArray[np.float64] | None = None
        self.scale_: NDArray[np.float64] | None = None
        self.weight_: NDArray[np.float64] | None = None
        self.bias_: float | None = None

    def fit(self, features: FloatMatrix, labels: NDArray[np.int64]) -> BinaryLogisticRegression:
        features, labels = _validate_supervised(features, labels)
        if len(np.unique(labels)) != 2:
            raise ValueError("logistic regression requires both benign and attack examples")
        self.mean_ = features.mean(axis=0)
        self.scale_ = np.where(features.std(axis=0) < 1e-8, 1.0, features.std(axis=0))
        normalized = (features - self.mean_) / self.scale_
        self.weight_ = np.zeros(features.shape[1], dtype=np.float64)
        positive_rate = np.clip(labels.mean(), 1e-6, 1.0 - 1e-6)
        self.bias_ = float(np.log(positive_rate / (1.0 - positive_rate)))

        for _ in range(self.max_iterations):
            probabilities = _sigmoid(normalized @ self.weight_ + self.bias_)
            error = probabilities - labels
            weight_gradient = normalized.T @ error / len(labels) + self.l2 * self.weight_
            bias_gradient = float(error.mean())
            self.weight_ -= self.learning_rate * weight_gradient
            self.bias_ -= self.learning_rate * bias_gradient
        return self

    def decision_function(self, features: FloatMatrix) -> NDArray[np.float64]:
        mean, scale, weight, bias = self._parameters()
        matrix = _as_feature_matrix(features, len(weight))
        return (matrix - mean) / scale @ weight + bias

    def predict_proba(self, features: FloatMatrix) -> NDArray[np.float64]:
        return _sigmoid(self.decision_function(features))

    def _parameters(
        self,
    ) -> tuple[NDArray[np.float64], NDArray[np.float64], NDArray[np.float64], float]:
        if self.mean_ is None or self.scale_ is None or self.weight_ is None or self.bias_ is None:
            raise RuntimeError("fit logistic regression before prediction")
        return self.mean_, self.scale_, self.weight_, self.bias_


class SoftmaxRegression:
    def __init__(self, learning_rate: float = 0.1, max_iterations: int = 2000, l2: float = 1e-3):
        self.learning_rate = learning_rate
        self.max_iterations = max_iterations
        self.l2 = l2
        self.classes_: tuple[str, ...] | None = None
        self.mean_: NDArray[np.float64] | None = None
        self.scale_: NDArray[np.float64] | None = None
        self.weight_: NDArray[np.float64] | None = None
        self.bias_: NDArray[np.float64] | None = None

    def fit(self, features: FloatMatrix, labels: list[str]) -> SoftmaxRegression:
        features = np.asarray(features, dtype=np.float64)
        if features.ndim != 2 or len(features) != len(labels) or not len(labels):
            raise ValueError("stage features and labels must be non-empty and aligned")
        classes = tuple(dict.fromkeys(labels))
        if len(classes) < 2:
            raise ValueError("stage model requires at least two observed attack stages")
        targets = np.array([classes.index(label) for label in labels], dtype=np.int64)
        self.classes_ = classes
        self.mean_ = features.mean(axis=0)
        self.scale_ = np.where(features.std(axis=0) < 1e-8, 1.0, features.std(axis=0))
        normalized = (features - self.mean_) / self.scale_
        self.weight_ = np.zeros((features.shape[1], len(classes)), dtype=np.float64)
        self.bias_ = np.zeros(len(classes), dtype=np.float64)
        one_hot = np.eye(len(classes), dtype=np.float64)[targets]

        for _ in range(self.max_iterations):
            logits = normalized @ self.weight_ + self.bias_
            logits -= logits.max(axis=1, keepdims=True)
            probabilities = np.exp(logits)
            probabilities /= probabilities.sum(axis=1, keepdims=True)
            error = probabilities - one_hot
            self.weight_ -= self.learning_rate * (
                normalized.T @ error / len(labels) + self.l2 * self.weight_
            )
            self.bias_ -= self.learning_rate * error.mean(axis=0)
        return self

    def predict(self, features: FloatMatrix) -> list[str]:
        if any(value is None for value in (self.classes_, self.mean_, self.scale_, self.weight_, self.bias_)):
            raise RuntimeError("fit stage model before prediction")
        assert self.classes_ is not None and self.mean_ is not None and self.scale_ is not None
        assert self.weight_ is not None and self.bias_ is not None
        matrix = _as_feature_matrix(features, self.weight_.shape[0])
        indices = np.argmax((matrix - self.mean_) / self.scale_ @ self.weight_ + self.bias_, axis=1)
        return [self.classes_[index] for index in indices]


@dataclass(frozen=True)
class TemporalTrainingBoundary:
    development_size: int
    calibration_size: int
    calibrated: bool


class CalibratedRiskStageModel:
    """Learned risk/stage readout with a chronologically held-out calibrator."""

    def __init__(
        self,
        learning_rate: float = 0.1,
        max_iterations: int = 2000,
        l2: float = 1e-3,
        calibration_fraction: float = 0.2,
    ) -> None:
        if not 0.1 <= calibration_fraction <= 0.4:
            raise ValueError("calibration_fraction must be between 0.1 and 0.4")
        self.learning_rate = learning_rate
        self.max_iterations = max_iterations
        self.l2 = l2
        self.calibration_fraction = calibration_fraction
        self.risk_model = BinaryLogisticRegression(learning_rate, max_iterations, l2)
        self.calibrator: BinaryLogisticRegression | None = None
        self.stage_model = SoftmaxRegression(learning_rate, max_iterations, l2)
        self.boundary_: TemporalTrainingBoundary | None = None

    def fit(self, sequence: StateSequence) -> CalibratedRiskStageModel:
        labels = np.array([is_attack(state.attack_stage) for state in sequence.states], dtype=np.int64)
        stages = [canonical_stage(state.attack_stage) for state in sequence.states]
        cut = int(len(sequence.states) * (1.0 - self.calibration_fraction))
        if cut < 4 or len(sequence.states) - cut < 2:
            raise ValueError("risk calibration requires at least six chronological states")

        development_features = sequence.matrix[:cut]
        development_labels = labels[:cut]
        self.risk_model.fit(development_features, development_labels)

        calibration_features = sequence.matrix[cut:]
        calibration_labels = labels[cut:]
        calibrated = len(np.unique(calibration_labels)) == 2
        if calibrated:
            logits = self.risk_model.decision_function(calibration_features).reshape(-1, 1)
            self.calibrator = BinaryLogisticRegression(
                self.learning_rate, self.max_iterations, self.l2
            ).fit(logits, calibration_labels)

        attack_indices = [index for index, stage in enumerate(stages[:cut]) if stage is not None]
        self.stage_model.fit(
            development_features[attack_indices],
            [stages[index] for index in attack_indices if stages[index] is not None],
        )
        self.boundary_ = TemporalTrainingBoundary(cut, len(sequence.states) - cut, calibrated)
        return self

    def predict_proba(self, features: FloatMatrix) -> NDArray[np.float64]:
        logits = self.risk_model.decision_function(features)
        if self.calibrator is None:
            return _sigmoid(logits)
        return self.calibrator.predict_proba(logits.reshape(-1, 1))

    def predict(self, values: NDArray[np.float64]) -> RiskReadout:
        vector = np.asarray(values, dtype=np.float64)
        probability = float(self.predict_proba(vector.reshape(1, -1))[0])
        stage = self.stage_model.predict(vector.reshape(1, -1))[0]
        mean, scale, weight, _ = self.risk_model._parameters()
        contributions = np.abs((vector - mean) / scale * weight)
        top = np.argsort(contributions)[::-1][:3]
        driving = tuple(FEATURE_NAMES[index] for index in top)
        return RiskReadout(probability, stage, driving)

    def save(self, path: str | Path) -> None:
        if self.boundary_ is None:
            raise RuntimeError("fit risk/stage model before saving")
        risk_mean, risk_scale, risk_weight, risk_bias = self.risk_model._parameters()
        stage = self.stage_model
        if any(value is None for value in (stage.classes_, stage.mean_, stage.scale_, stage.weight_, stage.bias_)):
            raise RuntimeError("fit stage model before saving")
        payload: dict[str, object] = {
            "metadata": np.array(json.dumps({
                "version": 1,
                "calibrated": self.boundary_.calibrated,
                "learning_rate": self.learning_rate,
                "max_iterations": self.max_iterations,
                "l2": self.l2,
                "calibration_fraction": self.calibration_fraction,
            })),
            "risk_mean": risk_mean,
            "risk_scale": risk_scale,
            "risk_weight": risk_weight,
            "risk_bias": np.array(risk_bias),
            "stage_classes": np.array(stage.classes_),
            "stage_mean": stage.mean_,
            "stage_scale": stage.scale_,
            "stage_weight": stage.weight_,
            "stage_bias": stage.bias_,
        }
        if self.calibrator is not None:
            cal_mean, cal_scale, cal_weight, cal_bias = self.calibrator._parameters()
            payload.update(cal_mean=cal_mean, cal_scale=cal_scale, cal_weight=cal_weight, cal_bias=np.array(cal_bias))
        destination = Path(path)
        destination.parent.mkdir(parents=True, exist_ok=True)
        np.savez_compressed(destination, **payload)

    @classmethod
    def load(cls, path: str | Path) -> CalibratedRiskStageModel:
        with np.load(Path(path), allow_pickle=False) as data:
            metadata = json.loads(str(data["metadata"]))
            model = cls(
                learning_rate=float(metadata["learning_rate"]),
                max_iterations=int(metadata["max_iterations"]),
                l2=float(metadata["l2"]),
                calibration_fraction=float(metadata["calibration_fraction"]),
            )
            model.risk_model.mean_ = data["risk_mean"].copy()
            model.risk_model.scale_ = data["risk_scale"].copy()
            model.risk_model.weight_ = data["risk_weight"].copy()
            model.risk_model.bias_ = float(data["risk_bias"])
            model.stage_model.classes_ = tuple(str(value) for value in data["stage_classes"])
            model.stage_model.mean_ = data["stage_mean"].copy()
            model.stage_model.scale_ = data["stage_scale"].copy()
            model.stage_model.weight_ = data["stage_weight"].copy()
            model.stage_model.bias_ = data["stage_bias"].copy()
            calibrated = bool(metadata["calibrated"])
            if calibrated:
                model.calibrator = BinaryLogisticRegression(
                    model.learning_rate, model.max_iterations, model.l2
                )
                model.calibrator.mean_ = data["cal_mean"].copy()
                model.calibrator.scale_ = data["cal_scale"].copy()
                model.calibrator.weight_ = data["cal_weight"].copy()
                model.calibrator.bias_ = float(data["cal_bias"])
            model.boundary_ = TemporalTrainingBoundary(0, 0, calibrated)
        return model


def _validate_supervised(
    features: FloatMatrix, labels: NDArray[np.int64]
) -> tuple[FloatMatrix, NDArray[np.int64]]:
    features = np.asarray(features, dtype=np.float64)
    labels = np.asarray(labels, dtype=np.int64)
    if features.ndim != 2 or labels.ndim != 1 or len(features) != len(labels) or not len(labels):
        raise ValueError("features and labels must be non-empty and aligned")
    if not np.all(np.isfinite(features)) or not np.all(np.isin(labels, (0, 1))):
        raise ValueError("training data must contain finite features and binary labels")
    return features, labels


def _as_feature_matrix(features: FloatMatrix, feature_count: int) -> FloatMatrix:
    matrix = np.asarray(features, dtype=np.float64)
    if matrix.ndim != 2 or matrix.shape[1] != feature_count:
        raise ValueError(f"expected feature matrix with {feature_count} columns")
    if not np.all(np.isfinite(matrix)):
        raise ValueError("features must be finite")
    return matrix
