from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path

import numpy as np
from numpy.typing import NDArray

from .risk import read_risk
from .state import FloatVector, NetworkState, StateSequence
from .supervised import CalibratedRiskStageModel


@dataclass(frozen=True)
class ForecastStep:
    step: int
    timestamp: datetime
    state_mean: FloatVector
    state_uncertainty: FloatVector
    infiltration_probability: float
    predicted_stage: str
    driving_features: tuple[str, ...]


class LinearWorldModel:
    """Ridge-regularised one-step dynamics baseline with recursive rollout."""

    def __init__(
        self,
        ridge: float = 1e-3,
        risk_model: CalibratedRiskStageModel | None = None,
    ) -> None:
        if ridge < 0:
            raise ValueError("ridge must be non-negative")
        self.ridge = ridge
        self.risk_model = risk_model
        self._coefficient: NDArray[np.float64] | None = None
        self._mean: NDArray[np.float64] | None = None
        self._scale: NDArray[np.float64] | None = None
        self._residual_scale: NDArray[np.float64] | None = None
        self._interval: timedelta | None = None

    def fit(self, sequence: StateSequence) -> LinearWorldModel:
        if len(sequence.states) < 3:
            raise ValueError("fitting transition dynamics requires at least three states")

        matrix = sequence.matrix
        inputs, targets = matrix[:-1], matrix[1:]
        mean = inputs.mean(axis=0)
        scale = inputs.std(axis=0)
        scale = np.where(scale < 1e-8, 1.0, scale)
        normalized_inputs = (inputs - mean) / scale
        normalized_targets = (targets - mean) / scale
        design = np.column_stack([normalized_inputs, np.ones(len(normalized_inputs))])

        penalty = np.eye(design.shape[1]) * self.ridge
        penalty[-1, -1] = 0.0
        coefficient = np.linalg.solve(design.T @ design + penalty, design.T @ normalized_targets)
        fitted_targets = (design @ coefficient) * scale + mean

        self._coefficient = coefficient
        self._mean = mean
        self._scale = scale
        self._residual_scale = np.maximum((targets - fitted_targets).std(axis=0), 1e-6)
        self._interval = sequence.interval
        return self

    def _require_fit(self) -> tuple[NDArray[np.float64], ...]:
        values = (self._coefficient, self._mean, self._scale, self._residual_scale)
        if any(value is None for value in values) or self._interval is None:
            raise RuntimeError("fit the world model before prediction")
        return values  # type: ignore[return-value]

    def predict_next(self, values: NDArray[np.float64]) -> tuple[FloatVector, FloatVector]:
        coefficient, mean, scale, residual_scale = self._require_fit()
        normalized = (np.asarray(values, dtype=np.float64) - mean) / scale
        design = np.append(normalized, 1.0)
        prediction = (design @ coefficient) * scale + mean
        return prediction, residual_scale

    def rollout(self, initial: NetworkState, steps: int) -> tuple[ForecastStep, ...]:
        if steps < 1:
            raise ValueError("rollout steps must be at least one")
        _, mean, scale, residual_scale = self._require_fit()
        assert self._interval is not None

        current = initial.values
        forecast: list[ForecastStep] = []
        for step in range(1, steps + 1):
            current, _ = self.predict_next(current)
            risk = (
                self.risk_model.predict(current)
                if self.risk_model is not None
                else read_risk(current, mean, scale)
            )
            forecast.append(
                ForecastStep(
                    step=step,
                    timestamp=initial.timestamp + self._interval * step,
                    state_mean=current.copy(),
                    state_uncertainty=residual_scale * np.sqrt(step),
                    infiltration_probability=risk.infiltration_probability,
                    predicted_stage=risk.predicted_stage,
                    driving_features=risk.driving_features,
                )
            )
        return tuple(forecast)

    def save(self, path: str | Path) -> None:
        coefficient, mean, scale, residual_scale = self._require_fit()
        assert self._interval is not None
        destination = Path(path)
        destination.parent.mkdir(parents=True, exist_ok=True)
        np.savez_compressed(
            destination,
            ridge=np.array(self.ridge),
            coefficient=coefficient,
            mean=mean,
            scale=scale,
            residual_scale=residual_scale,
            interval_seconds=np.array(self._interval.total_seconds()),
        )

    @classmethod
    def load(
        cls,
        path: str | Path,
        risk_model: CalibratedRiskStageModel | None = None,
    ) -> LinearWorldModel:
        with np.load(Path(path), allow_pickle=False) as data:
            model = cls(ridge=float(data["ridge"]), risk_model=risk_model)
            model._coefficient = data["coefficient"].copy()
            model._mean = data["mean"].copy()
            model._scale = data["scale"].copy()
            model._residual_scale = data["residual_scale"].copy()
            model._interval = timedelta(seconds=float(data["interval_seconds"]))
        return model
