from __future__ import annotations

from dataclasses import dataclass

import numpy as np
from numpy.typing import NDArray

from .labels import ATTACK_STAGES, canonical_stage, is_attack
from .state import StateSequence


@dataclass(frozen=True)
class FeatureScaler:
    mean: NDArray[np.float64]
    scale: NDArray[np.float64]

    @classmethod
    def fit(cls, matrix: NDArray[np.float64]) -> FeatureScaler:
        matrix = np.asarray(matrix, dtype=np.float64)
        if matrix.ndim != 2 or len(matrix) < 2:
            raise ValueError("feature scaler requires at least two state rows")
        mean = matrix.mean(axis=0)
        standard_deviation = matrix.std(axis=0)
        return cls(mean, np.where(standard_deviation < 1e-8, 1.0, standard_deviation))

    def transform(self, matrix: NDArray[np.float64]) -> NDArray[np.float64]:
        return (np.asarray(matrix, dtype=np.float64) - self.mean) / self.scale

    def inverse(self, matrix: NDArray[np.float64]) -> NDArray[np.float64]:
        return np.asarray(matrix, dtype=np.float64) * self.scale + self.mean


@dataclass(frozen=True)
class TemporalBoundaries:
    train_end: int
    validation_end: int
    total: int

    def __post_init__(self) -> None:
        if not 0 < self.train_end < self.validation_end < self.total:
            raise ValueError("temporal boundaries must define non-empty ordered partitions")


@dataclass(frozen=True)
class TemporalWindows:
    context: NDArray[np.float32]
    target_states: NDArray[np.float32]
    target_risk: NDArray[np.float32]
    target_stages: NDArray[np.int64]
    target_indices: NDArray[np.int64]

    def __post_init__(self) -> None:
        sample_count = len(self.context)
        if self.context.ndim != 3 or self.target_states.ndim != 3:
            raise ValueError("temporal context and targets must be rank-three tensors")
        if self.target_risk.shape != self.target_states.shape[:2]:
            raise ValueError("risk targets must align with state targets")
        if self.target_stages.shape != self.target_states.shape[:2]:
            raise ValueError("stage targets must align with state targets")
        if len(self.target_indices) != sample_count:
            raise ValueError("target indices must align with temporal samples")


def chronological_boundaries(
    state_count: int,
    *,
    train_fraction: float = 0.7,
    validation_fraction: float = 0.15,
) -> TemporalBoundaries:
    if not 0.5 <= train_fraction <= 0.85:
        raise ValueError("train_fraction must be between 0.5 and 0.85")
    if not 0.1 <= validation_fraction <= 0.25 or train_fraction + validation_fraction >= 0.95:
        raise ValueError("validation_fraction produces an invalid temporal split")
    train_end = int(state_count * train_fraction)
    validation_end = int(state_count * (train_fraction + validation_fraction))
    return TemporalBoundaries(train_end, validation_end, state_count)


def build_temporal_windows(
    sequence: StateSequence,
    scaler: FeatureScaler,
    *,
    context_steps: int,
    horizon_steps: int,
    target_start: int,
    target_end: int,
) -> TemporalWindows:
    """Create samples whose targets stay entirely inside [target_start, target_end)."""
    if context_steps < 2 or horizon_steps < 1:
        raise ValueError("context_steps must be >=2 and horizon_steps must be >=1")
    first_target = max(target_start, context_steps)
    last_target = target_end - horizon_steps
    if first_target > last_target:
        raise ValueError("partition is too short for the configured context and horizon")

    scaled = scaler.transform(sequence.matrix)
    binary_labels = np.array([is_attack(state.attack_stage) for state in sequence.states])
    stage_labels = np.array([_stage_index(state.attack_stage) for state in sequence.states])
    contexts: list[NDArray[np.float64]] = []
    targets: list[NDArray[np.float64]] = []
    risks: list[NDArray[np.int64]] = []
    stages: list[NDArray[np.int64]] = []
    indices: list[int] = []
    for index in range(first_target, last_target + 1):
        contexts.append(scaled[index - context_steps : index])
        targets.append(scaled[index : index + horizon_steps])
        risks.append(binary_labels[index : index + horizon_steps])
        stages.append(stage_labels[index : index + horizon_steps])
        indices.append(index)
    return TemporalWindows(
        context=np.asarray(contexts, dtype=np.float32),
        target_states=np.asarray(targets, dtype=np.float32),
        target_risk=np.asarray(risks, dtype=np.float32),
        target_stages=np.asarray(stages, dtype=np.int64),
        target_indices=np.asarray(indices, dtype=np.int64),
    )


def _stage_index(value: str | None) -> int:
    stage = canonical_stage(value)
    return 0 if stage is None else ATTACK_STAGES.index(stage) + 1
