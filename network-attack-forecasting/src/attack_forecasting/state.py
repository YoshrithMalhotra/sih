from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta
from itertools import pairwise

import numpy as np
from numpy.typing import NDArray

from .features import FEATURE_NAMES

FloatVector = NDArray[np.float64]


@dataclass(frozen=True)
class NetworkState:
    timestamp: datetime
    values: FloatVector
    attack_stage: str | None = None
    attack_family: str | None = None
    dataset_id: str | None = None

    def __post_init__(self) -> None:
        if self.timestamp.tzinfo is None or self.timestamp.utcoffset() is None:
            raise ValueError("network-state timestamps must include a timezone")
        values = np.asarray(self.values, dtype=np.float64)
        if values.shape != (len(FEATURE_NAMES),):
            raise ValueError(f"expected {len(FEATURE_NAMES)} features, got shape {values.shape}")
        if not np.all(np.isfinite(values)):
            raise ValueError("network-state features must all be finite")
        object.__setattr__(self, "values", values)


@dataclass(frozen=True)
class StateSequence:
    states: tuple[NetworkState, ...]

    def __post_init__(self) -> None:
        if len(self.states) < 2:
            raise ValueError("a temporal sequence requires at least two network states")
        for previous, current in pairwise(self.states):
            if current.timestamp <= previous.timestamp:
                raise ValueError("network-state timestamps must be strictly increasing")

    @property
    def matrix(self) -> NDArray[np.float64]:
        return np.stack([state.values for state in self.states])

    @property
    def interval(self) -> timedelta:
        seconds = [
            (current.timestamp - previous.timestamp).total_seconds()
            for previous, current in pairwise(self.states)
        ]
        return timedelta(seconds=float(np.median(seconds)))
