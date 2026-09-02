from __future__ import annotations

from dataclasses import asdict, dataclass

import numpy as np
from numpy.typing import NDArray


@dataclass(frozen=True)
class BinaryMetrics:
    precision: float
    recall: float
    f1: float
    false_positive_rate: float
    support: int

    def as_dict(self) -> dict[str, float | int]:
        return asdict(self)


def binary_metrics(
    expected: NDArray[np.int64],
    probabilities: NDArray[np.float64],
    threshold: float = 0.5,
) -> BinaryMetrics:
    expected = np.asarray(expected, dtype=np.int64)
    probabilities = np.asarray(probabilities, dtype=np.float64)
    if expected.ndim != 1 or probabilities.shape != expected.shape:
        raise ValueError("expected labels and probabilities must be equally sized vectors")
    if not 0.0 < threshold < 1.0:
        raise ValueError("threshold must be between zero and one")
    if not np.all(np.isin(expected, (0, 1))):
        raise ValueError("expected labels must be binary")
    if not np.all(np.isfinite(probabilities)):
        raise ValueError("probabilities must be finite")

    predicted = probabilities >= threshold
    positive = expected == 1
    negative = ~positive
    true_positive = int(np.sum(predicted & positive))
    false_positive = int(np.sum(predicted & negative))
    false_negative = int(np.sum(~predicted & positive))
    true_negative = int(np.sum(~predicted & negative))

    precision = _safe_ratio(true_positive, true_positive + false_positive)
    recall = _safe_ratio(true_positive, true_positive + false_negative)
    f1 = _safe_ratio(2.0 * precision * recall, precision + recall)
    false_positive_rate = _safe_ratio(false_positive, false_positive + true_negative)
    return BinaryMetrics(precision, recall, f1, false_positive_rate, len(expected))


def _safe_ratio(numerator: float, denominator: float) -> float:
    return numerator / denominator if denominator else 0.0
