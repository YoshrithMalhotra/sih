from __future__ import annotations

import random
from dataclasses import asdict, dataclass

import numpy as np
import torch
from torch import Tensor, nn
from torch.utils.data import DataLoader, TensorDataset

from .features import FEATURE_NAMES
from .metrics import BinaryMetrics, binary_metrics
from .neural import NeuralWorldModel, NeuralWorldModelConfig, ProbabilisticLSTM, gaussian_state_loss
from .state import StateSequence
from .supervised import BinaryLogisticRegression
from .temporal import (
    FeatureScaler,
    TemporalBoundaries,
    TemporalWindows,
    build_temporal_windows,
    chronological_boundaries,
)


@dataclass(frozen=True)
class NeuralTrainingConfig:
    context_steps: int = 12
    horizon_steps: int = 5
    hidden_size: int = 96
    dropout: float = 0.1
    train_fraction: float = 0.7
    validation_fraction: float = 0.15
    batch_size: int = 64
    epochs: int = 80
    patience: int = 12
    learning_rate: float = 1e-3
    weight_decay: float = 1e-4
    gradient_clip: float = 1.0
    risk_loss_weight: float = 1.0
    stage_loss_weight: float = 0.5
    max_validation_fpr: float = 0.1
    seed: int = 26153
    device: str = "auto"

    def __post_init__(self) -> None:
        NeuralWorldModelConfig(
            self.context_steps, self.horizon_steps, self.hidden_size, self.dropout
        )
        if self.batch_size < 1 or self.epochs < 1 or self.patience < 1:
            raise ValueError("batch_size, epochs, and patience must be positive")
        if self.learning_rate <= 0 or self.weight_decay < 0 or self.gradient_clip <= 0:
            raise ValueError("invalid optimiser configuration")
        if self.risk_loss_weight < 0 or self.stage_loss_weight < 0:
            raise ValueError("loss weights must be non-negative")
        if not 0.0 <= self.max_validation_fpr <= 1.0:
            raise ValueError("max_validation_fpr must be between zero and one")
        if self.device not in {"auto", "cpu", "cuda"}:
            raise ValueError("device must be auto, cpu, or cuda")


@dataclass(frozen=True)
class EpochMetrics:
    epoch: int
    train_loss: float
    validation_loss: float


@dataclass(frozen=True)
class HorizonEvaluation:
    horizon: int
    risk: BinaryMetrics
    logistic_baseline: BinaryMetrics
    fixed_threshold_risk: BinaryMetrics
    fixed_threshold_logistic_baseline: BinaryMetrics
    stage_accuracy: float
    state_mae: float
    normalized_state_mae: float
    state_mae_by_feature: dict[str, float]
    brier_score: float
    risk_threshold: float
    logistic_baseline_threshold: float

    def as_dict(self) -> dict[str, object]:
        result = asdict(self)
        result["risk"] = self.risk.as_dict()
        result["logistic_baseline"] = self.logistic_baseline.as_dict()
        result["fixed_threshold_risk"] = self.fixed_threshold_risk.as_dict()
        result["fixed_threshold_logistic_baseline"] = (
            self.fixed_threshold_logistic_baseline.as_dict()
        )
        return result


@dataclass(frozen=True)
class NeuralEvaluation:
    risk: BinaryMetrics
    stage_accuracy: float
    state_mae: float
    normalized_state_mae: float
    logistic_baseline: BinaryMetrics
    fixed_threshold_risk: BinaryMetrics
    fixed_threshold_logistic_baseline: BinaryMetrics
    evaluated_samples: int
    risk_temperature: float
    risk_threshold: float
    horizons: tuple[HorizonEvaluation, ...]

    def as_dict(self) -> dict[str, object]:
        result = asdict(self)
        result["risk"] = self.risk.as_dict()
        result["logistic_baseline"] = self.logistic_baseline.as_dict()
        result["fixed_threshold_risk"] = self.fixed_threshold_risk.as_dict()
        result["fixed_threshold_logistic_baseline"] = (
            self.fixed_threshold_logistic_baseline.as_dict()
        )
        result["horizons"] = [item.as_dict() for item in self.horizons]
        return result


@dataclass(frozen=True)
class NeuralTrainingResult:
    model: NeuralWorldModel
    history: tuple[EpochMetrics, ...]
    evaluation: NeuralEvaluation
    boundaries: TemporalBoundaries


def train_neural_world_model(
    sequence: StateSequence,
    config: NeuralTrainingConfig,
) -> NeuralTrainingResult:
    _set_reproducible(config.seed)
    boundaries = chronological_boundaries(
        len(sequence.states),
        train_fraction=config.train_fraction,
        validation_fraction=config.validation_fraction,
    )
    scaler = FeatureScaler.fit(sequence.matrix[: boundaries.train_end])
    train = build_temporal_windows(
        sequence, scaler,
        context_steps=config.context_steps, horizon_steps=config.horizon_steps,
        target_start=config.context_steps, target_end=boundaries.train_end,
    )
    validation = build_temporal_windows(
        sequence, scaler,
        context_steps=config.context_steps, horizon_steps=config.horizon_steps,
        target_start=boundaries.train_end, target_end=boundaries.validation_end,
    )
    test = build_temporal_windows(
        sequence, scaler,
        context_steps=config.context_steps, horizon_steps=config.horizon_steps,
        target_start=boundaries.validation_end, target_end=boundaries.total,
    )
    device = _resolve_device(config.device)
    network = ProbabilisticLSTM(len(scaler.mean), config.hidden_size, config.dropout).to(device)
    optimiser = torch.optim.AdamW(
        network.parameters(), lr=config.learning_rate, weight_decay=config.weight_decay
    )
    positive_count = float(train.target_risk.sum())
    negative_count = float(train.target_risk.size - positive_count)
    positive_weight = torch.tensor(
        negative_count / positive_count if positive_count else 1.0,
        dtype=torch.float32,
        device=device,
    )
    risk_loss = nn.BCEWithLogitsLoss(pos_weight=positive_weight)
    stage_loss = nn.CrossEntropyLoss()
    loader = _loader(train, config.batch_size, config.seed)

    best_loss = float("inf")
    best_state: dict[str, Tensor] | None = None
    stale_epochs = 0
    history: list[EpochMetrics] = []
    for epoch in range(1, config.epochs + 1):
        network.train()
        train_total = 0.0
        train_samples = 0
        for context, states, risks, stages in loader:
            context, states = context.to(device), states.to(device)
            risks, stages = risks.to(device), stages.to(device)
            optimiser.zero_grad(set_to_none=True)
            outputs = network(context, config.horizon_steps, teacher_targets=states)
            loss = _combined_loss(outputs, states, risks, stages, risk_loss, stage_loss, config)
            loss.backward()
            nn.utils.clip_grad_norm_(network.parameters(), config.gradient_clip)
            optimiser.step()
            train_total += float(loss.detach()) * len(context)
            train_samples += len(context)
        validation_value = _validation_loss(
            network, validation, device, risk_loss, stage_loss, config
        )
        history.append(EpochMetrics(epoch, train_total / train_samples, validation_value))
        if validation_value < best_loss - 1e-6:
            best_loss = validation_value
            best_state = {name: value.detach().cpu().clone() for name, value in network.state_dict().items()}
            stale_epochs = 0
        else:
            stale_epochs += 1
            if stale_epochs >= config.patience:
                break
    if best_state is None:
        raise RuntimeError("neural training did not produce a valid checkpoint")
    network.load_state_dict(best_state)
    network.cpu()

    validation_logits = _risk_logits(network, validation)
    temperature = _fit_temperature(validation_logits, validation.target_risk[:, 0])
    validation_probabilities = 1.0 / (
        1.0 + np.exp(-np.clip(validation_logits / temperature, -40.0, 40.0))
    )
    threshold = _select_threshold(
        validation.target_risk[:, 0].astype(np.int64),
        validation_probabilities,
        config.max_validation_fpr,
    )
    model = NeuralWorldModel(
        NeuralWorldModelConfig(
            config.context_steps, config.horizon_steps, config.hidden_size, config.dropout
        ),
        scaler,
        sequence.interval,
        network=network,
        risk_temperature=temperature,
        risk_threshold=threshold,
    )
    evaluation = _evaluate(model, train, validation, test, config.max_validation_fpr)
    return NeuralTrainingResult(model, tuple(history), evaluation, boundaries)


def _combined_loss(
    outputs: tuple[Tensor, Tensor, Tensor, Tensor],
    states: Tensor,
    risks: Tensor,
    stages: Tensor,
    risk_loss: nn.BCEWithLogitsLoss,
    stage_loss: nn.CrossEntropyLoss,
    config: NeuralTrainingConfig,
) -> Tensor:
    means, log_variances, risk_logits, stage_logits = outputs
    return (
        gaussian_state_loss(means, log_variances, states)
        + config.risk_loss_weight * risk_loss(risk_logits, risks)
        + config.stage_loss_weight * stage_loss(
            stage_logits.reshape(-1, stage_logits.shape[-1]), stages.reshape(-1)
        )
    )


def _validation_loss(
    network: ProbabilisticLSTM,
    windows: TemporalWindows,
    device: torch.device,
    risk_loss: nn.BCEWithLogitsLoss,
    stage_loss: nn.CrossEntropyLoss,
    config: NeuralTrainingConfig,
) -> float:
    network.eval()
    context, states, risks, stages = _tensors(windows)
    with torch.no_grad():
        outputs = network(context.to(device), config.horizon_steps)
        loss = _combined_loss(
            outputs, states.to(device), risks.to(device), stages.to(device),
            risk_loss, stage_loss, config,
        )
    return float(loss.cpu())


def _evaluate(
    model: NeuralWorldModel,
    train: TemporalWindows,
    validation: TemporalWindows,
    test: TemporalWindows,
    max_validation_fpr: float,
) -> NeuralEvaluation:
    model.network.eval()
    context = torch.from_numpy(test.context)
    with torch.no_grad():
        means, _, risk_logits, stage_logits = model.network(context, model.config.horizon_steps)
    all_probabilities = torch.sigmoid(risk_logits / model.risk_temperature).numpy()
    all_predicted_stages = torch.argmax(stage_logits, dim=-1).numpy()
    horizon_reports: list[HorizonEvaluation] = []
    for horizon in range(model.config.horizon_steps):
        expected_horizon = test.target_risk[:, horizon].astype(np.int64)
        baseline_probabilities, baseline_threshold = _baseline_probabilities(
            train, validation, test, horizon, max_validation_fpr
        )
        physical_mean = model.scaler.inverse(means[:, horizon].numpy())
        physical_targets = model.scaler.inverse(test.target_states[:, horizon])
        per_feature_mae = np.mean(np.abs(physical_mean - physical_targets), axis=0)
        horizon_reports.append(HorizonEvaluation(
            horizon=horizon + 1,
            risk=binary_metrics(
                expected_horizon,
                all_probabilities[:, horizon],
                model.risk_threshold,
            ),
            logistic_baseline=binary_metrics(
                expected_horizon, baseline_probabilities, baseline_threshold
            ),
            fixed_threshold_risk=binary_metrics(
                expected_horizon, all_probabilities[:, horizon]
            ),
            fixed_threshold_logistic_baseline=binary_metrics(
                expected_horizon, baseline_probabilities
            ),
            stage_accuracy=float(np.mean(all_predicted_stages[:, horizon] == test.target_stages[:, horizon])),
            state_mae=float(np.mean(np.abs(physical_mean - physical_targets))),
            normalized_state_mae=float(
                np.mean(np.abs(means[:, horizon].numpy() - test.target_states[:, horizon]))
            ),
            state_mae_by_feature={
                name: float(per_feature_mae[index])
                for index, name in enumerate(FEATURE_NAMES)
            },
            brier_score=float(np.mean((all_probabilities[:, horizon] - expected_horizon) ** 2)),
            risk_threshold=model.risk_threshold,
            logistic_baseline_threshold=baseline_threshold,
        ))
    first = horizon_reports[0]
    return NeuralEvaluation(
        risk=first.risk,
        stage_accuracy=first.stage_accuracy,
        state_mae=first.state_mae,
        normalized_state_mae=first.normalized_state_mae,
        logistic_baseline=first.logistic_baseline,
        fixed_threshold_risk=first.fixed_threshold_risk,
        fixed_threshold_logistic_baseline=first.fixed_threshold_logistic_baseline,
        evaluated_samples=len(test.context),
        risk_temperature=model.risk_temperature,
        risk_threshold=model.risk_threshold,
        horizons=tuple(horizon_reports),
    )


def _baseline_probabilities(
    train: TemporalWindows,
    validation: TemporalWindows,
    test: TemporalWindows,
    horizon: int,
    max_validation_fpr: float,
) -> tuple[np.ndarray, float]:
    labels = train.target_risk[:, horizon].astype(np.int64)
    if len(np.unique(labels)) < 2:
        return np.full(len(test.context), float(labels[0]), dtype=np.float64), 0.5
    baseline = BinaryLogisticRegression().fit(
        train.context[:, -1].astype(np.float64), labels
    )
    validation_probabilities = baseline.predict_proba(
        validation.context[:, -1].astype(np.float64)
    )
    threshold = _select_threshold(
        validation.target_risk[:, horizon].astype(np.int64),
        validation_probabilities,
        max_validation_fpr,
    )
    return baseline.predict_proba(test.context[:, -1].astype(np.float64)), threshold


def _risk_logits(network: ProbabilisticLSTM, windows: TemporalWindows) -> np.ndarray:
    network.eval()
    with torch.no_grad():
        _, _, logits, _ = network(torch.from_numpy(windows.context), 1)
    return logits[:, 0].numpy()


def _fit_temperature(logits: np.ndarray, labels: np.ndarray) -> float:
    candidates = np.geomspace(0.25, 4.0, 81)
    losses = []
    for temperature in candidates:
        probabilities = 1.0 / (1.0 + np.exp(-np.clip(logits / temperature, -40.0, 40.0)))
        probabilities = np.clip(probabilities, 1e-7, 1.0 - 1e-7)
        losses.append(float(-np.mean(labels * np.log(probabilities) + (1 - labels) * np.log(1 - probabilities))))
    return float(candidates[int(np.argmin(losses))])


def _select_threshold(
    labels: np.ndarray, probabilities: np.ndarray, max_false_positive_rate: float
) -> float:
    candidates = np.unique(np.clip(probabilities, 1e-6, 1.0 - 1e-6))
    candidates = np.unique(np.append(candidates, 0.5))
    scored = [
        (threshold, binary_metrics(labels, probabilities, float(threshold)))
        for threshold in candidates
    ]
    feasible = [item for item in scored if item[1].false_positive_rate <= max_false_positive_rate]
    pool = feasible or scored
    selected = max(
        pool,
        key=lambda item: (
            item[1].f1,
            item[1].recall,
            -item[1].false_positive_rate,
            item[0],
        ),
    )
    return float(selected[0])


def _loader(windows: TemporalWindows, batch_size: int, seed: int) -> DataLoader:
    context, states, risks, stages = _tensors(windows)
    generator = torch.Generator().manual_seed(seed)
    return DataLoader(
        TensorDataset(context, states, risks, stages),
        batch_size=min(batch_size, len(context)),
        shuffle=True,
        generator=generator,
    )


def _tensors(windows: TemporalWindows) -> tuple[Tensor, Tensor, Tensor, Tensor]:
    return (
        torch.from_numpy(windows.context),
        torch.from_numpy(windows.target_states),
        torch.from_numpy(windows.target_risk),
        torch.from_numpy(windows.target_stages),
    )


def _resolve_device(requested: str) -> torch.device:
    if requested == "cuda" and not torch.cuda.is_available():
        raise RuntimeError("CUDA was requested but is unavailable")
    return torch.device("cuda" if requested == "cuda" or requested == "auto" and torch.cuda.is_available() else "cpu")


def _set_reproducible(seed: int) -> None:
    random.seed(seed)
    np.random.seed(seed)
    torch.manual_seed(seed)
    if torch.cuda.is_available():
        torch.cuda.manual_seed_all(seed)
    torch.use_deterministic_algorithms(True)
