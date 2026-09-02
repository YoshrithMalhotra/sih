from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta
from pathlib import Path

import numpy as np
import torch
from numpy.typing import NDArray
from torch import Tensor, nn

from .features import FEATURE_NAMES
from .labels import ATTACK_STAGES
from .temporal import FeatureScaler

ARTIFACT_VERSION = 1
STAGE_CLASSES = ("Benign", *ATTACK_STAGES)


@dataclass(frozen=True)
class NeuralWorldModelConfig:
    context_steps: int = 12
    horizon_steps: int = 5
    hidden_size: int = 96
    dropout: float = 0.1

    def __post_init__(self) -> None:
        if self.context_steps < 2 or self.horizon_steps < 1 or self.hidden_size < 8:
            raise ValueError("invalid neural world-model dimensions")
        if not 0.0 <= self.dropout < 0.8:
            raise ValueError("dropout must be in [0, 0.8)")


@dataclass(frozen=True)
class NeuralForecastStep:
    step: int
    timestamp: datetime
    state_mean: NDArray[np.float64]
    state_std: NDArray[np.float64]
    infiltration_probability: float
    alert: bool
    predicted_stage: str
    stage_probabilities: dict[str, float]
    driving_features: tuple[str, ...]
    feature_attributions: dict[str, float]


class ProbabilisticLSTM(nn.Module):
    """Autoregressive state-transition model with probabilistic and task heads."""

    def __init__(self, feature_count: int, hidden_size: int, dropout: float) -> None:
        super().__init__()
        self.feature_count = feature_count
        self.hidden_size = hidden_size
        self.encoder = nn.LSTM(feature_count, hidden_size, batch_first=True)
        self.decoder = nn.LSTMCell(feature_count, hidden_size)
        self.dropout = nn.Dropout(dropout)
        self.state_head = nn.Linear(hidden_size, feature_count * 2)
        self.risk_head = nn.Linear(hidden_size, 1)
        self.stage_head = nn.Linear(hidden_size, len(STAGE_CLASSES))

    def forward(
        self,
        context: Tensor,
        horizon_steps: int,
        teacher_targets: Tensor | None = None,
    ) -> tuple[Tensor, Tensor, Tensor, Tensor]:
        if context.ndim != 3 or context.shape[-1] != self.feature_count:
            raise ValueError("context tensor has the wrong shape")
        if horizon_steps < 1:
            raise ValueError("horizon_steps must be positive")
        _, (hidden_stack, cell_stack) = self.encoder(context)
        hidden, cell = hidden_stack[-1], cell_stack[-1]
        current = context[:, -1]
        means: list[Tensor] = []
        log_variances: list[Tensor] = []
        risk_logits: list[Tensor] = []
        stage_logits: list[Tensor] = []
        for step in range(horizon_steps):
            hidden, cell = self.decoder(current, (hidden, cell))
            representation = self.dropout(hidden)
            state_parameters = self.state_head(representation)
            delta, log_variance = state_parameters.chunk(2, dim=-1)
            mean = current + delta
            means.append(mean)
            log_variances.append(log_variance.clamp(-8.0, 6.0))
            risk_logits.append(self.risk_head(representation).squeeze(-1))
            stage_logits.append(self.stage_head(representation))
            current = teacher_targets[:, step] if teacher_targets is not None else mean
        return (
            torch.stack(means, dim=1),
            torch.stack(log_variances, dim=1),
            torch.stack(risk_logits, dim=1),
            torch.stack(stage_logits, dim=1),
        )


class NeuralWorldModel:
    def __init__(
        self,
        config: NeuralWorldModelConfig,
        scaler: FeatureScaler,
        interval: timedelta,
        network: ProbabilisticLSTM | None = None,
        risk_temperature: float = 1.0,
        risk_threshold: float = 0.5,
    ) -> None:
        if interval.total_seconds() <= 0:
            raise ValueError("forecast interval must be positive")
        self.config = config
        self.scaler = scaler
        self.interval = interval
        if risk_temperature <= 0:
            raise ValueError("risk temperature must be positive")
        self.risk_temperature = risk_temperature
        if not 0.0 < risk_threshold < 1.0:
            raise ValueError("risk threshold must be between zero and one")
        self.risk_threshold = risk_threshold
        self.network = network or ProbabilisticLSTM(
            len(FEATURE_NAMES), config.hidden_size, config.dropout
        )

    def forecast(
        self,
        context: NDArray[np.float64],
        *,
        initial_timestamp: datetime,
        steps: int | None = None,
    ) -> tuple[NeuralForecastStep, ...]:
        steps = steps or self.config.horizon_steps
        matrix = np.asarray(context, dtype=np.float64)
        if matrix.shape != (self.config.context_steps, len(FEATURE_NAMES)):
            raise ValueError(
                f"expected context shape {(self.config.context_steps, len(FEATURE_NAMES))}, got {matrix.shape}"
            )
        scaled = self.scaler.transform(matrix).astype(np.float32)
        self.network.eval()
        with torch.no_grad():
            means, log_variances, risks, stages = self.network(
                torch.from_numpy(scaled).unsqueeze(0), steps
            )
        means_numpy = means[0].cpu().numpy().astype(np.float64)
        state_means = self.scaler.inverse(means_numpy)
        state_stds = np.exp(0.5 * log_variances[0].cpu().numpy()) * self.scaler.scale
        probabilities = torch.sigmoid(risks[0] / self.risk_temperature).cpu().numpy()
        stage_probabilities = torch.softmax(stages[0], dim=-1).cpu().numpy()
        stage_indices = torch.argmax(stages[0], dim=-1).cpu().numpy()
        explanations = self._explain(scaled, steps)
        return tuple(
            NeuralForecastStep(
                step=step + 1,
                timestamp=initial_timestamp + self.interval * (step + 1),
                state_mean=state_means[step],
                state_std=state_stds[step],
                infiltration_probability=float(probabilities[step]),
                alert=bool(probabilities[step] >= self.risk_threshold),
                predicted_stage=STAGE_CLASSES[int(stage_indices[step])],
                stage_probabilities={
                    label: float(probability)
                    for label, probability in zip(
                        STAGE_CLASSES, stage_probabilities[step], strict=True
                    )
                },
                driving_features=explanations[step][0],
                feature_attributions=explanations[step][1],
            )
            for step in range(steps)
        )

    def _explain(
        self, scaled_context: NDArray[np.float32], steps: int
    ) -> list[tuple[tuple[str, ...], dict[str, float]]]:
        self.network.eval()
        context = torch.from_numpy(scaled_context).unsqueeze(0).requires_grad_(True)
        _, _, risk_logits, _ = self.network(context, steps)
        explanations: list[tuple[tuple[str, ...], dict[str, float]]] = []
        for step in range(steps):
            gradient = torch.autograd.grad(
                risk_logits[0, step], context, retain_graph=step < steps - 1
            )[0]
            attribution = (gradient * context).sum(dim=(0, 1)).detach().cpu().numpy()
            total = float(np.abs(attribution).sum())
            normalised = attribution / total if total > 0 else np.zeros_like(attribution)
            top = np.argsort(np.abs(normalised))[::-1][:5]
            weights = {FEATURE_NAMES[index]: float(normalised[index]) for index in top}
            explanations.append((tuple(weights)[:3], weights))
        return explanations

    def save(self, directory: str | Path) -> None:
        destination = Path(directory)
        destination.mkdir(parents=True, exist_ok=True)
        weights_path = destination / "model.pt"
        torch.save(self.network.state_dict(), weights_path)
        metadata = {
            "artifact_version": ARTIFACT_VERSION,
            "feature_names": FEATURE_NAMES,
            "stage_classes": STAGE_CLASSES,
            "config": asdict(self.config),
            "scaler_mean": self.scaler.mean.tolist(),
            "scaler_scale": self.scaler.scale.tolist(),
            "interval_seconds": self.interval.total_seconds(),
            "risk_temperature": self.risk_temperature,
            "risk_threshold": self.risk_threshold,
            "weights_sha256": _sha256(weights_path),
        }
        (destination / "metadata.json").write_text(
            json.dumps(metadata, indent=2) + "\n", encoding="utf-8"
        )

    @classmethod
    def load(cls, directory: str | Path) -> NeuralWorldModel:
        source = Path(directory)
        metadata = json.loads((source / "metadata.json").read_text(encoding="utf-8"))
        if metadata.get("artifact_version") != ARTIFACT_VERSION:
            raise ValueError("unsupported neural artifact version")
        if tuple(metadata.get("feature_names", ())) != FEATURE_NAMES:
            raise ValueError("model feature schema does not match this application")
        weights_path = source / "model.pt"
        if _sha256(weights_path) != metadata.get("weights_sha256"):
            raise ValueError("model weight checksum does not match metadata")
        config = NeuralWorldModelConfig(**metadata["config"])
        scaler = FeatureScaler(
            np.asarray(metadata["scaler_mean"], dtype=np.float64),
            np.asarray(metadata["scaler_scale"], dtype=np.float64),
        )
        model = cls(
            config,
            scaler,
            timedelta(seconds=float(metadata["interval_seconds"])),
            risk_temperature=float(metadata.get("risk_temperature", 1.0)),
            risk_threshold=float(metadata.get("risk_threshold", 0.5)),
        )
        state_dict = torch.load(weights_path, map_location="cpu", weights_only=True)
        model.network.load_state_dict(state_dict)
        return model


def gaussian_state_loss(mean: Tensor, log_variance: Tensor, targets: Tensor) -> Tensor:
    return 0.5 * (log_variance + (targets - mean).square() * torch.exp(-log_variance)).mean()


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()
