from __future__ import annotations

import argparse
import json
from pathlib import Path

from .features import FEATURE_NAMES
from .io import load_state_csv
from .neural import NeuralWorldModel


def main() -> None:
    parser = argparse.ArgumentParser(description="Run calibrated K-step neural world-model inference")
    parser.add_argument("csv", type=Path, help="canonical state-window CSV")
    parser.add_argument("--artifact-dir", type=Path, required=True)
    parser.add_argument("--steps", type=int, help="override artifact forecast horizon")
    parser.add_argument("--include-state", action="store_true", help="include all predicted state features")
    args = parser.parse_args()

    sequence = load_state_csv(args.csv)
    model = NeuralWorldModel.load(args.artifact_dir)
    if len(sequence.states) < model.config.context_steps:
        raise ValueError(
            f"inference needs at least {model.config.context_steps} state windows; got {len(sequence.states)}"
        )
    context = sequence.matrix[-model.config.context_steps :]
    forecast = model.forecast(
        context,
        initial_timestamp=sequence.states[-1].timestamp,
        steps=args.steps,
    )
    output = []
    for item in forecast:
        row: dict[str, object] = {
            "step": item.step,
            "timestamp": item.timestamp.isoformat(),
            "infiltration_probability": item.infiltration_probability,
            "alert": item.alert,
            "predicted_stage": item.predicted_stage,
            "stage_probabilities": item.stage_probabilities,
            "driving_features": item.driving_features,
            "feature_attributions": item.feature_attributions,
        }
        if args.include_state:
            row["state_mean"] = dict(zip(FEATURE_NAMES, item.state_mean.tolist(), strict=True))
            row["state_std"] = dict(zip(FEATURE_NAMES, item.state_std.tolist(), strict=True))
        output.append(row)
    print(json.dumps(output, indent=2))


if __name__ == "__main__":
    main()
