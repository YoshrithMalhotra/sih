from __future__ import annotations

import argparse
import json
from dataclasses import asdict
from pathlib import Path

from .io import load_state_csv
from .neural_training import NeuralTrainingConfig, train_neural_world_model


def main() -> None:
    parser = argparse.ArgumentParser(description="Train the probabilistic multi-step LSTM world model")
    parser.add_argument("csv", type=Path, help="labeled canonical state-window CSV")
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    args = parser.parse_args()

    raw_config = json.loads(args.config.read_text(encoding="utf-8"))
    config = NeuralTrainingConfig(**raw_config)
    result = train_neural_world_model(load_state_csv(args.csv), config)
    result.model.save(args.output_dir)
    report = {
        "config": asdict(config),
        "epochs_completed": len(result.history),
        "best_validation_loss": min(item.validation_loss for item in result.history),
        "temporal_boundaries": asdict(result.boundaries),
        "evaluation": result.evaluation.as_dict(),
        "history": [asdict(item) for item in result.history],
    }
    (args.output_dir / "training_report.json").write_text(
        json.dumps(report, indent=2) + "\n", encoding="utf-8"
    )
    print(json.dumps({key: value for key, value in report.items() if key != "history"}, indent=2))


if __name__ == "__main__":
    main()
