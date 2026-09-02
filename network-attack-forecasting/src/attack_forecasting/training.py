from __future__ import annotations

import argparse
import json
from pathlib import Path

from .evaluation import train_and_evaluate
from .io import load_state_csv


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Train and evaluate the offline temporal forecasting baseline"
    )
    parser.add_argument("csv", type=Path, help="labeled canonical state-window CSV")
    parser.add_argument("--config", type=Path, required=True, help="reproducible JSON config")
    parser.add_argument("--output-dir", type=Path, required=True, help="weights/report directory")
    return parser


def main() -> None:
    args = _parser().parse_args()
    config = json.loads(args.config.read_text(encoding="utf-8"))
    sequence = load_state_csv(args.csv)
    experiment = train_and_evaluate(sequence, **config)

    args.output_dir.mkdir(parents=True, exist_ok=True)
    experiment.world_model.save(args.output_dir / "world_model.npz")
    experiment.risk_model.save(args.output_dir / "risk_stage_model.npz")
    report = experiment.report.as_dict()
    report["config"] = config
    report_path = args.output_dir / "evaluation.json"
    report_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
