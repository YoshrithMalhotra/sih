from __future__ import annotations

import argparse
import json
from pathlib import Path

from .io import load_state_csv
from .supervised import CalibratedRiskStageModel
from .world_model import LinearWorldModel


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Forecast network attack progression")
    parser.add_argument("csv", type=Path, help="canonical time-window state CSV")
    parser.add_argument("--steps", type=int, default=5, help="number of future windows")
    parser.add_argument("--ridge", type=float, default=1e-3, help="dynamics regularisation")
    parser.add_argument("--world-weights", type=Path, help="saved transition-model weights")
    parser.add_argument("--risk-weights", type=Path, help="saved learned risk/stage weights")
    return parser


def main() -> None:
    args = _parser().parse_args()
    sequence = load_state_csv(args.csv)
    risk_model = CalibratedRiskStageModel.load(args.risk_weights) if args.risk_weights else None
    model = (
        LinearWorldModel.load(args.world_weights, risk_model=risk_model)
        if args.world_weights
        else LinearWorldModel(ridge=args.ridge, risk_model=risk_model).fit(sequence)
    )
    forecast = model.rollout(sequence.states[-1], steps=args.steps)
    output = [
        {
            "step": item.step,
            "timestamp": item.timestamp.isoformat(),
            "infiltration_probability": item.infiltration_probability,
            "predicted_stage": item.predicted_stage,
            "driving_features": item.driving_features,
        }
        for item in forecast
    ]
    print(json.dumps(output, indent=2))


if __name__ == "__main__":
    main()
