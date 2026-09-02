from __future__ import annotations

import csv
from datetime import datetime
from pathlib import Path

import numpy as np

from .features import FEATURE_NAMES
from .state import NetworkState, StateSequence


def load_state_csv(path: str | Path) -> StateSequence:
    source = Path(path)
    with source.open(newline="", encoding="utf-8") as handle:
        reader = csv.DictReader(handle)
        fields = set(reader.fieldnames or ())
        required = {"timestamp", *FEATURE_NAMES}
        missing = sorted(required - fields)
        if missing:
            raise ValueError(f"missing required CSV columns: {', '.join(missing)}")

        states: list[NetworkState] = []
        for row_number, row in enumerate(reader, start=2):
            try:
                timestamp = datetime.fromisoformat(row["timestamp"].replace("Z", "+00:00"))
                values = np.array([float(row[name]) for name in FEATURE_NAMES], dtype=np.float64)
            except (TypeError, ValueError) as exc:
                raise ValueError(f"invalid state data on CSV row {row_number}: {exc}") from exc
            states.append(
                NetworkState(
                    timestamp=timestamp,
                    values=values,
                    attack_stage=(row.get("attack_stage") or None),
                    attack_family=(row.get("attack_family") or None),
                    dataset_id=(row.get("dataset_id") or None),
                )
            )
    return StateSequence(tuple(states))


def write_state_csv(sequence: StateSequence, path: str | Path) -> None:
    destination = Path(path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    with destination.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(
            handle,
            fieldnames=[
                "timestamp", *FEATURE_NAMES, "attack_stage", "attack_family", "dataset_id"
            ],
        )
        writer.writeheader()
        for state in sequence.states:
            row: dict[str, object] = {
                "timestamp": state.timestamp.isoformat(),
                "attack_stage": state.attack_stage or "",
                "attack_family": state.attack_family or "",
                "dataset_id": state.dataset_id or "",
            }
            row.update({name: float(state.values[index]) for index, name in enumerate(FEATURE_NAMES)})
            writer.writerow(row)
