from __future__ import annotations

import csv
from pathlib import Path

import pytest

from attack_forecasting.features import FEATURE_NAMES
from attack_forecasting.io import load_state_csv


def write_csv(path: Path, rows: list[dict[str, object]]) -> None:
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=["timestamp", *FEATURE_NAMES])
        writer.writeheader()
        writer.writerows(rows)


def test_load_state_csv(tmp_path: Path) -> None:
    rows = []
    for minute in range(3):
        row: dict[str, object] = {name: minute + 1 for name in FEATURE_NAMES}
        row["timestamp"] = f"2026-01-01T00:0{minute}:00+00:00"
        rows.append(row)
    source = tmp_path / "states.csv"
    write_csv(source, rows)

    sequence = load_state_csv(source)

    assert len(sequence.states) == 3
    assert sequence.matrix.shape == (3, len(FEATURE_NAMES))


def test_load_state_csv_reports_missing_features(tmp_path: Path) -> None:
    source = tmp_path / "bad.csv"
    source.write_text("timestamp,flow_count\n2026-01-01T00:00:00Z,1\n")

    with pytest.raises(ValueError, match="missing required CSV columns"):
        load_state_csv(source)
