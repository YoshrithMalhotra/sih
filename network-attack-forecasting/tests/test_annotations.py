from __future__ import annotations

from datetime import UTC, datetime, timedelta

import numpy as np

from attack_forecasting.annotations import AttackInterval, apply_attack_timeline
from attack_forecasting.features import FEATURE_NAMES
from attack_forecasting.state import NetworkState, StateSequence

START = datetime(2026, 1, 1, tzinfo=UTC)


def test_timeline_labels_overlapping_capture_windows_with_stage_and_family() -> None:
    sequence = StateSequence(tuple(
        NetworkState(START + timedelta(minutes=index), np.zeros(len(FEATURE_NAMES)))
        for index in range(4)
    ))
    intervals = (
        AttackInterval(
            START + timedelta(seconds=30),
            START + timedelta(minutes=2, seconds=10),
            "Reconnaissance",
            "campaign-1",
        ),
    )

    labeled = apply_attack_timeline(sequence, intervals)

    assert [state.attack_stage for state in labeled.states] == [
        "Reconnaissance", "Reconnaissance", "Reconnaissance", None
    ]
    assert labeled.states[1].attack_family == "campaign-1"
