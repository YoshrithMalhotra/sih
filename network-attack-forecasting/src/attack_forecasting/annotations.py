from __future__ import annotations

import csv
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from .labels import ATTACK_STAGES, canonical_stage
from .state import NetworkState, StateSequence


@dataclass(frozen=True)
class AttackInterval:
    start: datetime
    end: datetime
    attack_stage: str
    attack_family: str | None = None

    def __post_init__(self) -> None:
        if self.start.tzinfo is None or self.end.tzinfo is None:
            raise ValueError("annotation timestamps must include a timezone")
        if self.end <= self.start:
            raise ValueError("annotation end must be after start")
        stage = canonical_stage(self.attack_stage)
        if stage is None:
            raise ValueError("attack interval cannot use a benign stage")
        object.__setattr__(self, "attack_stage", stage)


def load_attack_timeline(path: str | Path) -> tuple[AttackInterval, ...]:
    with Path(path).open(newline="", encoding="utf-8") as handle:
        reader = csv.DictReader(handle)
        required = {"start", "end", "attack_stage"}
        missing = sorted(required - set(reader.fieldnames or ()))
        if missing:
            raise ValueError(f"missing timeline columns: {', '.join(missing)}")
        intervals = []
        for row_number, row in enumerate(reader, start=2):
            try:
                intervals.append(AttackInterval(
                    start=_timestamp(row["start"]),
                    end=_timestamp(row["end"]),
                    attack_stage=row["attack_stage"],
                    attack_family=row.get("attack_family") or None,
                ))
            except (TypeError, ValueError) as exc:
                raise ValueError(f"invalid attack timeline row {row_number}: {exc}") from exc
    ordered = tuple(sorted(intervals, key=lambda item: item.start))
    for previous, current in zip(ordered, ordered[1:], strict=False):
        if current.start < previous.end and current.attack_stage == previous.attack_stage:
            raise ValueError("overlapping timeline intervals for the same stage are ambiguous")
    return ordered


def apply_attack_timeline(
    sequence: StateSequence,
    intervals: tuple[AttackInterval, ...],
) -> StateSequence:
    """Label a state when its time window overlaps a reviewed attack interval."""
    window = sequence.interval
    states = []
    for state in sequence.states:
        end = state.timestamp + window
        matching = [
            interval
            for interval in intervals
            if interval.start < end and interval.end > state.timestamp
        ]
        selected = (
            max(matching, key=lambda item: ATTACK_STAGES.index(item.attack_stage))
            if matching
            else None
        )
        states.append(NetworkState(
            state.timestamp,
            state.values,
            selected.attack_stage if selected else state.attack_stage,
            selected.attack_family if selected else state.attack_family,
            state.dataset_id,
        ))
    return StateSequence(tuple(states))


def _timestamp(value: str) -> datetime:
    parsed = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise ValueError("timeline timestamp must include a timezone")
    return parsed
