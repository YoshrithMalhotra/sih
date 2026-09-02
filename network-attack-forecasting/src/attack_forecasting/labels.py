from __future__ import annotations

ATTACK_STAGES: tuple[str, ...] = (
    "Reconnaissance",
    "Initial Access",
    "Lateral Movement",
    "Command & Control",
    "Exfiltration",
)

_BENIGN_LABELS = {"", "benign", "normal", "none"}
_STAGE_LOOKUP = {stage.casefold(): stage for stage in ATTACK_STAGES}


def canonical_stage(value: str | None) -> str | None:
    """Return a canonical stage, treating common benign labels as no attack."""
    if value is None or value.strip().casefold() in _BENIGN_LABELS:
        return None
    try:
        return _STAGE_LOOKUP[value.strip().casefold()]
    except KeyError as exc:
        allowed = ", ".join(ATTACK_STAGES)
        raise ValueError(f"unknown attack stage {value!r}; expected one of: {allowed}") from exc


def is_attack(value: str | None) -> int:
    return int(canonical_stage(value) is not None)
