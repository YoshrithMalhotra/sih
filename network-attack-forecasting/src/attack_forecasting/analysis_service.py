from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from .flow_alerts import FlaggedFlow, rank_flagged_flows
from .io import load_state_csv
from .neural import NeuralForecastStep, NeuralWorldModel
from .pcap import iter_pcap_records
from .state import StateSequence
from .telemetry import aggregate_traffic, load_telemetry_csv

InputFormat = Literal["auto", "state-csv", "flow-csv", "pcap"]


@dataclass(frozen=True)
class AnalysisResult:
    input_format: str
    sequence: StateSequence
    forecast: tuple[NeuralForecastStep, ...]
    flagged_flows: tuple[FlaggedFlow, ...]


def analyse_file(
    input_path: str | Path,
    artifact_directory: str | Path,
    *,
    input_format: InputFormat = "auto",
    window_seconds: int = 60,
    steps: int | None = None,
    top_flows: int = 20,
) -> AnalysisResult:
    """Execute the offline extraction → forecast → flow-trace pipeline."""
    source = Path(input_path)
    resolved_format = _resolve_format(source, input_format)
    model = NeuralWorldModel.load(artifact_directory)
    if resolved_format == "state-csv":
        sequence = load_state_csv(source)
    elif resolved_format == "flow-csv":
        sequence = aggregate_traffic(load_telemetry_csv(source), window_seconds=window_seconds)
    else:
        sequence = aggregate_traffic(iter_pcap_records(source), window_seconds=window_seconds)
    if len(sequence.states) < model.config.context_steps:
        raise ValueError(
            f"analysis needs {model.config.context_steps} state windows but input produced {len(sequence.states)}"
        )
    forecast = model.forecast(
        sequence.matrix[-model.config.context_steps :],
        initial_timestamp=sequence.states[-1].timestamp,
        steps=steps,
    )
    flagged: tuple[FlaggedFlow, ...] = ()
    if resolved_format != "state-csv":
        most_concerning = max(forecast, key=lambda item: item.infiltration_probability)
        recent_start = sequence.states[-model.config.context_steps].timestamp
        records = (
            iter_pcap_records(source)
            if resolved_format == "pcap"
            else load_telemetry_csv(source)
        )
        flagged = rank_flagged_flows(
            (record for record in records if record.timestamp >= recent_start),
            most_concerning.feature_attributions,
            top_k=top_flows,
        )
    return AnalysisResult(resolved_format, sequence, forecast, flagged)


def _resolve_format(source: Path, input_format: InputFormat) -> str:
    if input_format != "auto":
        return input_format
    suffix = source.suffix.casefold()
    if suffix in {".pcap", ".pcapng", ".cap"}:
        return "pcap"
    if suffix == ".csv":
        first_line = source.open(encoding="utf-8").readline()
        return "state-csv" if "flow_count" in first_line else "flow-csv"
    raise ValueError(f"cannot infer input format from extension {source.suffix!r}")
