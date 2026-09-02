from __future__ import annotations

import argparse
import json
from pathlib import Path

from .annotations import apply_attack_timeline, load_attack_timeline
from .io import write_state_csv
from .pcap import iter_pcap_records
from .telemetry import aggregate_traffic, load_telemetry_csv


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Extract canonical time-window states from raw flow CSV or PCAP/PCAPNG"
    )
    parser.add_argument("input", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--format", choices=("auto", "flow-csv", "pcap"), default="auto")
    parser.add_argument("--window-seconds", type=int, default=60)
    parser.add_argument("--max-file-bytes", type=int, default=2 * 1024**3)
    parser.add_argument("--max-packets", type=int, default=10_000_000)
    parser.add_argument("--max-tracked-tcp-flows", type=int, default=1_000_000)
    parser.add_argument("--skip-malformed", action="store_true")
    parser.add_argument(
        "--timeline", type=Path, help="reviewed start/end/stage annotation CSV"
    )
    return parser


def main() -> None:
    args = _parser().parse_args()
    input_format = args.format
    if input_format == "auto":
        input_format = "pcap" if args.input.suffix.casefold() in {".pcap", ".pcapng", ".cap"} else "flow-csv"
    records = (
        iter_pcap_records(
            args.input,
            max_file_bytes=args.max_file_bytes,
            max_packets=args.max_packets,
            max_tracked_tcp_flows=args.max_tracked_tcp_flows,
            skip_malformed=args.skip_malformed,
        )
        if input_format == "pcap"
        else load_telemetry_csv(args.input)
    )
    sequence = aggregate_traffic(records, window_seconds=args.window_seconds)
    if args.timeline:
        sequence = apply_attack_timeline(sequence, load_attack_timeline(args.timeline))
    write_state_csv(sequence, args.output)
    summary = {
        "input": str(args.input),
        "input_format": input_format,
        "output": str(args.output),
        "window_seconds": args.window_seconds,
        "state_windows": len(sequence.states),
        "start": sequence.states[0].timestamp.isoformat(),
        "end": sequence.states[-1].timestamp.isoformat(),
        "labeled_windows": sum(state.attack_stage is not None for state in sequence.states),
    }
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
