from __future__ import annotations

import argparse
import json
from pathlib import Path

from .adapters.cicids import iter_cicids_records
from .telemetry import externally_sort_traffic, write_telemetry_csv


def main() -> None:
    parser = argparse.ArgumentParser(description="Adapt CIC-IDS2017/2018 flow CSV to canonical telemetry")
    parser.add_argument("input", type=Path)
    parser.add_argument("--stage-map", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--sort-chunk-size", type=int, default=50_000)
    args = parser.parse_args()
    stage_map = json.loads(args.stage_map.read_text(encoding="utf-8"))
    records = iter_cicids_records(args.input, stage_map=stage_map)
    write_telemetry_csv(
        externally_sort_traffic(records, chunk_size=args.sort_chunk_size), args.output
    )
    print(json.dumps({"input": str(args.input), "output": str(args.output), "adapter": "cicids"}, indent=2))


if __name__ == "__main__":
    main()
