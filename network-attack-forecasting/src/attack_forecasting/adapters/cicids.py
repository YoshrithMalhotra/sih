from __future__ import annotations

import csv
import re
from collections.abc import Iterator, Mapping
from datetime import UTC, datetime
from pathlib import Path

from ..labels import canonical_stage
from ..telemetry import TelemetryError, TrafficRecord


def iter_cicids_records(
    path: str | Path,
    *,
    stage_map: Mapping[str, str | None],
) -> Iterator[TrafficRecord]:
    """Adapt CICFlowMeter-style CIC-IDS2017/2018 rows without changing core schema."""
    normalised_stage_map = {key.strip().casefold(): value for key, value in stage_map.items()}
    with Path(path).open(newline="", encoding="utf-8-sig") as handle:
        reader = csv.DictReader(handle)
        if not reader.fieldnames:
            raise TelemetryError("CICIDS CSV has no header")
        headers = {_key(name): name for name in reader.fieldnames}
        for row_number, row in enumerate(reader, start=2):
            try:
                label = _text(row, headers, "label")
                label_key = label.strip().casefold()
                if label_key == "label" and _text(row, headers, "timestamp").casefold() == "timestamp":
                    continue
                if label_key not in normalised_stage_map:
                    raise TelemetryError(
                        f"unmapped CICIDS label {label!r}; add it to the stage-map JSON"
                    )
                stage = canonical_stage(normalised_stage_map[label_key])
                protocol = _text(row, headers, "protocol")
                packets = _integer(row, headers, "totfwdpkts", "totalfwdpackets") + _integer(
                    row, headers, "totbwdpkts", "totalbackwardpackets"
                )
                bytes_total = _number(row, headers, "totlenfwdpkts", "total length of fwd packets") + _number(
                    row, headers, "totlenbwdpkts", "total length of bwd packets"
                )
                tcp_packets = packets if protocol.strip() in {"6", "TCP", "tcp"} else 0
                payload_mean = _number(row, headers, "pktlenmean", "packetlengthmean", default=0.0)
                payload_std = _number(row, headers, "pktlenstd", "packetlengthstd", default=0.0)
                payload_max = _number(row, headers, "pktlenmax", "maxpacketlength", default=payload_mean)
                window_values = [
                    _number(row, headers, "initfwdwinbyts", "initwinbytesforward", default=0.0),
                    _number(row, headers, "initbwdwinbyts", "initwinbytesbackward", default=0.0),
                ]
                positive_windows = [value for value in window_values if value > 0]
                source_ip = _optional_text(row, headers, "srcip", "sourceip")
                destination_ip = _optional_text(row, headers, "dstip", "destinationip")
                source_port = int(_number(row, headers, "srcport", "sourceport", default=0.0))
                yield TrafficRecord(
                    timestamp=_timestamp(_text(row, headers, "timestamp")),
                    src_ip=source_ip or "unknown-src",
                    dst_ip=destination_ip or "unknown-dst",
                    src_port=source_port,
                    dst_port=_integer(row, headers, "dstport", "destinationport"),
                    protocol=protocol,
                    bytes=int(bytes_total),
                    packets=max(packets, 1),
                    duration_ms=_number(row, headers, "flowduration") / 1000.0,
                    tcp_packets=tcp_packets,
                    syn_packets=_bounded_count(row, headers, packets, "synflagcnt", "synflagcount"),
                    ack_packets=_bounded_count(row, headers, packets, "ackflagcnt", "ackflagcount"),
                    fin_packets=_bounded_count(row, headers, packets, "finflagcnt", "finflagcount"),
                    rst_packets=_bounded_count(row, headers, packets, "rstflagcnt", "rstflagcount"),
                    psh_packets=_bounded_count(row, headers, packets, "pshflagcnt", "pshflagcount"),
                    urg_packets=_bounded_count(row, headers, packets, "urgflagcnt", "urgflagcount"),
                    mean_iat_ms=_number(row, headers, "flowiatmean") / 1000.0,
                    iat_variance_ms2=(_number(row, headers, "flowiatstd") / 1000.0) ** 2,
                    max_iat_ms=_number(row, headers, "flowiatmax") / 1000.0,
                    mean_tcp_window=sum(positive_windows) / len(positive_windows) if positive_windows else 0.0,
                    mean_payload_bytes=payload_mean,
                    payload_std_bytes=payload_std,
                    payload_p95_bytes=payload_max,
                    attack_stage=stage,
                    attack_family=label if stage is not None else None,
                    dataset_id="CSE-CIC-IDS2018",
                    observation="flow",
                    flow_id=(
                        None
                        if source_ip and destination_ip
                        else f"cicids-row-{row_number}"
                    ),
                )
            except (KeyError, TypeError, ValueError) as exc:
                if isinstance(exc, TelemetryError):
                    raise TelemetryError(f"CICIDS row {row_number}: {exc}") from exc
                raise TelemetryError(f"invalid CICIDS row {row_number}: {exc}") from exc


def _key(value: str) -> str:
    return re.sub(r"[^a-z0-9]", "", value.casefold())


def _column(headers: Mapping[str, str], *aliases: str) -> str:
    for alias in aliases:
        if _key(alias) in headers:
            return headers[_key(alias)]
    raise TelemetryError(f"missing CICIDS column; expected one of {aliases}")


def _text(row: Mapping[str, str], headers: Mapping[str, str], *aliases: str) -> str:
    value = row[_column(headers, *aliases)].strip()
    if not value:
        raise TelemetryError(f"empty CICIDS value for {aliases[0]}")
    return value


def _optional_text(row: Mapping[str, str], headers: Mapping[str, str], *aliases: str) -> str:
    try:
        return row[_column(headers, *aliases)].strip()
    except TelemetryError:
        return ""


def _number(
    row: Mapping[str, str], headers: Mapping[str, str], *aliases: str, default: float | None = None
) -> float:
    try:
        return float(row[_column(headers, *aliases)])
    except TelemetryError:
        if default is not None:
            return default
        raise


def _integer(row: Mapping[str, str], headers: Mapping[str, str], *aliases: str) -> int:
    return int(_number(row, headers, *aliases))


def _bounded_count(
    row: Mapping[str, str], headers: Mapping[str, str], packets: int, *aliases: str
) -> int:
    return min(max(_integer(row, headers, *aliases), 0), max(packets, 1))


def _timestamp(value: str) -> datetime:
    cleaned = value.strip()
    try:
        parsed = datetime.fromisoformat(cleaned.replace("Z", "+00:00"))
    except ValueError:
        formats = ("%d/%m/%Y %H:%M:%S", "%d/%m/%Y %H:%M", "%m/%d/%Y %H:%M:%S")
        for format_string in formats:
            try:
                parsed = datetime.strptime(cleaned, format_string)
                break
            except ValueError:
                continue
        else:
            raise TelemetryError(f"unsupported CICIDS timestamp {value!r}")
    return parsed if parsed.tzinfo is not None else parsed.replace(tzinfo=UTC)
