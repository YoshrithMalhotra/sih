from __future__ import annotations

import csv
from pathlib import Path

import pytest

from attack_forecasting.adapters.cicids import iter_cicids_records
from attack_forecasting.telemetry import TelemetryError

FIELDS = (
    "Timestamp", "Src IP", "Dst IP", "Src Port", "Dst Port", "Protocol",
    "Flow Duration", "Tot Fwd Pkts", "Tot Bwd Pkts", "TotLen Fwd Pkts",
    "TotLen Bwd Pkts", "Flow IAT Mean", "Flow IAT Std", "Flow IAT Max",
    "SYN Flag Cnt", "ACK Flag Cnt", "FIN Flag Cnt", "RST Flag Cnt",
    "PSH Flag Cnt", "URG Flag Cnt", "Pkt Len Mean", "Pkt Len Std",
    "Pkt Len Max", "Init Fwd Win Byts", "Init Bwd Win Byts", "Label",
)


def test_cicids_adapter_maps_units_features_and_stage(tmp_path: Path) -> None:
    source = tmp_path / "cic.csv"
    row = {name: "0" for name in FIELDS}
    row.update({
        "Timestamp": "14/02/2018 08:31:01",
        "Src IP": "10.0.0.1", "Dst IP": "10.0.0.2",
        "Src Port": "45000", "Dst Port": "22", "Protocol": "6",
        "Flow Duration": "500000", "Tot Fwd Pkts": "4", "Tot Bwd Pkts": "2",
        "TotLen Fwd Pkts": "400", "TotLen Bwd Pkts": "100",
        "Flow IAT Mean": "100000", "Flow IAT Std": "20000", "Flow IAT Max": "150000",
        "SYN Flag Cnt": "1", "ACK Flag Cnt": "4", "Pkt Len Mean": "80",
        "Pkt Len Std": "20", "Pkt Len Max": "120", "Init Fwd Win Byts": "8192",
        "Label": "SSH-Patator",
    })
    with source.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=FIELDS)
        writer.writeheader()
        writer.writerow(row)

    record = next(iter_cicids_records(
        source, stage_map={"BENIGN": None, "SSH-Patator": "Initial Access"}
    ))

    assert record.packets == 6
    assert record.bytes == 500
    assert record.duration_ms == 500
    assert record.mean_iat_ms == 100
    assert record.attack_stage == "Initial Access"


def test_cicids_adapter_rejects_unreviewed_label_mapping(tmp_path: Path) -> None:
    source = tmp_path / "cic.csv"
    row = {name: "0" for name in FIELDS}
    row.update({
        "Timestamp": "14/02/2018 08:31:01", "Src IP": "10.0.0.1",
        "Dst IP": "10.0.0.2", "Label": "Unknown-Attack",
    })
    with source.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=FIELDS)
        writer.writeheader()
        writer.writerow(row)

    with pytest.raises(TelemetryError, match="unmapped"):
        list(iter_cicids_records(source, stage_map={"BENIGN": None}))
