# AEGIS — Network Attack Forecasting

AEGIS is the SIH26153 offline system for forecasting attacker progression from
network traffic. It learns time-windowed network-state transitions, rolls the
state forward over multiple future windows, and reports infiltration risk,
MITRE ATT&CK stages, and the traffic features driving each forecast.

The active implementation, defender dashboard, model weights, tests, and
technical documentation are in
[`network-attack-forecasting/`](network-attack-forecasting/).

## What is implemented

- flow-level and packet-level extraction from CSV, PCAP, and PCAPNG;
- a canonical 27-feature time-windowed network-state schema;
- a probabilistic autoregressive LSTM world model with K-step rollout;
- calibrated infiltration-risk and MITRE-stage predictions;
- signed feature attribution and attribution-linked flagged flows;
- a fully local React/TypeScript defender console backed by FastAPI;
- reproducible model artifacts and chronological evaluation; and
- F1, precision, recall, and false-positive-rate comparison with logistic
  regression on the same features.

The bundled weights are a within-day real-data candidate for offline inference,
not evidence of cross-dataset generalisation. The repository documents that
boundary anywhere candidate results are presented.

## Run locally

```bash
cd network-attack-forecasting
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -e '.[dev,ml,demo]'
(cd web && npm ci && npm run build)
pytest
attack-demo
```

`attack-demo` serves the dashboard on the loopback interface and opens it in a
browser. Traffic, model inference, and dashboard assets remain on the machine.

See the [project README](network-attack-forecasting/README.md) for ingestion,
training, forecasting, evaluation, and demo commands. The canonical SIH26153
requirements are preserved in
[`notes/sih26153-official.md`](notes/sih26153-official.md).

## Repository layout

- `network-attack-forecasting/` — active AEGIS product
- `notes/sih26153-official.md` — canonical problem statement and deliverables
- `docs/`, `notes/`, `share/`, `site/` — SIH reference and selection material
