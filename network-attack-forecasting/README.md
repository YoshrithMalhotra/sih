# Network Attack Forecasting

Offline SIH26153 system for forecasting attacker progression from network traffic.

The current implementation includes:

- a canonical time-windowed network-state schema;
- CSV sequence ingestion with strict temporal validation;
- a ridge-regularised linear reference model that learns `S[t] -> S[t+1]`;
- a probabilistic autoregressive LSTM world model with K-step rollout;
- jointly learned infiltration and MITRE-stage heads;
- held-out temperature calibration and gradient × input feature attribution;
- persisted offline model weights and reproducible JSON configuration; and
- F1, precision, recall, and false-positive-rate comparison with logistic
  regression on the same canonical state features.

The linear dynamics model is retained as a sanity reference. The LSTM is the
primary learned architecture, but no model is considered validated until it is
trained and tested on real, chronologically separated public datasets.

## Quick start

```bash
cd network-attack-forecasting
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -e '.[dev,ml,demo]'
(cd web && npm ci && npm run build)
pytest
attack-forecast path/to/state-windows.csv --steps 5
```

Convert raw offline traffic into those canonical windows first:

```bash
attack-extract capture.pcapng --output state-windows.csv --window-seconds 60
attack-extract canonical-flow-telemetry.csv --format flow-csv \
  --output state-windows.csv --window-seconds 60

# Overlay reviewed attack-phase intervals while extracting either input format.
attack-extract capture.pcapng --output labeled-state-windows.csv \
  --timeline config/attack-timeline.example.csv --window-seconds 60
```

Capture ingestion streams both classic PCAP and PCAPNG and supports Ethernet,
Linux cooked capture v1/v2, IPv4, and IPv6. Safety limits are configurable. The
canonical raw-flow contract is exposed as
`attack_forecasting.telemetry.TELEMETRY_COLUMNS`; dataset-specific CIC/CTU/UNSW
column mappings stay in separate adapters.

Train the primary world model, evaluate on a strictly later timeline, and save
checksum-protected weights plus metadata:

```bash
attack-train-world path/to/labeled-state-windows.csv \
  --config config/world_model.json \
  --output-dir artifacts/world-run-001

attack-forecast-world path/to/recent-state-windows.csv \
  --artifact-dir artifacts/world-run-001 --steps 5
```

Launch the fully local defender console (no cloud services or API keys):

```bash
attack-demo
```

For a public judge-facing deployment, run a separate read-only replay service:

```bash
attack-demo --host 127.0.0.1 --port 8800 --no-open --public-demo
```

Public-demo mode removes the traffic-upload API and labels the interface as a
remote read-only replay. Keep PCAP/CSV analysis on the local console.

The React/TypeScript command center opens with three honest real-traffic replay
states, then accepts PCAP/PCAPNG, canonical flow telemetry, or state-window CSV.
It shows the K-step risk timeline, ATT&CK progression, signed feature
attributions, held-out metrics, attribution-linked flagged flows, and a
judge-ready plain-language briefing. FastAPI serves the compiled interface and
bridges it to the local PyTorch model; no cloud service, CDN, or API key is used.

The earlier linear reference can still be trained and forecast with:

```bash
attack-train path/to/labeled-state-windows.csv \
  --config config/training.json \
  --output-dir artifacts/run-001

attack-forecast path/to/recent-state-windows.csv --steps 5 \
  --world-weights artifacts/run-001/world_model.npz \
  --risk-weights artifacts/run-001/risk_stage_model.npz
```

For an immediate smoke test without claiming real-data performance:

```bash
attack-generate-demo /tmp/sih26153-demo.csv
attack-train-world /tmp/sih26153-demo.csv \
  --config config/world_model.json --output-dir /tmp/sih26153-run
attack-forecast-world /tmp/sih26153-demo.csv --steps 5 \
  --artifact-dir /tmp/sih26153-run
```

The generator is explicitly synthetic and exists only to exercise the pipeline.
Its metrics are not evidence of performance on real network traffic.

The input CSV must have a `timestamp` column and every feature listed by
`attack_forecasting.features.FEATURE_NAMES`. Training also requires the optional
`attack_stage` column to be populated with blank/`Benign` windows or one of:
`Reconnaissance`, `Initial Access`, `Lateral Movement`, `Command & Control`, and
`Exfiltration`.

## Current honesty boundary

`attack-forecast-world` is the learned path. Its risk logits are temperature
calibrated on the validation period and its report is computed on the later test
period. Synthetic results are never evidence of generalisation. A within-day
real-data candidate is bundled for executable offline inference; release weights
and cross-dataset benchmark results are not yet claimed.

The separate `attack-forecast` command is the original linear reference. Without
`--risk-weights`, it deliberately uses an uncalibrated deterministic heuristic;
that output must never be described as learned or calibrated.

A small real-data candidate artifact is bundled at
`models/cicids2018-march01-candidate` so inference and the dashboard work after
installation. It is intentionally labeled non-release and is not evidence of
cross-dataset generalisation.

## Project documents

- [AEGIS complete guide](docs/AEGIS-COMPLETE-GUIDE.md) — the entire system from a
  one-line teammate explanation through model equations, dashboard operation,
  evidence boundaries, judge questions, and troubleshooting.
- [Architecture](docs/architecture.md) — two-page system and validation design.
- [Dataset provenance](docs/datasets.md) — sources, licenses, citations, and split policy.
- [Model card](docs/model-card.md) — required evidence for any released weights.
- [First real-data experiment](docs/experiments/cicids2018-march01.md) — candidate
  results and explicit limitations.
- [Two-minute demo script](docs/demo-script.md) — timed, evidence-backed walkthrough.
- [Two-page architecture PDF](submission/AEGIS-Architecture.pdf) and
  [five-slide technical presentation](submission/AEGIS-Technical-Presentation.pptx).

Regenerate submission files with `make submission`. Replace `[TEAM NAME]` and
`[INSTITUTE]` in the document scripts before the final portal upload.
