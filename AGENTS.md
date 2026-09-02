# SIH26153 Agent Guide

## Canonical workspace

- Work from `/home/sarthak/sih-2026` on LOQ.
- The active product is `network-attack-forecasting/`.
- Read `notes/sih26153-official.md` before product or architecture decisions.
- Read `HOSTING.md` before changing the public dashboard, DNS, tunnel, or
  deployment credentials.
- Treat `airfare-index/` as legacy material for a different problem statement.

## Non-negotiable product constraints

This is attack **forecasting**, not static intrusion classification. The core
model must learn network-state transition dynamics `P(S[t+1] | S[t])` and roll
forward multiple steps from a current state.

The judged system must eventually demonstrate:

1. both flow-level and packet-level traffic features;
2. time-windowed vector or graph network states;
3. K-step infiltration probability forecasts;
4. predicted MITRE ATT&CK stages;
5. interpretable driving features via attention, SHAP, or equivalent;
6. fully offline CSV and PCAP operation;
7. reproducible training configuration and weights; and
8. F1, precision, recall, and false-positive-rate comparison against logistic
   regression on the same features.

Never describe a heuristic or placeholder as trained, calibrated, or production
ready. Keep dataset-specific adapters separate from the canonical state schema.

## Development

```bash
cd /home/sarthak/sih-2026/network-attack-forecasting
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -e '.[dev]'
pytest
```

Keep every slice executable end to end. Add tests for data leakage, temporal
ordering, tensor shapes, rollout behaviour, and metrics whenever those areas
change.
