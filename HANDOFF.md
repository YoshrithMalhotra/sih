# Session handoff — AEGIS mastery walkthrough

**For:** the next Claude session (Sarthak's Mac). **From:** a session on the Linux laptop, 2026-09-01.

## What we're doing

Sarthak is the project owner and is learning his own codebase deeply ("make me a master
of this") ahead of SIH 2026. We're running a step-by-step teaching walkthrough of the
AEGIS project (`network-attack-forecasting/`, problem SIH26153). Teaching style that
worked: plain language, one layer at a time, concrete hands-on demos over abstractions,
"check yourself" questions at the end of each step, and pasting outputs directly into
chat (tool results are collapsed in his terminal — he won't see them otherwise).

## Curriculum and progress

1. ~~**Problem & core idea**~~ — DONE. Covered: SIH26153 (NTRO, forecasting not
   classification), the world-model concept (learn P(next state | last 12 states),
   predict deltas, autoregressive K-step rollout), two model generations
   (LinearWorldModel sanity baseline vs the real ProbabilisticLSTM).
2. **Data pipeline** — NEXT UP. Walk through `telemetry.py` `_WindowAccumulator` and
   all 27 features in `features.py` one by one, tying each to the attack behaviour it
   catches; then `pcap.py`, adapters (`adapters/cicids.py`), labels, `temporal.py`.
3. **ML core** — `neural.py` / `neural_training.py`: encoder-decoder LSTM, 3 heads
   (Gaussian state delta + risk + 6-way stage), losses, teacher forcing vs rollout,
   temperature calibration, threshold selection, the bundled candidate's numbers.
4. **Risk/explainability/eval** — gradient×input attributions, `flow_alerts.py`
   percentile-rank flow tracing, chronological leak-free evaluation, logistic baseline.
5. **Serving** — `analysis_service.py`, `dashboard.py` endpoints, demo scenarios as
   prefix-truncations of the real held-out day, public-demo mode (structurally no
   upload route), AnalysisPayload contract in `dashboard_data.py`.
6. **Frontend** — `web/src`: single-payload architecture, sections, shortcuts (U/B/P/1-3).
7. **Evidence & submission** — experiment doc, model card, tests/CI, `make submission`.

## Detour completed: PCAP hands-on (Linux laptop only)

- Explained PCAP vs flow vs window. Built `~/aegis-demo.pcap` (16 packets: HTTP
  handshake+GET, then a SYN scan of ports 20–29 from 10.0.0.66) with dpkt, mirroring
  `tests/test_telemetry.py` helpers. Script: session scratchpad `make_demo_pcap.py`.
- Ran it through `iter_pcap_records` + `aggregate_traffic(window_seconds=30)`: the
  browsing window vs scan window feature contrast (syn_ratio 0.33→1.0,
  bidirectional_ratio 1.0→0.0, sequential_scan_score 0→0.713) landed well — reuse it.
- Installed Wireshark GUI on the Linux laptop, launched via `DISPLAY=:1`, enabled
  non-root capture (debconf preseed + added sarthak to `wireshark` group; takes effect
  at next desktop login). None of this exists on the Mac; macOS Wireshark is a normal
  .dmg install and capture works via ChmodBPF.
- Lesson learned mid-session: `aggregate_traffic` raises unless traffic spans ≥2
  windows; `StateSequence` needs ≥2 states; the model needs ≥12 windows of context.

## Key facts already established (don't re-derive, teach from these)

- Pipeline: PCAP/flow-CSV/CIC-IDS2018 → `TrafficRecord` (27-col `TELEMETRY_COLUMNS`)
  → 60 s windows → 27-feature `NetworkState` (`FEATURE_NAMES`) → LSTM world model →
  K-step forecast → risk/stage/attributions/flagged flows → FastAPI → React console.
- Model: `ProbabilisticLSTM` — LSTM(27→96) encoder, LSTMCell decoder, state head
  predicts mean=current+delta with per-feature log-variance (Gaussian NLL), risk head
  (BCE, pos-weighted), stage head (6 classes = Benign + 5 MITRE stages, CE ×0.5).
  Teacher forcing in training; feeds own mean back at inference.
- Bundled candidate (`models/cicids2018-march01-candidate`): one CIC-IDS2018 day
  (1 Mar 2018, infiltration), 720 windows, chronological 489/561/720 split, best
  epoch 9, temperature 2.462, threshold 0.637. H1: F1 0.75 / FPR 0.05 vs logistic
  0.25; degrades to F1 0.597 by H5; stage accuracy 0.916 (self-flagged as inflated —
  only one mapped attack stage). Config in training_report.json, NOT world_model.json.
- Honesty boundary is a design feature: candidate ≠ release, synthetic generator
  (seed 26153) never feeds claims, per-horizon FPR overruns (H4-5 > 0.10) documented.
- 2018 CSVs have no IPs → adapter uses unknown-src/unknown-dst sentinels, so
  bidirectional_ratio/unique_ips are degenerate on the bundled replay; ttl/fragment/
  retransmission features only come alive on the PCAP path.
- Serving: `attack-demo` → 127.0.0.1:8799; public demo = systemd user units on :8800
  behind a named cloudflared tunnel; `--public-demo` never registers POST /api/analyse.
  Vite dev proxy expects the API on 8765. Demo scenarios = prefix truncations
  (end_index 59 / 580 / 650) of the real windows CSV, forecast computed live, lru_cached.
- Known nits found during the deep read (fix candidates, low priority): version
  mismatch pyproject 0.3.0 vs `__init__.py` 0.2.0; submission scripts hard-code the
  results numbers; `getScenarios` is dead code in the frontend; repo tracks two CSVs
  that .gitignore would exclude.

## How to resume on the Mac

Clone/pull the repo, start `claude` in the repo root, and say:
"Read HANDOFF.md and continue the walkthrough at Step 2."
