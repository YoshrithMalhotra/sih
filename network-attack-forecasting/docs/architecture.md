# AEGIS architecture — SIH26153

## Objective and boundary

AEGIS forecasts attacker progression by learning a distribution over future
network states. It does not treat isolated flows as the primary prediction
unit. Given context windows `S[t-C+1:t]`, the production model rolls forward
`K` states and emits `P(S[t+k] | S[t-C+1:t])`, infiltration risk, attack stage,
uncertainty, and an explanation for every horizon.

The software is fully local. PCAP contents, features, model inputs, and results
never require a network service. Engineering controls are production-oriented;
model performance remains experimental until real cross-dataset benchmarks and
reviewed weights are published.

## Data and state plane

```text
PCAP / PCAPNG ── streaming decoder ─┐
                                    ├─ canonical TrafficRecord stream
Dataset flow CSV ─ dataset adapter ─┘             │
                                                   ▼
                                    fixed UTC time-window aggregation
                                                   │
                                                   ▼
                                      27-dimensional NetworkState
                                                   │
                            chronological train / validation / test split
```

The raw schema keeps endpoint/port/protocol identity, all TCP flag counts,
bytes, packets, duration, IAT mean/variance/max, TTL moments, TCP window,
fragments, payload moments/p95, retransmissions, and labels. Dataset-specific
column and label mappings live outside the canonical schema.

Window aggregation derives active-flow and endpoint cardinalities,
bidirectionality, packet-weighted statistics, sequential/randomized SYN-scan
scores, and the full flow/packet feature vector. Missing time intervals become
explicit zero states so elapsed time is never silently compressed. Input is
streamed, timestamp order is enforced, and file/packet/window limits bound
resource use.

## Learned transition model

The primary `ProbabilisticLSTM` encodes `C` past state vectors. An
autoregressive `LSTMCell` then decodes K future steps. At each step it produces:

1. a residual state mean and diagonal log variance (Gaussian state NLL);
2. an infiltration logit (weighted binary cross entropy); and
3. benign plus five attack-stage logits (cross entropy).

Training uses teacher-forced future states; validation and testing use recursive
model outputs. Normalization statistics are fitted only on the training period.
The optimizer uses deterministic seeds, AdamW, gradient clipping, validation
early stopping, and a held-out risk-temperature fit. A ridge linear transition
model remains a dynamics sanity check. Logistic regression receives the same
canonical feature vector at the same forecast origin and is reported separately
for each horizon.

Artifacts contain only a state dictionary plus JSON metadata: version, exact
feature ordering, stage ordering, architecture, scaler, interval, calibration
temperature, and SHA-256 weight checksum. Loading rejects changed schemas,
unsupported versions, and modified weights.

## Inference and defender interface

The local analysis service performs extraction, verifies that enough context is
present, loads the checked artifact, and recursively forecasts any requested K.
Risk explanations use signed gradient × input attribution over the complete
context. Magnitude measures influence; sign indicates whether the observed
feature pushed risk up or down. State attribution is traced back to recent raw
flows by percentile-ranking corresponding flow measurements, producing endpoint,
port, protocol, score, and concrete reasons.

The React/TypeScript command center is a layered working surface backed by a
local FastAPI bridge: honest real-traffic replays or local upload first, then
the probability timeline, ATT&CK path, plain-language feature attribution,
flagged flows, telemetry, architecture, and held-out benchmark evidence.
State-only CSV supports prediction but cannot reconstruct flow identity, so the
interface states that limitation instead of fabricating flow detail.

## Evaluation and remaining validation gates

Every horizon reports precision, recall, F1, false-positive rate, Brier score,
stage accuracy, state MAE, and the matching logistic baseline. Temporal target
partitions never overlap. Release-quality weights additionally require:

- training on documented CIC/CTU/UNSW capture timelines;
- capture-level and attack-family holdouts, not random flow splits;
- cross-dataset evaluation for unseen-pattern evidence;
- calibrated-threshold selection on validation data only;
- robustness tests for corrupted captures and distribution shift; and
- recorded dataset hashes, environment lock, commit, and model-card results.

No synthetic or in-sample metric is accepted as evidence for these gates.
