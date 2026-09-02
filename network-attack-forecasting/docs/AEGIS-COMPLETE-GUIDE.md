# AEGIS Complete Guide

**SIH problem statement 26153 — AI-based Network Attack Forecasting from Network Traffic Data**

This handbook explains AEGIS from basic ideas to implementation details. Start
at the beginning if networking or machine learning is new to you. Jump to the
later sections if you need architecture, mathematics, evaluation, or judge
answers.

> Current evidence status: AEGIS is a working, fully offline engineering
> prototype with a real-data candidate model. It is not yet a release-quality,
> cross-dataset validated security product.

---

## 1. AEGIS in one sentence

AEGIS watches how a network's behaviour changes over time and forecasts the
chance and likely stage of an attack in the next few time windows.

## 2. The 30-second explanation

Most intrusion-detection systems ask: **“Is this traffic malicious right now?”**

AEGIS asks a different question: **“Given how the whole network has been
changing, what is likely to happen next?”**

It works like this:

1. Read a local PCAP or CSV file.
2. Summarise traffic into one network state per time window.
3. Give several recent states to a learned temporal model.
4. Predict the next state, then feed that prediction back into the model.
5. Repeat this for `K` future windows.
6. Show future infiltration probability, likely ATT&CK stage, important traffic
   features, and suspicious flows.

Everything runs on the defender's machine. Traffic is not sent to a cloud API.

## 3. Why forecasting matters

An attack is usually a journey, not one isolated event. An attacker may:

1. scan the network;
2. gain an initial foothold;
3. move between internal systems;
4. maintain command and control; and
5. remove sensitive information.

A static classifier can label a flow after the flow exists. A forecasting model
tries to recognise the evolving trajectory and warn about a possible next step.
That extra lead time can help an analyst investigate before the complete attack
finishes.

AEGIS therefore models **network-state transition dynamics**:

```text
recent network states → learned change pattern → possible future states
```

The formal goal is to learn:

```text
P(S[t+1] | S[t-C+1], ..., S[t])
```

where `S[t]` is the state of the network at time `t` and `C` is the number of
past states used as context.

---

# Part I — Networking basics

## 4. What is a packet?

A packet is a small unit of data travelling through a network. It can include:

- source and destination addresses;
- source and destination ports;
- a protocol such as TCP or UDP;
- control flags;
- a payload or payload-size metadata; and
- timing and routing information.

Simple analogy: a packet is one envelope moving through a postal system.

## 5. What is a flow?

A flow groups related packets into one conversation, usually using:

```text
source IP + destination IP + source port + destination port + protocol
```

Simple analogy: if packets are individual envelopes, a flow is the complete
conversation between two addresses.

## 6. Flow-level versus packet-level features

Flow-level features describe the conversation as a whole. Examples include:

- endpoints and ports;
- protocol;
- number of bytes and packets;
- connection duration;
- TCP flag ratios;
- timing statistics; and
- bidirectional balance.

Packet-level features inspect properties visible in individual packets or
packet sequences. Examples include:

- time-to-live variation;
- TCP receive-window size;
- fragmentation;
- payload-size distribution;
- retransmissions; and
- scanning patterns.

AEGIS uses both levels because either level alone can miss useful context.

## 7. What is a PCAP?

PCAP and PCAPNG are file formats containing captured packets. AEGIS processes
them locally and supports common link layers plus IPv4 and IPv6. It does not
need to decrypt payloads. Size, timing, flags, routing metadata, and other packet
properties remain useful even when content is encrypted.

## 8. What is network state?

AEGIS divides time into fixed windows, such as one minute. All traffic inside
one window becomes a numerical summary called a `NetworkState`.

```text
09:00–09:01 traffic → state S[0]
09:01–09:02 traffic → state S[1]
09:02–09:03 traffic → state S[2]
```

The state is not one host or one flow. It represents the behaviour of the
observed network during that window.

If a minute has no traffic, AEGIS preserves an explicit zero state. It does not
silently remove time, because doing so would distort temporal behaviour.

---

# Part II — What AEGIS does

## 9. End-to-end pipeline

```text
PCAP / PCAPNG ── packet decoder ─┐
                                ├── canonical traffic records
flow CSV ───── dataset adapter ──┘
                                          │
                                          ▼
                                fixed UTC time windows
                                          │
                                          ▼
                                27-feature network states
                                          │
                                          ▼
                               chronological state sequence
                                          │
                                          ▼
                       probabilistic autoregressive LSTM model
                                          │
                        ┌─────────────────┼─────────────────┐
                        ▼                 ▼                 ▼
                  future states     infiltration risk   ATT&CK stage
                        │
                        ▼
              explanation + flow traceback
```

## 10. Supported inputs

The defender console accepts:

- `.pcap`;
- `.pcapng`;
- `.cap`;
- canonical flow CSV; and
- canonical state-window CSV.

### Raw PCAP

Provides the strongest drill-down because endpoint identity and packet-level
evidence are available.

### Canonical flow CSV

Contains one row per flow with the stable AEGIS telemetry schema. It can support
flow traceback if real endpoint identities are present.

### State-window CSV

Contains already aggregated states. It can produce a forecast, but it cannot
reconstruct individual IP conversations. The dashboard says this explicitly
instead of inventing flows.

## 11. Canonical traffic schema

Dataset-specific adapters translate external columns into a stable internal
`TrafficRecord`. This separation prevents one dataset's naming conventions from
changing the model contract.

Raw records preserve:

- timestamp;
- source and destination IP;
- source and destination port;
- protocol;
- bytes, packets, and duration;
- TCP flag counts;
- inter-arrival-time statistics;
- TTL statistics;
- TCP window;
- fragmentation;
- payload-size statistics;
- retransmissions; and
- optional reviewed labels and provenance.

## 12. The 27 canonical state features

### Flow-level state features

| Feature | Simple meaning | Technical meaning |
|---|---|---|
| `flow_count` | Number of conversations | Distinct active flows in the window |
| `unique_src_ips` | Number of talking sources | Cardinality of source addresses |
| `unique_dst_ips` | Number of contacted targets | Cardinality of destination addresses |
| `unique_dst_ports` | Breadth of services reached | Cardinality of destination ports |
| `syn_ratio` | Connection-attempt intensity | SYN packets divided by TCP packets |
| `ack_ratio` | Established-traffic acknowledgement | ACK packets divided by TCP packets |
| `fin_ratio` | Normal connection closure | FIN packets divided by TCP packets |
| `rst_ratio` | Failed or reset connections | RST packets divided by TCP packets |
| `psh_ratio` | Immediate data delivery activity | PSH packets divided by TCP packets |
| `urg_ratio` | Urgent-flag activity | URG packets divided by TCP packets |
| `bytes_total` | Total transferred data | Sum of bytes in the window |
| `packets_total` | Total packet volume | Sum of packets in the window |
| `mean_flow_duration_ms` | Typical conversation length | Mean flow duration in milliseconds |
| `mean_iat_ms` | Typical traffic rhythm | Mean inter-arrival time |
| `iat_variance_ms2` | Irregularity of the rhythm | Inter-arrival-time variance |
| `max_iat_ms` | Longest traffic silence | Maximum inter-arrival time |
| `bidirectional_ratio` | Request/reply balance | Bidirectional flow relationship score |

### Packet-level state features

| Feature | Simple meaning | Technical meaning |
|---|---|---|
| `ttl_variance` | Variation in routes or hosts | Variance of packet TTL values |
| `mean_tcp_window` | Typical receive capacity | Packet-weighted mean TCP window |
| `fragment_ratio` | How often packets are split | Fragmented packets divided by packets |
| `mean_payload_bytes` | Typical carried content size | Mean payload bytes per packet |
| `payload_std_bytes` | Payload-size variation | Standard deviation of payload size |
| `payload_p95_bytes` | High end of payload size | Approximate 95th percentile payload |
| `retransmission_rate` | Repeated packet activity | Retransmissions divided by TCP packets |
| `scan_score` | Broad scan strength | Port-discovery intensity |
| `sequential_scan_score` | Ordered probing | Strength of numerically sequential scan |
| `random_scan_score` | Scattered probing | Strength of non-sequential scan |

The raw record also retains protocol and endpoint identity even though the
fixed-size model vector focuses on aggregated behaviour.

---

# Part III — Attack stages and outputs

## 13. ATT&CK-aligned stages

AEGIS predicts benign traffic or one of five defender-friendly phases:

| Stage | Simple meaning | Example behaviour |
|---|---|---|
| Reconnaissance | Find a way in | Host discovery and port scanning |
| Initial Access | Gain a foothold | Exploit or suspicious authentication |
| Lateral Movement | Move internally | East-west access between internal hosts |
| Command & Control | Maintain control | Repeated beacon-like external communication |
| Exfiltration | Remove information | Unusual outbound data transfer |

These are broad operational phases. A release model requires carefully reviewed
timeline annotations. A dataset label must not be casually renamed into an
ATT&CK phase without evidence.

## 14. Infiltration probability

For every future window, AEGIS returns a number between 0 and 1.

```text
0.12 = low forecast risk
0.64 = approximately the bundled candidate alert threshold
0.90 = very high forecast risk
```

This probability is decision support, not proof of compromise. It must be read
with the horizon, model status, data quality, stage, and explanations.

## 15. K-step forecasting

If `K = 5` and one window is one minute, the model forecasts five minutes:

```text
T+1 → T+2 → T+3 → T+4 → T+5
```

The model predicts `T+1`, feeds that predicted state back into the decoder, and
uses it to predict `T+2`. This recursive rollout continues to `T+K`.

Because later predictions depend on earlier predictions, uncertainty and error
can grow with horizon. Evaluation must therefore report each horizon
separately.

## 16. Explanations

Each risk prediction includes signed gradient-times-input attribution.

- Large magnitude means the prediction is sensitive to that feature.
- Positive sign means the observed feature pushed risk upward.
- Negative sign means the observed feature pushed risk downward.

This is not causality. It explains model sensitivity, not a guaranteed reason
that an attacker acted.

## 17. Flow traceback

When raw PCAP or canonical flow telemetry is available, AEGIS connects
state-level drivers back to recent flows. It ranks flows using the relevant
feature measurements and returns:

- source and destination;
- ports;
- protocol;
- packets and bytes;
- suspicion score; and
- reasons such as “high scan intensity” or “high retransmission rate.”

The dashboard can search, filter, sort, and display endpoint topology for these
flows. Topology is evidence from the uploaded file, not a claim of live network
discovery.

---

# Part IV — The model, from intuition to mathematics

## 18. World-model intuition

Imagine learning the rules of motion in a game. If you know the recent game
states, you can estimate the next state. AEGIS applies the same idea to network
behaviour.

The model learns how a state tends to change:

```text
S[t] → S[t+1]
```

It is called a world model because it models the evolution of the observed
environment instead of directly classifying one isolated record.

## 19. Context encoder

The bundled candidate uses 12 context windows. A recurrent LSTM encoder reads:

```text
S[t-11], S[t-10], ..., S[t]
```

Its hidden state compresses recent temporal behaviour into a learned
representation.

## 20. Autoregressive decoder

An `LSTMCell` decodes future states one step at a time. At each step, the model
produces three outputs:

1. parameters of the next-state distribution;
2. an infiltration-risk logit; and
3. logits for benign plus five attack stages.

The predicted next-state mean is a residual update:

```text
μ[t+1] = current_state + learned_delta
```

The state head also predicts diagonal log variance. This represents uncertainty
for each state feature under a Gaussian assumption.

## 21. Model equations

For context `X = S[t-C+1:t]`, the encoder produces hidden and cell states:

```text
(h[t], c[t]) = LSTM_encoder(X)
```

For each future step `k`:

```text
(h[k], c[k]) = LSTMCell(x[k-1], h[k-1], c[k-1])
```

The output heads compute:

```text
(Δμ[k], log σ²[k]) = state_head(h[k])
μ[k]                 = x[k-1] + Δμ[k]
risk_logit[k]        = risk_head(h[k])
stage_logits[k]      = stage_head(h[k])
```

Risk probability after temperature calibration is:

```text
p[k] = sigmoid(risk_logit[k] / T)
```

Stage probabilities are:

```text
P(stage=j) = softmax(stage_logits)[j]
```

During recursive inference:

```text
x[k] = μ[k]
```

## 22. Training losses

The transition head uses Gaussian negative log-likelihood. In simplified form:

```text
L_state = 0.5 × mean(log σ² + (target - μ)² × exp(-log σ²))
```

The risk head uses weighted binary cross-entropy. The stage head uses
multi-class cross-entropy. The combined objective is:

```text
L_total = L_state + λ_risk L_risk + λ_stage L_stage
```

The default configuration uses risk weight `1.0` and stage weight `0.5`.

## 23. Teacher forcing versus rollout

During training, the decoder can receive the real future state at the next
training step. This is teacher forcing and improves learning stability.

During validation, testing, and real inference, future truth is unavailable.
The model must consume its own prediction. Evaluation therefore uses recursive
rollout, matching actual deployment behaviour.

## 24. Scaling and leakage prevention

Features such as bytes and ratios have very different ranges. AEGIS standardises
them using a mean and scale fitted only on the training period.

The validation or test period must never influence:

- scaler statistics;
- class weights;
- model optimisation;
- early stopping decisions outside validation;
- calibration outside validation; or
- threshold selection outside validation.

This prevents information from the future leaking into training.

## 25. Optimisation and reproducibility

The neural training path uses:

- deterministic seed configuration;
- AdamW;
- weight decay;
- gradient clipping;
- chronological splits;
- early stopping on validation loss;
- temperature calibration on validation; and
- saved JSON configuration plus checksum-protected weights.

An artifact stores:

- artifact version;
- exact feature ordering;
- exact stage ordering;
- model dimensions;
- scaler values;
- interval length;
- calibration temperature;
- alert threshold; and
- SHA-256 weight checksum.

Loading fails if the schema or checksum does not match.

---

# Part V — Evaluation

## 26. Why chronological splitting is mandatory

Randomly shuffling windows would allow nearly identical neighbouring traffic
states to appear in both training and test data. That would exaggerate
performance.

AEGIS keeps time ordered:

```text
earlier time → training
later time   → validation
latest time  → test
```

The system also needs capture-level or attack-family holdouts for strong claims
about unseen attacks.

## 27. Logistic-regression baseline

The required baseline is logistic regression trained on the same canonical
features and evaluated at the same forecast origin.

The comparison is fair only if both models receive the same information and
respect the same split.

The conceptual difference is:

```text
Logistic regression: current features → future attack label
AEGIS world model:    state history → future states → risk and stage
```

## 28. Metrics in simple words

### Precision

Of all alerts produced, how many were correct?

```text
precision = true positives / (true positives + false positives)
```

### Recall

Of all real attacks, how many did the system catch?

```text
recall = true positives / (true positives + false negatives)
```

### F1 score

The harmonic balance of precision and recall.

```text
F1 = 2 × precision × recall / (precision + recall)
```

### False-positive rate

Of all truly benign samples, how many incorrectly raised an alert?

```text
FPR = false positives / (false positives + true negatives)
```

Lower is better, but a low FPR alone is not useful if recall collapses.

### Brier score

The mean squared error of probability forecasts. It measures whether predicted
probabilities match outcomes. Lower is better.

### Stage accuracy

The fraction of predicted stages matching reviewed labels. This number can be
misleading when benign windows dominate or only one attack stage is available.

### State MAE

Mean absolute error between predicted and real future feature values.
Normalised state MAE makes differently scaled features more comparable.

## 29. Calibration

A model can rank examples correctly but output overconfident probabilities.
Temperature scaling adjusts risk logits using validation data:

```text
calibrated_probability = sigmoid(logit / temperature)
```

Threshold selection is separate from calibration. The bundled candidate chooses
an operational threshold on validation while targeting a maximum validation FPR
of `0.10`.

---

# Part VI — Current real-data candidate

## 30. Dataset and split

The bundled candidate uses the CSE-CIC-IDS2018 processed traffic for Thursday,
1 March 2018.

- 331,100 usable flow rows;
- 720 one-minute state windows;
- 155 labelled infiltration windows;
- 12-minute context;
- 5-minute default horizon;
- training windows `[0, 489)`;
- validation windows `[489, 561)`; and
- later test targets beginning at window `561`.

For this candidate only, the dataset label `Infilteration` is coarsely mapped to
`Lateral Movement`. This does not provide true five-stage training evidence.

## 31. Candidate results

| Horizon | Precision | Recall | F1 | FPR | Logistic F1 | Logistic FPR |
|---:|---:|---:|---:|---:|---:|---:|
| 1 | 0.800 | 0.706 | 0.750 | 0.050 | 0.250 | 0.008 |
| 2 | 0.774 | 0.727 | 0.750 | 0.057 | 0.300 | 0.008 |
| 3 | 0.676 | 0.719 | 0.697 | 0.089 | 0.308 | 0.008 |
| 4 | 0.611 | 0.710 | 0.657 | 0.113 | 0.359 | 0.008 |
| 5 | 0.541 | 0.667 | 0.597 | 0.136 | 0.308 | 0.024 |

Additional one-step facts:

- operational world-model threshold: `0.6368`;
- one-step stage accuracy: `0.916`;
- one-step normalised state MAE: `0.475`;
- common fixed-0.5-threshold world-model F1: `0.723`; and
- common fixed-0.5-threshold logistic F1: `0.596`.

## 32. Correct interpretation of the candidate

The candidate demonstrates:

- a real-data temporal training path;
- recursive K-step inference;
- calibrated risk output;
- checksum-protected offline weights;
- one chronological test period; and
- measurable one-day F1 improvement over the tuned baseline.

It does **not** demonstrate:

- cross-dataset generalisation;
- unseen attack-family generalisation;
- full five-stage learning;
- complete packet-feature performance from the processed ML CSV;
- production readiness; or
- a guarantee that a network is safe.

Horizons four and five exceed the desired `0.10` FPR on this test period. That
must be stated, not hidden.

---

# Part VII — Dashboard guide

## 33. Mission Control

The first viewport answers three questions:

1. What may happen next?
2. When may risk cross the calibrated alert line?
3. What should an analyst inspect first?

The risk ring shows the maximum forecast probability, not current ground truth.
The forecast curve shows every future window and the calibrated threshold.

## 34. Replay scenarios

The dashboard includes three real-traffic replay perspectives:

- **Pre-attack lead-in:** a guided training-era replay for explaining product
  flow, not held-out evidence.
- **Held-out attack:** a later test-period window during reviewed activity.
- **Held-out clear:** a later clear-period window.

The evidence label under the forecast explains which kind of replay is visible.

## 35. Operator controls

The operator bar supports:

- `K3`, `K5`, `K8`, and `K10` replay horizons;
- current source and input-format identity;
- copying an operator-ready summary;
- downloading a Markdown forecast report; and
- downloading the complete JSON result.

Uploaded files use the horizon selected in the upload dialog. Because uploads
are deleted from the temporary analysis directory after inference, changing
their horizon requires rerunning the file. This is intentional data hygiene.

## 36. ATT&CK progression

The five-stage track shows the maximum predicted probability for each phase
across the selected horizon. The highlighted phase is the model's strongest
stage prediction. It does not claim that every earlier stage was observed.

## 37. Explainability workspace

Select `T+1`, `T+2`, and later buttons to inspect a specific forecast. Each row
shows:

- friendly feature name;
- whether it raised or reduced risk;
- relative signed influence; and
- a plain-language description.

## 38. Traffic pulse

Switch between flow, packet, and byte charts for the observed context. This
section describes what the model saw before starting its rollout.

## 39. Flow investigation

For PCAP or canonical flow input, the flow workspace supports:

- search by IP, port, protocol, or explanation;
- protocol filtering;
- sorting by suspicion, bytes, or packets;
- table view; and
- topology view when real endpoint identities exist.

Processed CICFlowMeter CSVs may omit endpoint identities. AEGIS does not invent
them. Use the corresponding raw PCAP for full topology evidence.

## 40. Evidence Lab

The evidence section compares the world model and logistic regression on the
same features. It shows precision, recall, F1, FPR, stage accuracy, sample count,
and horizon degradation.

Candidate evidence and honesty boundaries remain visible in the interface so a
flashy dashboard cannot hide missing validation.

## 41. Presentation view and keyboard behaviour

**Present** enters browser fullscreen and hides the sidebar to create a clean
presentation surface. Exit fullscreen normally or click **Exit demo**.

Press `U` outside a text field to open local traffic analysis.

All clickable controls have keyboard focus states, and reduced-motion browser
preferences disable non-essential animation.

---

# Part VIII — Running the project

## 42. Installation

```bash
cd network-attack-forecasting
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -e '.[dev,ml,demo]'
(cd web && npm ci && npm run build)
```

The dashboard bundle is packaged with the Python project. Node.js is needed to
rebuild the frontend, not to run the already compiled console.

## 43. Start the dashboard

```bash
.venv/bin/attack-demo
```

Custom interface and port:

```bash
.venv/bin/attack-demo --host 127.0.0.1 --port 8799
```

Public read-only replay service:

```bash
.venv/bin/attack-demo --host 127.0.0.1 --port 8800 --no-open --public-demo
```

This mode removes `/api/analyse`, hides upload controls, and labels inference as
a server replay. It exists for public demonstrations; PCAP and CSV analysis
remain local-only.

## 44. Run tests

```bash
make test
```

This runs Python linting, the Python test suite, frontend linting, TypeScript
compilation, and a production frontend build.

## 45. Extract traffic

```bash
.venv/bin/attack-extract capture.pcapng \
  --output state-windows.csv \
  --window-seconds 60
```

Canonical flow CSV:

```bash
.venv/bin/attack-extract canonical-flow.csv \
  --format flow-csv \
  --output state-windows.csv \
  --window-seconds 60
```

## 46. Train the world model

```bash
.venv/bin/attack-train-world labeled-state-windows.csv \
  --config config/world_model.json \
  --output-dir artifacts/world-run-001
```

## 47. Forecast from the command line

```bash
.venv/bin/attack-forecast-world recent-state-windows.csv \
  --artifact-dir artifacts/world-run-001 \
  --steps 5
```

Add `--include-state` to include the predicted mean and standard deviation for
all 27 future-state features.

## 48. Important local API routes

| Route | Purpose |
|---|---|
| `GET /api/health` | Confirm frontend and artifact readiness |
| `GET /api/scenarios` | List honest replay choices |
| `GET /api/demo/{scenario}?steps=K` | Run a bundled replay |
| `POST /api/analyse` | Analyse an uploaded local file |
| `GET /api/openapi.json` | Machine-readable local API contract |

The interactive third-party API documentation UI is disabled so the offline
console does not depend on CDN assets.

---

# Part IX — Security and privacy

## 49. Offline boundary

AEGIS inference requires no:

- API key;
- cloud model;
- telemetry collector;
- external database; or
- CDN at runtime.

Uploaded files are written to a temporary local directory, processed, and
removed when analysis completes.

## 50. Interface hardening

The local service includes:

- an explicit 256 MB upload limit;
- file-extension allowlisting;
- analysis parameter bounds;
- content-security policy;
- denial of framing;
- restrictive browser permissions;
- immutable caching for hashed assets; and
- no caching for the application shell.

This is useful engineering hygiene, not a substitute for authentication if the
service is exposed to an untrusted network.

## 51. Intended use

AEGIS is offline decision support. A human analyst should review predictions.
The candidate must not autonomously:

- block an IP;
- isolate a machine;
- accuse a person or organisation;
- claim payload decryption; or
- guarantee that traffic is benign.

---

# Part X — Winning SIH responsibly

## 52. The strongest differentiator

Do not pitch AEGIS as “another IDS classifier.” Say:

> AEGIS learns the transition dynamics of time-windowed network state and rolls
> the learned state forward to forecast risk, ATT&CK progression, and evidence
> across multiple future horizons.

## 53. What the team should demonstrate live

1. Show **LOCAL / OFFLINE / VERIFIED**.
2. Switch between the three honest replays.
3. Change forecast horizon from `K3` to `K5` or `K8`.
4. Upload a prepared PCAP with real endpoint identities.
5. Point to the risk threshold crossing.
6. Show the predicted ATT&CK phase.
7. Select a forecast step and explain its drivers.
8. Search or filter suspicious flows.
9. Open topology view.
10. Download the Markdown report.
11. Compare F1 and recall with logistic regression.
12. State the candidate limitation before a judge has to ask.

## 54. A simple presentation script

> Existing IDS tools mainly classify traffic that already exists. AEGIS learns
> how the whole network changes over time. It converts local PCAP or CSV traffic
> into 27 flow-and-packet features per time window, uses 12 recent windows as
> context, and rolls a probabilistic LSTM forward several steps. The defender
> gets a future risk curve, likely ATT&CK stage, reasons, and suspicious flows.
> Everything works offline. Our current real-data candidate beats a same-feature
> logistic baseline in one chronological test period, while cross-dataset and
> unseen-family validation remain explicit release gates.

## 55. Judge questions and strong answers

### “Is this just classification?”

No. Classification directly predicts a label from current features. The primary
AEGIS model is trained to predict the distribution of the next network state
and recursively rolls that state forward. Risk and stage heads are attached to
the temporal decoder.

### “How do you prevent data leakage?”

Windows remain chronological. Scaling is fitted only on training. Early
stopping, temperature, and threshold use validation. The test period is later
and never used to fit the model.

### “Why compare with logistic regression?”

It is the required simple baseline. Both models use the same canonical features
at the same forecast origin, isolating the value of temporal dynamics.

### “Can it handle unseen attacks?”

The architecture is behavioural rather than signature-based, which is a good
foundation. The current candidate does not prove unseen-family generalisation.
That claim requires attack-family and cross-dataset holdouts.

### “Why are later-horizon metrics worse?”

Recursive forecasts accumulate error because each predicted state influences
the next. Reporting this degradation is more honest than reporting only the
best horizon.

### “Is the probability calibrated?”

The candidate uses temperature scaling on validation and selects its alert
threshold on validation with an FPR target. Calibration must be rechecked under
deployment distribution shift.

### “Why not use SHAP?”

The working model uses signed gradient-times-input attribution because it works
directly with the temporal neural input and remains offline. It explains model
sensitivity, not causality. SHAP can be added as a comparison later.

### “Does it read encrypted payloads?”

It does not decrypt content. It uses metadata such as payload size, timing,
flags, retransmissions, routes, and traffic shape.

### “Why does the demo sometimes have no flagged flows?”

State-window input has already discarded endpoint identity. AEGIS refuses to
fabricate it. Upload PCAP or canonical flow data for traceback.

### “Is it production ready?”

No. It is an executable offline candidate with chronological real-data
evidence. Release readiness still requires raw-PCAP fusion, multi-dataset and
unseen-family evaluation, confidence intervals, robustness testing, and reviewed
five-stage labels.

## 56. Recommended team roles

### Presenter

Own the problem, differentiator, live workflow, and close.

### Model lead

Explain state transitions, recursive rollout, training loss, calibration, and
leakage controls.

### Data lead

Explain PCAP/flow features, adapters, stage mapping, provenance, and split
policy.

### Evaluation lead

Explain precision, recall, F1, FPR, baseline fairness, horizon degradation, and
release gates.

Every teammate should be able to give the 30-second explanation and state the
honesty boundary.

---

# Part XI — Remaining work

## 57. Release-quality roadmap

Priority order:

1. Derive complete flow and packet features from raw CSE-CIC-IDS2018 PCAP.
2. Create reviewed multi-stage timelines instead of coarse flow-label mapping.
3. Add additional CIC capture days.
4. Hold out complete attack families or captures.
5. Evaluate transfer on UNSW-NB15 and CTU-13.
6. Add confidence intervals and repeated seeded runs.
7. Test corrupted captures, packet loss, NAT, and distribution shift.
8. Measure inference throughput and memory use on target offline hardware.
9. Fill the release model card with hashes, environment, commits, and results.
10. Record the final two-minute demo only after release evidence is frozen.

## 58. Known technical limitations

- Passive retransmission inference can be approximate under reordering,
  asymmetric capture, or TCP sequence wrap.
- Encrypted content is not inspected.
- Packet loss and sampling can change feature distributions.
- NAT can obscure endpoint identity.
- Gradient attribution is sensitivity, not causation.
- Recursive error grows with horizon.
- Dataset labels may not align cleanly with operational ATT&CK phases.
- The bundled candidate represents one day and one coarsely mapped stage.

---

# Part XII — Troubleshooting

## 59. `attack-demo` is not found

Use a hyphen:

```bash
.venv/bin/attack-demo
```

Do not use `.venv/bin/attack/demo`.

## 60. Dashboard opens locally but not on another machine

`127.0.0.1` accepts only the same machine. Bind to a trusted private interface
or use a private tunnel such as Tailscale Serve. Do not expose the unauthenticated
candidate directly to the public internet.

## 61. “Not enough state windows”

The input must produce at least the artifact's context length. The bundled
candidate needs 12 windows. Increase capture duration or reduce window size
carefully.

## 62. State CSV has no flow topology

This is expected. State vectors do not contain raw endpoint identity. Use PCAP
or canonical flow input.

## 63. Model checksum error

The weights changed or no longer match metadata. Do not bypass the check. Restore
the matching artifact or retrain and save a complete new artifact.

## 64. A replay and an uploaded file show different behaviour

Replays have fixed provenance and reviewed time positions. An upload uses the
file's latest available context. Different traffic should produce different
forecasts.

---

# Part XIII — Glossary

| Term | Meaning |
|---|---|
| Artifact | Saved model weights plus metadata and calibration |
| ATT&CK | MITRE knowledge base for adversary tactics and techniques |
| Autoregressive | Using an earlier prediction to produce a later prediction |
| Baseline | Simpler comparison model used to measure added value |
| Calibration | Aligning predicted probabilities with observed frequencies |
| Context | Recent states supplied to the model |
| Exfiltration | Unauthorised removal of data |
| Feature | Numerical measurement used by a model |
| Flow | Grouped network conversation |
| FPR | Fraction of benign examples incorrectly alerted |
| Hidden state | Learned LSTM memory representation |
| Horizon | How far into the future the model forecasts |
| IAT | Inter-arrival time between traffic events |
| Infiltration | Attacker progression into and through a network |
| LSTM | Recurrent neural network designed to retain sequence information |
| Logit | Raw model score before sigmoid or softmax |
| Packet | Small unit of network data |
| PCAP | File containing captured network packets |
| Rollout | Repeatedly applying the transition model into the future |
| State | Fixed-size summary of network behaviour in one time window |
| Teacher forcing | Using the true previous target during decoder training |
| Temporal leakage | Future information accidentally influencing training |
| Temperature scaling | Post-training probability calibration method |
| World model | Model that learns how an observed environment evolves |

---

# Final takeaway

AEGIS is strongest when described accurately:

> It is a fully offline, interpretable network-state forecasting system. It
> learns temporal transition dynamics, recursively forecasts several future
> states, estimates infiltration probability and ATT&CK phase, explains the
> traffic features driving each step, and compares fairly with logistic
> regression. The current candidate proves the pipeline on one chronological
> real-data experiment; broader generalisation remains the next evidence goal.
