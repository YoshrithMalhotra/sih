# SIH26153 — AI based Network Attack Forecasting from Network Traffic Data

- **Organisation:** National Technical Research Organisation (NTRO)
- **Category:** Software
- **Theme:** Blockchain & Cybersecurity
- **Idea deadline:** 20 September 2026

## Objective

Build a fully open-source, offline software prototype that learns the evolving
state of a computer network from traffic telemetry and forecasts the likelihood
and progression of malicious activity before compromise is completed. The core
deliverable is a learned world model of state-transition dynamics
`P(S[t+1] | S[t])`, not a static benign/malicious classifier.

## Required inputs

The system must use both levels of traffic information:

- **Flow level:** source/destination address and port, TCP flags, protocol,
  bytes, packets, duration, inter-arrival-time statistics, and bidirectional
  flow ratios.
- **Packet level:** TTL statistics, TCP window size, IP fragmentation flags,
  payload-size distribution, port-scan signatures, and retransmissions.

Public sources may include CIC-IDS2017/2018, UNSW-NB15, CTU-13, CICIoT2023,
LANL authentication data, and DARPA intrusion-detection datasets. MITRE ATT&CK,
CAPEC, and CVE/NVD may be used as public knowledge bases.

## Model and outputs

- Represent each time window as a structured feature vector or graph.
- Learn temporal transition dynamics with an LSTM, Temporal Transformer, GNN,
  latent-state model, or another suitable architecture.
- Roll the learned model forward K steps from current traffic.
- Output an infiltration-probability timeline.
- Map predicted behaviour to Reconnaissance, Initial Access, Lateral Movement,
  Command & Control, or Exfiltration.
- Identify the flags, ports, or flow patterns driving each prediction through
  attention, SHAP, or equivalent explainability.
- Generalise to unseen attack patterns rather than memorising signatures.

## Evaluation deliverables

- CSV and PCAP feature extraction.
- Training scripts, reproducible configuration, and model weights.
- Offline demo interface showing probability timeline, flagged flows, stages,
  and explanations.
- F1, precision, recall, and false-positive rate compared with a logistic
  regression baseline trained on the same features.
- Source code, setup README, architecture document (maximum two pages), demo
  video (maximum two minutes), and technical presentation (maximum five slides).

The full source text remains available in `notes/ps-full.json` under problem
statement ID `26153`.
