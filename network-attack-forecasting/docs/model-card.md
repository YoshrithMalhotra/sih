# AEGIS world model — model card template

## Status

No release-quality real-data weights are currently bundled. Populate this card
for every candidate artifact; never replace missing evidence with synthetic
metrics.

## Artifact identity

- Run ID / Git commit:
- Weight SHA-256:
- Artifact format version:
- Training configuration SHA-256:
- Python / PyTorch / hardware:
- Training start/end UTC:

## Intended use

Offline decision support for forecasting malicious network-state progression in
enterprise or Critical Information Infrastructure traffic. Predictions require
human analyst review and must not autonomously block, isolate, or attribute a
host. Not intended for payload decryption, identity attribution, or guarantees
that a network is safe.

## Training and evaluation data

- Dataset/capture IDs and hashes:
- License and citations:
- Time range and window width:
- Stage-mapping review:
- Train/validation/test boundaries:
- Completely held-out capture/family:
- Known exclusions or corrupted rows:

## Results

Record precision, recall, F1, false-positive rate, Brier score, stage accuracy,
and state error for each horizon. Include the same-feature logistic baseline,
confidence intervals, threshold, and calibration partition. Include cross-dataset
results separately from within-dataset results.

## Limitations and risk controls

- Dataset traffic may not represent the deployment network or current attacks.
- Gradient × input attribution describes model sensitivity, not causality.
- Retransmission identification from passive PCAP is approximate under severe
  reordering, asymmetric visibility, or TCP sequence wrap.
- Encrypted payload contents are not inspected; only size/timing metadata is used.
- Distribution shift, capture loss, NAT, and sampling can degrade forecasts.
- Operators should monitor calibration and false positives before any pilot.
