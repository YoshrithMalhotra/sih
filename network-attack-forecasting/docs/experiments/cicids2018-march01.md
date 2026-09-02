# Candidate experiment: CSE-CIC-IDS2018, 1 March 2018

Status: **within-day engineering benchmark; not a release model**.

## Provenance and mapping

- Official object: `Processed Traffic Data for ML Algorithms/
  Thursday-01-03-2018_TrafficForML_CICFlowMeter.csv`
- Raw CSV SHA-256:
  `b0534c5d7d8b41e03df71c6966c995d116a8ed28e61f377c8b14cdf5d28f4edf`
- Canonical flow CSV SHA-256:
  `92ce2e0141ad0d3f2a001a819a6b8df1f73ef35c073b767bceccff94a5065446`
- Window CSV SHA-256:
  `1b28d234f353e0e76c3fbdcdec05bdbb474062e9f01ead61c9c6b8d081883c22`
- 331,100 usable flow rows after removing 25 embedded duplicate headers.
- 720 one-minute windows; 155 labeled infiltration windows.
- `Infilteration` is mapped to `Lateral Movement` for this candidate only.
  This coarse mapping must be replaced with event-timeline phase annotations
  before a release claim.
- The ML CSV omits endpoints, source ports, TTL, fragmentation, and
  retransmission fields. These are not fabricated; full feature evidence must
  come from the corresponding PCAP run.

## Temporal design

- Training: windows `[0, 489)`, containing the first attack episode.
- Validation: `[489, 561)`, containing the start of the second episode.
- Test targets: `[561, 720)`, with 155 valid rolling origins after K-step bounds.
- Context: 12 minutes; horizon: 5 minutes.
- Validation selects temperature and an operational threshold with target
  FPR ≤ 0.10. The same procedure is applied independently to the logistic
  baseline. Fixed 0.5-threshold metrics are retained to avoid cherry-picking.

## Results

Operational thresholds (world model `0.6368`, one-step logistic `0.8517`):

| Horizon | Precision | Recall | F1 | FPR | Logistic F1 | Logistic FPR |
|---:|---:|---:|---:|---:|---:|---:|
| 1 | 0.800 | 0.706 | 0.750 | 0.050 | 0.250 | 0.008 |
| 2 | 0.774 | 0.727 | 0.750 | 0.057 | 0.300 | 0.008 |
| 3 | 0.676 | 0.719 | 0.697 | 0.089 | 0.308 | 0.008 |
| 4 | 0.611 | 0.710 | 0.657 | 0.113 | 0.359 | 0.008 |
| 5 | 0.541 | 0.667 | 0.597 | 0.136 | 0.308 | 0.024 |

At the common fixed threshold of 0.5, one-step F1 is `0.723` for the world
model and `0.596` for logistic regression. One-step normalized state MAE is
`0.475`; stage accuracy is `0.916`, but that number is inflated by benign
windows and a single mapped attack stage.

## Interpretation

This run demonstrates executable temporal learning and a measurable F1 gain in
one real attack day. It does **not** demonstrate unseen-pattern generalisation,
full five-stage learning, or packet-feature performance. Horizons four and five
also exceed the desired 0.10 test FPR. A release model requires raw PCAP feature
fusion, additional stage-annotated days, capture/family holdouts, confidence
intervals, and cross-dataset evaluation.

Candidate artifact hashes from the reproducible local run:

- `model.pt`: `e28288212a180e5328accb237b089ef8e7cb1150a2cf1691a6d12ee9779cf91c`
- `metadata.json`: `915d251c5404adba553cd0afd36499280dea11f2e8eb164470be026425367d34`
- `training_report.json`: `dda30d9e016a4d2fe305a6729ca8784e4190eb99a370576dc75dec92510ab361`
