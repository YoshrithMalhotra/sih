# Dataset plan and provenance

Real artifacts must record the source URL, retrieval date, cryptographic hashes,
adapter version, capture IDs, time range, and reviewed stage mapping. Raw data is
kept outside Git.

## Primary benchmark — CSE-CIC-IDS2018

- Official source: <https://www.unb.ca/cic/datasets/ids-2018.html>
- Official public bucket: `s3://cse-cic-ids2018/`
- Retrieval: `aws s3 sync --no-sign-request --region us-east-1
  s3://cse-cic-ids2018/ DATA_ROOT/cse-cic-ids2018/`
- Contents: per-day PCAP, host/event logs, and CICFlowMeter CSVs.
- Required citation: I. Sharafaldin, A. H. Lashkari, A. A. Ghorbani,
  “Toward Generating a New Intrusion Detection Dataset and Intrusion Traffic
  Characterization,” ICISSP 2018.

Use the raw PCAP path to derive packet features with `attack-extract`. Adapt flow
CSVs with `attack-adapt-cicids` and the reviewed stage-map JSON. Do not infer a
MITRE phase from an unknown label. The dataset's published day/scenario timeline
should supply transition annotations; static per-flow labels alone are not
sufficient evidence of kill-chain progression.

## Cross-dataset tests

### UNSW-NB15

- Official source: <https://research.unsw.edu.au/projects/unsw-nb15-dataset>
- Academic/public research use is granted by the publisher; commercial use
  requires agreement with the authors.
- Includes raw PCAP/Bro/Argus data, 49 traffic features, timestamps, and nine
  attack families. Use capture/family holdouts to test unseen-pattern behavior.
- Cite N. Moustafa and J. Slay, “UNSW-NB15: a comprehensive data set for network
  intrusion detection systems,” MilCIS 2015.

### CTU-13

- Official source: <https://www.stratosphereips.org/datasets-ctu13>
- CC-BY; 13 independent botnet scenarios with binetflow and PCAP variants.
- Useful for capture-level Command & Control transfer testing, not for covering
  every attack phase.
- Cite S. Garcia et al., “An empirical comparison of botnet detection methods,”
  Computers & Security 45 (2014), 100–123.

## Required split policy

1. Sort within each capture by timestamp and build fixed-width states.
2. Fit normalization and class weights on training captures/windows only.
3. Tune early stopping, calibration, and decision threshold only on validation.
4. Keep test timestamps strictly later when evaluating within a capture.
5. Also report a capture or attack family excluded entirely from training.
6. Report per-horizon metrics and aggregate results without merging duplicated
   rolling targets across splits.

Synthetic data is only a pipeline smoke test and never enters reported results.

The repository includes only the 244 KB processed state-window replay used by
the dashboard. Raw CIC-IDS2018 captures and flow exports remain excluded from
Git and must be retrieved from the official source above.
