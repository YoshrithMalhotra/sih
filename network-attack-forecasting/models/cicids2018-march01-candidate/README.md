# CICIDS2018 March 1 candidate

This bundled artifact makes offline inference immediately executable. It is a
candidate trained on one CIC-IDS2018 infiltration day, not a production-release
model. Read `../../docs/experiments/cicids2018-march01.md` before using or
presenting its results.

The loader verifies `model.pt` against the SHA-256 stored in `metadata.json`.
`training_report.json` includes the exact configuration, temporal boundaries,
epoch history, per-horizon metrics, fixed-threshold metrics, and per-feature
state errors.
