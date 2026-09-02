# Two-minute demo script

Target duration: 1:50–1:58. Record fully offline with the bundled candidate
artifact. Keep the synthetic generator out of the judged demo.

## 0:00–0:15 — Why forecasting

“Traditional IDS classifies an isolated flow after it appears. An infiltration
is a trajectory: scanning, access, internal movement, command and control, then
exfiltration. AEGIS learns how the complete network state changes and simulates
that trajectory before the next stages finish.”

Show the AEGIS command center, the **LOCAL / OFFLINE / VERIFIED** system card,
and the pre-attack replay selector.

## 0:15–0:38 — Ingest both traffic levels

Upload a prepared PCAP/PCAPNG. Set 60-second windows and five forecast steps.

“The local extractor combines NetFlow-style endpoints, ports, flags, bytes,
packets, durations and timing with PCAP-derived TTL, TCP window, fragmentation,
payload distribution, scan sequencing, and retransmissions. Empty intervals are
preserved; dataset adapters cannot alter the canonical state schema.”

Open **Analyse traffic**, drop the prepared capture, and click
**Run offline forecast**.

## 0:38–1:08 — Forecast, not classify

Point to the peak-risk ring, probability trajectory, and ATT&CK progression.

“Twelve observed windows enter a probabilistic autoregressive LSTM. It learns
the distribution of the next state, rolls its own predictions forward five
times, and jointly estimates infiltration risk and MITRE-aligned stage. Risk is
temperature-calibrated on a later validation period.”

## 1:08–1:30 — Explain and investigate

Select the highest-risk step in **Why the model thinks this**, then show the
plain-language driver explanation and flagged flows.

“Every step has signed gradient-times-input attribution. AEGIS traces those
state drivers back to the recent raw flows, showing the exact endpoints, ports,
protocol, score, and reasons an analyst should investigate. State-only CSV can
forecast, but correctly cannot reconstruct flow identities.”

## 1:30–1:50 — Evidence and honesty

Scroll to **World model vs baseline** and the K-step evidence chart.

“On a chronologically held-out part of a real CIC-IDS2018 infiltration day,
one-step F1 is 0.75 with 0.05 false-positive rate. The tuned logistic baseline
reaches 0.25 F1 at 0.008 FPR. At the common 0.5 threshold the comparison is 0.723
versus 0.596 F1. This candidate is not our final generalisation claim; raw-PCAP
fusion and held-out attack-family evaluation remain release gates.”

## 1:50–1:58 — Close

“AEGIS turns traffic telemetry into an interpretable forward simulation for
proactive defence—fully open source and fully offline.”
