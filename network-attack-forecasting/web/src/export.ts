import type { AnalysisPayload } from './types'

const percent = new Intl.NumberFormat('en-IN', { style: 'percent', maximumFractionDigits: 1 })

export function downloadAnalysisJson(data: AnalysisPayload): void {
  downloadText(
    `${analysisStem(data)}.json`,
    JSON.stringify(data, null, 2),
    'application/json',
  )
}

export function downloadAnalysisMarkdown(data: AnalysisPayload): void {
  downloadText(
    `${analysisStem(data)}.md`,
    buildAnalysisMarkdown(data),
    'text/markdown',
  )
}

export function operatorSummary(data: AnalysisPayload): string {
  const alert = data.headline.first_alert_step
    ? `crosses its calibrated alert line at T+${data.headline.first_alert_step}`
    : 'stays below its calibrated alert line across the selected horizon'
  const delivery = data.delivery.mode === 'public-demo'
    ? 'AEGIS replayed the bundled scenario through its public read-only demo.'
    : `AEGIS analysed ${data.source.name} fully offline.`
  return `${delivery} Peak infiltration risk is ${percent.format(data.headline.peak_probability)} at T+${data.headline.peak_step}; the likely phase is ${data.headline.peak_stage} (${percent.format(data.headline.stage_confidence)} stage confidence). The forecast ${alert}. ${data.headline.recommended_action}`
}

export function buildAnalysisMarkdown(data: AnalysisPayload): string {
  const forecastRows = data.forecast.map((step) => {
    const drivers = step.drivers.slice(0, 3).map((driver) => `${driver.label} (${signed(driver.attribution)})`).join(', ')
    return `| T+${step.step} | ${percent.format(step.infiltration_probability)} | ${escapeCell(step.predicted_stage)} | ${step.alert ? 'Yes' : 'No'} | ${escapeCell(drivers)} |`
  }).join('\n')
  const flowSection = data.flagged_flows.length > 0
    ? `## Flagged flows\n\n| Source | Destination | Protocol | Suspicion | Reasons |\n|---|---|---:|---:|---|\n${data.flagged_flows.map((flow) => `| ${escapeCell(`${flow.src_ip}:${flow.src_port}`)} | ${escapeCell(`${flow.dst_ip}:${flow.dst_port}`)} | ${escapeCell(flow.protocol)} | ${percent.format(flow.suspicion_score)} | ${escapeCell(flow.reasons.join(', '))} |`).join('\n')}`
    : '## Flagged flows\n\nNo raw flow identities are available because this result came from aggregated state windows. Upload PCAP or canonical flow CSV to enable traceback.'

  return `# AEGIS Offline Forecast Report

Generated: ${new Date(data.generated_at).toISOString()}

Source: ${data.source.name}

Input: ${data.source.input_format}

Delivery: ${data.delivery.mode === 'public-demo' ? 'Public read-only replay' : 'Local offline analysis'}

Evidence tier: ${data.source.provenance.evidence_tier}

## Executive summary

${operatorSummary(data)}

## What this means in simple words

AEGIS looked at the recent network behaviour, estimated how that behaviour may change, and rolled the estimate forward ${data.model.horizon_steps} future windows. The score is a forecast, not proof that compromise has happened.

## Forecast

| Window | Infiltration risk | Predicted ATT&CK phase | Above alert line | Strongest drivers |
|---|---:|---|---:|---|
${forecastRows}

## Recommended defender action

${data.headline.recommended_action}

${flowSection}

## Candidate benchmark

| Metric | AEGIS world model | Logistic baseline |
|---|---:|---:|
| Precision | ${percent.format(data.benchmark.primary.precision)} | ${percent.format(data.benchmark.baseline.precision)} |
| Recall | ${percent.format(data.benchmark.primary.recall)} | ${percent.format(data.benchmark.baseline.recall)} |
| F1 | ${percent.format(data.benchmark.primary.f1)} | ${percent.format(data.benchmark.baseline.f1)} |
| False-positive rate | ${percent.format(data.benchmark.primary.false_positive_rate)} | ${percent.format(data.benchmark.baseline.false_positive_rate)} |

MITRE stage accuracy: ${percent.format(data.benchmark.stage_accuracy)}

Evaluated samples: ${data.benchmark.evaluated_samples}

## Model and provenance

- Model: ${data.model.name}
- Context: ${data.model.context_steps} observed windows
- Horizon: ${data.model.horizon_steps} future windows
- Calibrated risk threshold: ${percent.format(data.model.risk_threshold)}
- Artifact: ${data.model.artifact}
- Weight checksum: ${data.model.weights_sha256}
- Dataset: ${data.source.provenance.dataset}
- Evidence statement: ${data.source.provenance.claim}

## Honesty boundary

${data.model.honesty_boundary}

${data.benchmark.honesty_boundary}

This report was generated locally. It is an analytical aid, not an automated containment decision.
`
}

function downloadText(filename: string, text: string, type: string): void {
  const url = URL.createObjectURL(new Blob([text], { type: `${type};charset=utf-8` }))
  const anchor = document.createElement('a')
  anchor.href = url
  anchor.download = filename
  document.body.append(anchor)
  anchor.click()
  anchor.remove()
  // Safari can cancel a download if its object URL is revoked in the same tick.
  window.setTimeout(() => URL.revokeObjectURL(url), 1000)
}

function analysisStem(data: AnalysisPayload): string {
  const source = data.source.name.replace(/\.[^.]+$/, '').replace(/[^a-z0-9]+/gi, '-').replace(/^-|-$/g, '').toLowerCase()
  return `aegis-${source || 'analysis'}-${new Date(data.generated_at).toISOString().slice(0, 10)}`
}

function escapeCell(value: string): string {
  return value.replace(/\|/g, '\\|').replace(/\r?\n/g, ' ')
}

function signed(value: number): string {
  return `${value >= 0 ? '+' : ''}${value.toFixed(3)}`
}
