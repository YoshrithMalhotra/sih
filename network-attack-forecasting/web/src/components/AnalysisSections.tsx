import { motion } from 'motion/react'
import {
  Activity,
  ArrowDownUp,
  ArrowDownToLine,
  ArrowRight,
  Binary,
  BrainCircuit,
  Check,
  CircleAlert,
  CircleDot,
  DatabaseZap,
  DoorOpen,
  Eye,
  FileSearch,
  Fingerprint,
  GitCompareArrows,
  Layers3,
  ListFilter,
  Network,
  PackageSearch,
  RadioTower,
  Radar,
  ScanSearch,
  Search,
  ShieldCheck,
  TerminalSquare,
  Waypoints,
} from 'lucide-react'
import { useMemo, useState } from 'react'
import type { LucideIcon } from 'lucide-react'
import { formatBytes, formatCount } from '../format'
import type { AnalysisPayload, FlaggedFlow, LatestFeature } from '../types'
import { BenchmarkChart, HorizonChart, TrafficChart } from './AnalysisCharts'

const percent = new Intl.NumberFormat('en-IN', { style: 'percent', maximumFractionDigits: 1 })

const attackStages: Array<{ name: string; label: string; icon: LucideIcon; simple: string }> = [
  { name: 'Reconnaissance', label: 'Find a way in', icon: Radar, simple: 'The attacker maps hosts, services, and open ports.' },
  { name: 'Initial Access', label: 'Get a foothold', icon: DoorOpen, simple: 'A vulnerable service or identity becomes an entry point.' },
  { name: 'Lateral Movement', label: 'Move inside', icon: Network, simple: 'Activity spreads between internal systems.' },
  { name: 'Command & Control', label: 'Keep control', icon: RadioTower, simple: 'A compromised host communicates with attacker infrastructure.' },
  { name: 'Exfiltration', label: 'Take data out', icon: DatabaseZap, simple: 'Sensitive information begins leaving the network.' },
]

export function AnalysisSections({ data }: { data: AnalysisPayload }) {
  return (
    <div className="analysis-sections">
      <AttackPath data={data} />
      <Explainability data={data} />
      <TrafficTelemetry data={data} />
      <FlowEvidence data={data} />
      <EvidenceLab data={data} />
      <Architecture data={data} />
      <Coverage data={data} />
      <footer className="product-footer">
        <div className="brand mini"><span className="brand-mark"><ShieldCheck size={20} /></span><span><strong>AEGIS</strong><small>NETWORK STATE FORECASTING</small></span></div>
        <p>Built for SIH26153 · Fully offline · Open-source world-model prototype</p>
        <span>Attack forecasting ≠ static intrusion classification</span>
      </footer>
    </div>
  )
}

function AttackPath({ data }: { data: AnalysisPayload }) {
  const confidence = useMemo(() => Object.fromEntries(attackStages.map((stage) => [
    stage.name,
    Math.max(...data.forecast.map((item) => item.stage_probabilities[stage.name] ?? 0)),
  ])), [data])
  return (
    <motion.section id="attack-path" className="section-block panel stage-section" {...reveal}>
      <SectionHeading eyebrow="MITRE ATT&CK progression" title="Where the attack may move" icon={Waypoints} aside="ARGMAX STAGE HEAD" />
      <div className="plain-language-banner"><CircleDot size={15} /><span><b>In plain terms:</b> the model is not only asking “is this bad?” It is estimating which part of the attacker journey comes next.</span></div>
      <div className="stage-track">
        {attackStages.map((stage, index) => {
          const Icon = stage.icon
          const active = data.headline.peak_stage === stage.name
          return (
            <div className={active ? 'stage-node active' : 'stage-node'} key={stage.name}>
              <div className="stage-index">0{index + 1}</div>
              <div className="stage-icon"><Icon size={20} /></div>
              <div className="stage-copy"><strong>{stage.name}</strong><span>{stage.label}</span><small>{stage.simple}</small></div>
              <div className="stage-confidence"><i style={{ width: `${Math.max(3, confidence[stage.name]! * 100)}%` }} /><span>{percent.format(confidence[stage.name]!)}</span></div>
              {index < attackStages.length - 1 && <ArrowRight className="stage-arrow" size={15} />}
            </div>
          )
        })}
      </div>
      <div className="section-caption"><CircleAlert size={14} /> Stage values are model probabilities for each future window. Highlighting shows the strongest predicted phase, not a claim that every earlier phase was observed.</div>
    </motion.section>
  )
}

function Explainability({ data }: { data: AnalysisPayload }) {
  const [selected, setSelected] = useState(Math.max(0, data.headline.peak_step - 1))
  const selectedIndex = Math.min(selected, Math.max(0, data.forecast.length - 1))
  const step = data.forecast[selectedIndex] ?? data.forecast[0]!
  const maximum = Math.max(...step.drivers.map((driver) => Math.abs(driver.attribution)), 0.001)
  // The analyst panel only ever named the argmax stage, and the attack path
  // above it shows the strongest value across the whole horizon. Neither says
  // how close the runners-up were for the step actually being explained, so
  // the readout carries the distribution the label was picked from.
  const stageMix = Object.entries(step.stage_probabilities).sort((left, right) => right[1] - left[1])
  return (
    <motion.section id="explain" className="explain-grid" {...reveal}>
      <div className="panel driver-panel">
        <SectionHeading eyebrow="Gradient × input attribution" title="Why the model thinks this" icon={BrainCircuit} aside="SIGNED INFLUENCE" />
        <div className="step-selector" aria-label="Forecast step to explain">
          {data.forecast.map((item, index) => <button key={item.step} className={selectedIndex === index ? 'active' : ''} onClick={() => setSelected(index)}><span>T+{item.step}</span><i>{percent.format(item.infiltration_probability)}</i></button>)}
        </div>
        <div className="driver-list">
          {step.drivers.map((driver, index) => (
            <div className="driver-row" key={driver.feature}>
              <div className="driver-rank">0{index + 1}</div>
              <div className="driver-main">
                <div><strong>{driver.label}</strong><span className={driver.attribution >= 0 ? 'raises' : 'reduces'}>{driver.direction}</span></div>
                <div className="driver-bar"><i className={driver.attribution >= 0 ? 'raises' : 'reduces'} style={{ width: `${Math.abs(driver.attribution) / maximum * 100}%` }} /></div>
                <small>{driver.explanation}</small>
              </div>
              <code>{driver.attribution >= 0 ? '+' : ''}{driver.attribution.toFixed(3)}</code>
            </div>
          ))}
        </div>
      </div>
      <aside className="panel explanation-panel">
        <div className="explanation-icon"><Eye size={23} /></div>
        <span className="eyebrow">Analyst readout</span>
        <h3>Interpret the signal</h3>
        <p>For forecast window <b>T+{step.step}</b>, AEGIS expects <strong>{percent.format(step.infiltration_probability)} infiltration risk</strong> and labels the likely phase as <strong>{step.predicted_stage}</strong>.</p>
        <p>The bars show which recent traffic patterns pushed that risk up or down. They connect a prediction back to observable behaviour instead of giving a black-box score.</p>
        {stageMix.length > 0 && (
          <div className="stage-mix">
            <span className="eyebrow">Stage mix at T+{step.step}</span>
            {stageMix.map(([name, probability]) => (
              <div className={name === step.predicted_stage ? 'stage-mix-row lead' : 'stage-mix-row'} key={name}>
                <b>{name}</b>
                <i><span style={{ width: `${Math.max(1.5, probability * 100)}%` }} /></i>
                <code>{percent.format(probability)}</code>
              </div>
            ))}
          </div>
        )}
        <div className="explain-callout">
          <TerminalSquare size={16} />
          <div><span>Briefing line</span><q>The model forecasts the next network state, then shows the traffic signals that shaped that forecast.</q></div>
        </div>
        <div className="truth-tag"><Fingerprint size={14} /> Explanation method is signed gradient × input, not SHAP.</div>
      </aside>
    </motion.section>
  )
}

function TrafficTelemetry({ data }: { data: AnalysisPayload }) {
  const latest = data.observed.at(-1)
  if (!latest) return null
  return (
    <motion.section className="telemetry-grid" {...reveal}>
      <div className="panel telemetry-panel">
        <SectionHeading eyebrow="Observed network state" title="Traffic pulse before forecast" icon={Activity} aside={`LAST ${data.observed.length} WINDOWS`} />
        <TrafficChart observed={data.observed} />
      </div>
      <aside className="panel state-panel">
        <span className="eyebrow"><CircleDot size={12} /> Latest state vector</span>
        <h3>What the model just saw</h3>
        <StateStat label="Flows" value={formatCount(latest.flow_count)} icon={Network} />
        <StateStat label="Packets" value={formatCount(latest.packets_total)} icon={PackageSearch} />
        <StateStat label="Bytes" value={formatBytes(latest.bytes_total)} icon={ArrowDownToLine} />
        <StateStat label="Ports reached" value={formatCount(latest.unique_dst_ports)} icon={ScanSearch} />
        <div className="state-stage"><span>Reviewed label</span><strong>{latest.actual_stage}</strong></div>
      </aside>
    </motion.section>
  )
}

function FlowEvidence({ data }: { data: AnalysisPayload }) {
  const [query, setQuery] = useState('')
  const [protocol, setProtocol] = useState('all')
  const [sort, setSort] = useState<'risk' | 'bytes' | 'packets'>('risk')
  const [view, setView] = useState<'table' | 'topology'>('table')
  const protocols = useMemo(() => [...new Set(data.flagged_flows.map((flow) => flow.protocol))].sort(), [data.flagged_flows])
  const selectedProtocol = protocol === 'all' || protocols.includes(protocol) ? protocol : 'all'
  const filtered = useMemo(() => {
    const needle = query.trim().toLowerCase()
    const matches = data.flagged_flows
      .filter((flow) => selectedProtocol === 'all' || flow.protocol === selectedProtocol)
      .filter((flow) => !needle || [flow.src_ip, flow.dst_ip, flow.src_port, flow.dst_port, flow.protocol, ...flow.reasons].join(' ').toLowerCase().includes(needle))
    return [...matches].sort((left, right) => sort === 'bytes' ? right.bytes - left.bytes : sort === 'packets' ? right.packets - left.packets : right.suspicion_score - left.suspicion_score)
  }, [data.flagged_flows, selectedProtocol, query, sort])
  const topologyAvailable = data.flagged_flows.some((flow) => flow.src_ip !== 'unknown-src' && flow.dst_ip !== 'unknown-dst')
  return (
    <motion.section className="panel flow-section" {...reveal}>
      <SectionHeading eyebrow="Attribution-linked traceback" title="Flow investigation" icon={FileSearch} aside={`${filtered.length} / ${data.flagged_flows.length} FLOWS`} />
      {data.flagged_flows.length > 0 ? (
        <>
          <div className="flow-controls">
            <label className="flow-search"><Search size={14} /><input value={query} onChange={(event) => setQuery(event.target.value)} placeholder="Search IP, port, protocol, or reason" aria-label="Search flagged flows" /></label>
            <label className="flow-select"><ListFilter size={13} /><select value={selectedProtocol} onChange={(event) => setProtocol(event.target.value)} aria-label="Filter by protocol"><option value="all">All protocols</option>{protocols.map((item) => <option key={item} value={item}>{item}</option>)}</select></label>
            <label className="flow-select"><ArrowDownUp size={13} /><select value={sort} onChange={(event) => setSort(event.target.value as typeof sort)} aria-label="Sort flows"><option value="risk">Highest risk</option><option value="bytes">Most bytes</option><option value="packets">Most packets</option></select></label>
            <div className="view-switch" role="group" aria-label="Flow evidence view"><button className={view === 'table' ? 'active' : ''} onClick={() => setView('table')}>Table</button><button className={view === 'topology' ? 'active' : ''} disabled={!topologyAvailable} onClick={() => setView('topology')} title={topologyAvailable ? 'Show endpoint topology' : 'Topology needs real source and destination addresses'}>Topology</button></div>
          </div>
          {view === 'topology' && topologyAvailable ? <FlowTopology flows={filtered} /> : <div className="flow-table-wrap">
          <table className="flow-table">
            <thead><tr><th>Source</th><th>Destination</th><th>Protocol</th><th>Volume</th><th>Why it surfaced</th><th>Score</th></tr></thead>
            <tbody>{filtered.map((flow) => (
              <tr key={`${flow.src_ip}-${flow.dst_ip}-${flow.src_port}-${flow.dst_port}`}>
                <td><code>{flow.src_ip}:{flow.src_port}</code></td><td><code>{flow.dst_ip}:{flow.dst_port}</code></td><td><span className="protocol-chip">{flow.protocol}</span></td><td>{formatCount(flow.packets)} pkts · {formatBytes(flow.bytes)}</td><td>{flow.reasons.join(' · ')}</td><td><div className="score-cell"><i style={{ width: `${flow.suspicion_score * 100}%` }} /><b>{percent.format(flow.suspicion_score)}</b></div></td>
              </tr>
            ))}</tbody>
          </table>
          {filtered.length === 0 && <div className="filtered-empty"><Search size={17} /> No flows match this filter.</div>}
        </div>}
        </>
      ) : (
        <div className="flow-empty">
          <div className="empty-radar"><Radar size={27} /></div>
          <div><strong>No raw flows in this replay</strong><p>This scenario uses already aggregated state windows, so individual IP pairs are intentionally unavailable. Upload PCAP or canonical flow CSV traffic to activate attribution-linked traceback.</p></div>
          <span>HONEST DATA BOUNDARY</span>
        </div>
      )}
    </motion.section>
  )
}

function FlowTopology({ flows }: { flows: FlaggedFlow[] }) {
  const usable = flows.filter((flow) => flow.src_ip !== 'unknown-src' && flow.dst_ip !== 'unknown-dst').slice(0, 16)
  const endpoints = [...new Set(usable.flatMap((flow) => [flow.src_ip, flow.dst_ip]))].slice(0, 12)
  const positions = new Map(endpoints.map((endpoint, index) => {
    const angle = (index / Math.max(endpoints.length, 1)) * Math.PI * 2 - Math.PI / 2
    return [endpoint, { x: 300 + Math.cos(angle) * 220, y: 145 + Math.sin(angle) * 98 }]
  }))
  return (
    <div className="flow-topology">
      <div className="topology-meta"><span><i className="source-node" /> Endpoint</span><span><i className="risk-link" /> Suspicion-weighted path</span><b>Top {usable.length} attributed flows</b></div>
      <svg viewBox="0 0 600 290" role="img" aria-label="Topology of suspicious source and destination endpoints">
        <defs><filter id="nodeGlow"><feGaussianBlur stdDeviation="3" result="blur" /><feMerge><feMergeNode in="blur" /><feMergeNode in="SourceGraphic" /></feMerge></filter></defs>
        {usable.map((flow, index) => {
          const source = positions.get(flow.src_ip)
          const target = positions.get(flow.dst_ip)
          if (!source || !target) return null
          return <line key={`${flow.src_ip}-${flow.dst_ip}-${index}`} x1={source.x} y1={source.y} x2={target.x} y2={target.y} className="topology-link" style={{ '--link-risk': flow.suspicion_score } as React.CSSProperties} />
        })}
        {endpoints.map((endpoint) => {
          const position = positions.get(endpoint)!
          const inbound = usable.filter((flow) => flow.dst_ip === endpoint).length
          const outbound = usable.filter((flow) => flow.src_ip === endpoint).length
          return <g key={endpoint} transform={`translate(${position.x} ${position.y})`} className="topology-node"><circle r="17" /><circle r="5" filter="url(#nodeGlow)" /><text y="31" textAnchor="middle">{shortEndpoint(endpoint)}</text><text y="43" textAnchor="middle" className="node-count">{outbound} out · {inbound} in</text></g>
        })}
      </svg>
      <div className="topology-note"><CircleAlert size={13} /> This is evidence topology, not a live network map. Paths come only from the uploaded traffic.</div>
    </div>
  )
}

function EvidenceLab({ data }: { data: AnalysisPayload }) {
  return (
    <motion.section id="evidence" className="evidence-grid" {...reveal}>
      <div className="panel benchmark-panel">
        <SectionHeading eyebrow="Same features · same temporal split" title="World model vs baseline" icon={GitCompareArrows} aside={`${data.benchmark.evaluated_samples} TEST SAMPLES`} />
        <BenchmarkChart data={data} />
        <div className="benchmark-story"><Activity size={15} /><p>{data.benchmark.explanation}</p></div>
      </div>
      <aside className="panel score-panel">
        <span className="eyebrow">Held-out candidate evidence</span>
        <h3>Why the temporal model matters</h3>
        <ScoreDelta label="F1 score" primary={data.benchmark.primary.f1} baseline={data.benchmark.baseline.f1} delta={data.benchmark.f1_delta} />
        <ScoreDelta label="Recall" primary={data.benchmark.primary.recall} baseline={data.benchmark.baseline.recall} delta={data.benchmark.recall_delta} />
        <div className="fpr-row"><span>False-positive rate <small>lower is better</small></span><div><b>{percent.format(data.benchmark.primary.false_positive_rate)}</b><i>vs {percent.format(data.benchmark.baseline.false_positive_rate)}</i></div></div>
        <div className="stage-accuracy"><span>MITRE stage accuracy</span><strong>{percent.format(data.benchmark.stage_accuracy)}</strong><div><i style={{ width: `${data.benchmark.stage_accuracy * 100}%` }} /></div></div>
        <div className="honesty-card"><ShieldCheck size={16} /><p><b>Evidence boundary</b>{data.benchmark.honesty_boundary}</p></div>
      </aside>
      <div className="panel horizon-panel">
        <SectionHeading eyebrow="K-step evaluation" title="Does performance hold farther out?" icon={Activity} aside="F1 + STAGE ACCURACY" />
        <HorizonChart data={data} />
      </div>
      <div className="panel requirements-panel">
        <span className="eyebrow">SIH requirement matrix</span>
        <h3>What is demonstrable now</h3>
        <Requirement label="Flow + packet features" detail={`${data.feature_coverage.flow} flow · ${data.feature_coverage.packet} packet`} />
        <Requirement label="Time-windowed state" detail={`${data.model.context_steps} context windows`} />
        <Requirement label="K-step probability" detail={`${data.model.horizon_steps} future windows`} />
        <Requirement label="MITRE stages" detail="5 attacker phases" />
        <Requirement label="Interpretability" detail="signed attributions" />
        <Requirement label="CSV + PCAP offline" detail="4 local formats" />
        <Requirement label="Reproducible weights" detail="SHA-256 verified" />
        <Requirement label="Logistic comparison" detail="same canonical features" />
      </div>
    </motion.section>
  )
}

function Architecture({ data }: { data: AnalysisPayload }) {
  const layers = [
    { icon: FileSearch, index: '01', title: 'Ingest', simple: 'Read local traffic', tech: 'PCAP · CSV', text: 'Packet captures and canonical flow files never leave the laptop.' },
    { icon: Layers3, index: '02', title: 'State', simple: 'Summarise each minute', tech: `${data.feature_coverage.total} FEATURES`, text: 'Flow and packet behaviour becomes one ordered network-state vector.' },
    { icon: BrainCircuit, index: '03', title: 'Learn', simple: 'Model how state changes', tech: `LSTM · H${data.model.hidden_size}`, text: 'The world model learns P(S[t+1] | S[t]) from chronological sequences.' },
    { icon: Activity, index: '04', title: 'Roll forward', simple: 'Imagine the next K states', tech: `${data.model.horizon_steps} STEPS`, text: 'Predicted states feed back into the model to create a future trajectory.' },
    { icon: Eye, index: '05', title: 'Explain', simple: 'Show risk, phase, and why', tech: 'RISK · MITRE · ATTR', text: 'Three heads turn the trajectory into decisions a defender can inspect.' },
  ]
  return (
    <motion.section className="panel architecture-section" {...reveal}>
      <SectionHeading eyebrow="Learned transition dynamics" title="From traffic to forecast" icon={Binary} aside="P(S[t+1] | S[t])" />
      <div className="architecture-flow">{layers.map((layer, index) => {
        const Icon = layer.icon
        return <div className="architecture-layer" key={layer.title}><span>{layer.index}</span><div className="architecture-icon"><Icon size={20} /></div><strong>{layer.title}</strong><b>{layer.simple}</b><p>{layer.text}</p><code>{layer.tech}</code>{index < layers.length - 1 && <ArrowRight className="architecture-arrow" size={16} />}</div>
      })}</div>
      <div className="not-classifier"><CircleAlert size={15} /><span><b>Key differentiator:</b> a classifier labels what it sees now. AEGIS learns change over time and forecasts what the network may become next.</span></div>
    </motion.section>
  )
}

function Coverage({ data }: { data: AnalysisPayload }) {
  const groups = data.latest_features.reduce<Record<string, LatestFeature[]>>((result, feature) => {
    ;(result[feature.group] ??= []).push(feature)
    return result
  }, {})
  return (
    <motion.section className="coverage-grid" {...reveal}>
      {(['Flow', 'Packet'] as const).map((group) => (
        <div className="panel feature-panel" key={group}>
          <SectionHeading eyebrow={`${group}-level telemetry`} title={`${groups[group]?.length ?? 0} ${group.toLowerCase()} features`} icon={group === 'Flow' ? Network : PackageSearch} aside="CANONICAL SCHEMA" />
          <div className="feature-cloud">{groups[group]?.map((feature) => <div className="feature-chip" key={feature.feature} title={feature.explanation}><span>{feature.label}</span><code>{formatFeature(feature)}</code></div>)}</div>
        </div>
      ))}
    </motion.section>
  )
}

function SectionHeading({ eyebrow, title, icon: Icon, aside }: { eyebrow: string; title: string; icon: LucideIcon; aside: string }) {
  return <div className="section-heading"><div className="section-title-icon"><Icon size={18} /></div><div><span className="eyebrow">{eyebrow}</span><h2>{title}</h2></div><code>{aside}</code></div>
}

function StateStat({ label, value, icon: Icon }: { label: string; value: string; icon: LucideIcon }) {
  return <div className="state-stat"><div><Icon size={15} /><span>{label}</span></div><strong>{value}</strong></div>
}

function ScoreDelta({ label, primary, baseline, delta }: { label: string; primary: number; baseline: number; delta: number }) {
  return <div className="score-delta"><span>{label}</span><div className="score-values"><strong>{percent.format(primary)}</strong><i>vs {percent.format(baseline)}</i><b>+{Math.round(delta * 100)} pts</b></div><div className="score-bars"><i style={{ width: `${primary * 100}%` }} /><i style={{ width: `${baseline * 100}%` }} /></div></div>
}

function Requirement({ label, detail }: { label: string; detail: string }) {
  return <div className="requirement-row"><span><Check size={12} /></span><strong>{label}</strong><code>{detail}</code></div>
}

function formatFeature(feature: LatestFeature): string {
  if (feature.unit === '%') return percent.format(feature.value)
  if (feature.unit === 'bytes') return formatBytes(feature.value)
  if (feature.unit === 'packets' || feature.unit === 'flows') return formatCount(feature.value)
  return feature.value >= 1000 ? formatCount(feature.value) : feature.value.toFixed(feature.value < 10 ? 2 : 0)
}

function shortEndpoint(endpoint: string): string {
  if (endpoint.length <= 20) return endpoint
  return `${endpoint.slice(0, 9)}…${endpoint.slice(-7)}`
}

const reveal = {
  initial: { opacity: 0, y: 18 },
  whileInView: { opacity: 1, y: 0 },
  viewport: { once: true, amount: 0.08 },
  transition: { duration: 0.46, ease: [0.22, 1, 0.36, 1] as [number, number, number, number] },
}
