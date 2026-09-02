import { keepPreviousData, useQuery } from '@tanstack/react-query'
import { AnimatePresence, motion } from 'motion/react'
import {
  Activity,
  ArrowUpRight,
  Binary,
  BrainCircuit,
  ChevronRight,
  CircleDot,
  Crosshair,
  DatabaseZap,
  FileUp,
  Gauge,
  LoaderCircle,
  LockKeyhole,
  Maximize2,
  MessageSquareText,
  Minimize2,
  Radar,
  RotateCw,
  ShieldCheck,
  TerminalSquare,
  X,
} from 'lucide-react'
import { lazy, Suspense, useEffect, useState } from 'react'
import { getDemo } from './api'
import { BriefingDialog, UploadDialog } from './components/Dialogs'
import { OperatorControls } from './components/OperatorControls'
import type { AnalysisPayload } from './types'

const AnalysisSections = lazy(() => import('./components/AnalysisSections').then((module) => ({ default: module.AnalysisSections })))
const ForecastChart = lazy(() => import('./components/AnalysisCharts').then((module) => ({ default: module.ForecastChart })))

const scenarios = [
  { id: 'lead-in', label: 'Pre-attack lead-in' },
  { id: 'held-out-attack', label: 'Held-out attack' },
  { id: 'held-out-clear', label: 'Held-out clear' },
]

const percentage = new Intl.NumberFormat('en-IN', {
  style: 'percent',
  maximumFractionDigits: 0,
})

const navSections = [
  { id: 'mission', label: 'Mission control', icon: Gauge, index: '01' },
  { id: 'forecast', label: 'Forecast signal', icon: Activity, index: '02' },
  { id: 'attack-path', label: 'Attack path', icon: Radar, index: '03' },
  { id: 'explain', label: 'Explainability', icon: BrainCircuit, index: '04' },
  { id: 'evidence', label: 'Evidence lab', icon: DatabaseZap, index: '05' },
]

function App() {
  const [scenario, setScenario] = useState('lead-in')
  const [steps, setSteps] = useState(5)
  const [uploaded, setUploaded] = useState<AnalysisPayload | null>(null)
  const [uploadOpen, setUploadOpen] = useState(false)
  const [briefingOpen, setBriefingOpen] = useState(false)
  const [presentationMode, setPresentationMode] = useState(Boolean(document.fullscreenElement))
  const analysis = useQuery({
    queryKey: ['demo', scenario, steps],
    queryFn: () => getDemo(scenario, steps),
    placeholderData: keepPreviousData,
  })
  const data = uploaded ?? analysis.data
  const publicDemo = data?.delivery.mode === 'public-demo'
  const uploadsEnabled = data?.delivery.uploads_enabled === true
  const refreshing = !uploaded && analysis.isFetching && Boolean(analysis.data)
  const activeSection = useActiveSection(data?.generated_at)

  useEffect(() => {
    const shortcut = (event: KeyboardEvent) => {
      if (event.metaKey || event.ctrlKey || event.altKey) return
      const target = event.target
      if (target instanceof HTMLInputElement || target instanceof HTMLTextAreaElement || target instanceof HTMLSelectElement) return
      if (target instanceof HTMLElement && target.isContentEditable) return
      if (uploadOpen || briefingOpen) return
      const key = event.key.toLowerCase()
      if (key === 'u' && uploadsEnabled) {
        event.preventDefault()
        setUploadOpen(true)
      } else if (key === 'b') {
        event.preventDefault()
        setBriefingOpen(true)
      } else if (key === 'p') {
        event.preventDefault()
        if (document.fullscreenElement) void document.exitFullscreen()
        else void document.documentElement.requestFullscreen()
      } else if (key >= '1' && key <= String(scenarios.length)) {
        event.preventDefault()
        setUploaded(null)
        setScenario(scenarios[Number(key) - 1]!.id)
      }
    }
    window.addEventListener('keydown', shortcut)
    return () => window.removeEventListener('keydown', shortcut)
  }, [uploadOpen, briefingOpen, uploadsEnabled])

  useEffect(() => {
    document.title = data
      ? `AEGIS // ${Math.round(data.headline.peak_probability * 100)}% peak · ${data.headline.peak_stage}`
      : 'AEGIS // Forecast Command'
  }, [data])

  useEffect(() => {
    const update = () => setPresentationMode(Boolean(document.fullscreenElement))
    document.addEventListener('fullscreenchange', update)
    return () => document.removeEventListener('fullscreenchange', update)
  }, [])

  const togglePresentation = () => {
    if (document.fullscreenElement) void document.exitFullscreen()
    else void document.documentElement.requestFullscreen()
  }

  const selectScenario = (id: string) => {
    setUploaded(null)
    setScenario(id)
  }

  return (
    <div className={presentationMode ? 'app-shell presentation-mode' : 'app-shell'}>
      <a className="skip-link" href="#mission">Skip to dashboard content</a>
      <div className="ambient-grid" aria-hidden="true" />
      <main className="main-surface">
        <Topbar
          {...(uploadsEnabled ? { onUpload: () => setUploadOpen(true) } : {})}
          data={data}
          activeSection={activeSection}
          onBriefing={() => setBriefingOpen(true)}
          presentationMode={presentationMode}
          onPresentation={togglePresentation}
          publicDemo={publicDemo}
        />
        <div className="scenario-strip" aria-label="Replay scenario">
          <span className="eyebrow">
            <CircleDot size={12} /> {uploaded ? 'Local analysis result' : publicDemo ? 'Public read-only replay' : 'Real-traffic replay'}
            {uploaded && <button className="uploaded-clear" onClick={() => setUploaded(null)} title="Discard this uploaded result and return to the replay scenarios"><X size={11} /> Back to replay</button>}
            {refreshing && <span className="sync-pill" role="status"><LoaderCircle className="spin" size={11} /> SYNCING</span>}
          </span>
          <div className="scenario-tabs">
            {scenarios.map((item, index) => (
              <button
                className={!uploaded && scenario === item.id ? 'scenario-tab active' : 'scenario-tab'}
                key={item.id}
                aria-pressed={!uploaded && scenario === item.id}
                title={`Switch scenario (${index + 1})`}
                onClick={() => selectScenario(item.id)}
              >
                {item.label}
              </button>
            ))}
          </div>
        </div>
        {data && <OperatorControls data={data} horizon={uploaded ? data.model.horizon_steps : steps} replayMode={!uploaded} onHorizonChange={setSteps} />}
        <AnimatePresence mode="wait">
          {!data && analysis.isPending ? (
            <LoadingState key="loading" />
          ) : !data && analysis.isError ? (
            <ErrorState key="error" message={analysis.error.message} onRetry={() => void analysis.refetch()} />
          ) : data ? (
            <div key={data.generated_at} className={refreshing ? 'analysis-body refreshing' : 'analysis-body'}>
              <MissionControl data={data} />
              <SignalTape data={data} />
              <Suspense fallback={<div className="section-loader"><span /> Loading analytical layers…</div>}><AnalysisSections data={data} /></Suspense>
            </div>
          ) : null}
        </AnimatePresence>
      </main>
      {uploadsEnabled && <UploadDialog open={uploadOpen} onOpenChange={setUploadOpen} onComplete={setUploaded} />}
      <BriefingDialog data={data} open={briefingOpen} onOpenChange={setBriefingOpen} />
    </div>
  )
}

const reducedMotion = () => window.matchMedia('(prefers-reduced-motion: reduce)').matches

function useCountUp(target: number, duration = 900): number {
  const [value, setValue] = useState(() => (reducedMotion() ? target : 0))
  useEffect(() => {
    // Zero span makes the first frame resolve straight to the target, so a
    // reduced-motion viewer never sees the climb.
    const span = reducedMotion() ? 0 : duration
    let frame = 0
    const start = performance.now()
    const tick = (now: number) => {
      const progress = span === 0 ? 1 : Math.min((now - start) / span, 1)
      const eased = 1 - Math.pow(1 - progress, 3)
      setValue(Math.round(target * eased))
      if (progress < 1) frame = window.requestAnimationFrame(tick)
    }
    frame = window.requestAnimationFrame(tick)
    return () => window.cancelAnimationFrame(frame)
  }, [target, duration])
  return value
}

function useActiveSection(refreshKey: string | undefined): string {
  const [active, setActive] = useState('mission')
  useEffect(() => {
    const ids = navSections.map((section) => section.id)
    let frame = 0
    const update = () => {
      frame = 0
      const anchor = window.scrollY + 168
      let next = 'mission'
      for (const id of ids) {
        const element = document.getElementById(id)
        if (element && element.offsetTop <= anchor) next = id
      }
      setActive(next)
    }
    const onScroll = () => {
      if (!frame) frame = window.requestAnimationFrame(update)
    }
    update()
    window.addEventListener('scroll', onScroll, { passive: true })
    return () => {
      window.removeEventListener('scroll', onScroll)
      if (frame) window.cancelAnimationFrame(frame)
    }
  }, [refreshKey])
  return active
}

function Topbar({ data, activeSection, onUpload, onBriefing, presentationMode, onPresentation, publicDemo }: { data: AnalysisPayload | undefined; activeSection: string; onUpload?: () => void; onBriefing: () => void; presentationMode: boolean; onPresentation: () => void; publicDemo: boolean }) {
  const hash = data?.model.weights_sha256.slice(0, 12).toUpperCase().match(/.{1,4}/g)?.join(' · ') ?? 'LOADING'
  return (
    <header className="topbar">
      <div className="topbar-main">
        <a className="brand" href="#mission" aria-label="AEGIS mission control">
          <span className="brand-mark"><ShieldCheck size={23} strokeWidth={1.7} /></span>
          <span><strong>AEGIS</strong><small>NETWORK STATE LAB</small></span>
        </a>
        <div className="topbar-title">
          <div className="breadcrumb">NTRO <ChevronRight size={13} /> DEFENCE ANALYTICS <ChevronRight size={13} /> AEGIS</div>
          <h1>Network outlook</h1>
        </div>
        <div className="topbar-actions">
          <button className="button secondary presentation-button" onClick={onPresentation} title="Toggle presentation mode (P)">{presentationMode ? <Minimize2 size={15} /> : <Maximize2 size={15} />}{presentationMode ? 'Exit view' : 'Present'}<span>P</span></button>
          <button className="button secondary" onClick={onBriefing} title="Open the team briefing (B)"><MessageSquareText size={16} /> Briefing<span>B</span></button>
          {onUpload && <button className="button primary" onClick={onUpload} title="Analyse a local PCAP or CSV (U)"><FileUp size={16} /> Analyse traffic <span>U</span></button>}
        </div>
      </div>
      <div className="topbar-rail">
        <nav className="nav-rail" aria-label="Dashboard sections">
          {navSections.map((item) => {
            const Icon = item.icon
            return (
              <a
                className={activeSection === item.id ? 'nav-item active' : 'nav-item'}
                aria-current={activeSection === item.id ? 'true' : undefined}
                href={`#${item.id}`}
                key={item.id}
              >
                <Icon size={15} /><span>{item.label}</span>
              </a>
            )
          })}
        </nav>
        <div className="trust-rail">
          <span className="trust-chip ready"><span className="status-dot" /> Inference ready</span>
          <span className="trust-chip"><b>{publicDemo ? 'Server' : 'Local'}</b> inference</span>
          <span className="trust-chip"><b>{publicDemo ? 'Public demo' : 'Offline'}</b> network</span>
          <span className="trust-chip"><b>Verified</b> weights</span>
          <span className="trust-chip node"><TerminalSquare size={12} /> {publicDemo ? 'Read-only' : '127.0.0.1'}</span>
          <span className="trust-chip hash"><Binary size={12} /> {hash}</span>
        </div>
      </div>
    </header>
  )
}

function SignalTape({ data }: { data: AnalysisPayload }) {
  const publicDemo = data.delivery.mode === 'public-demo'
  const entries = [
    `STATE VECTOR ${data.feature_coverage.total}/${data.feature_coverage.total}`,
    `ROLLOUT K=${data.model.horizon_steps}`,
    `PEAK ${percentage.format(data.headline.peak_probability)}`,
    `STAGE ${data.headline.peak_stage.toUpperCase()}`,
    `WEIGHTS ${data.model.weights_sha256.slice(0, 8).toUpperCase()}`,
    publicDemo ? `PUBLIC REPLAY ONLY` : `INFERENCE OFFLINE`,
  ]
  return (
    <div className="signal-tape" aria-label="Current inference trace">
      <div className="signal-tape-label"><TerminalSquare size={13} /> RUNTIME</div>
      <div className="signal-tape-window"><div className="signal-tape-track">{[...entries, ...entries].map((entry, index) => <span key={`${entry}-${index}`}><i />{entry}</span>)}</div></div>
    </div>
  )
}

function MissionControl({ data }: { data: AnalysisPayload }) {
  const riskValue = Math.round(data.headline.peak_probability * 100)
  const counted = useCountUp(riskValue)
  const publicDemo = data.delivery.mode === 'public-demo'
  return (
    <motion.div
      id="mission"
      className="mission-grid"
      initial={{ opacity: 0, y: 10 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ duration: 0.38, ease: [0.22, 1, 0.36, 1] }}
    >
      <section className="risk-command panel">
        <span className="hud-corner top-left" aria-hidden="true" /><span className="hud-corner bottom-right" aria-hidden="true" />
        <div className="panel-heading">
          <div><span className="eyebrow">K-step infiltration forecast</span><h2>Infiltration outlook</h2></div>
          <span className={`severity-chip ${data.headline.severity}`}>{data.headline.severity} signal</span>
        </div>
        <div className="risk-layout">
          <div
            className={`risk-orb ${data.headline.severity}`}
            style={{ '--risk-angle': `${counted * 3.6}deg` } as React.CSSProperties}
          >
            <span className="target-sweep" aria-hidden="true" />
            <div className="risk-orb-inner">
              <Crosshair size={20} />
              <strong>{counted}<sup>%</sup></strong>
              <span>PEAK RISK</span>
            </div>
          </div>
          <div className="risk-copy">
            <div className="risk-stage"><span>Predicted phase</span><strong>{data.headline.peak_stage}</strong></div>
            <p>{data.headline.summary}</p>
            <div className="action-line"><ArrowUpRight size={17} /> {data.headline.recommended_action}</div>
          </div>
        </div>
        <div className="evidence-note"><LockKeyhole size={15} /><span><b>{data.source.provenance.evidence_tier}</b> · {data.source.provenance.claim}</span></div>
      </section>

      <section className="forecast-panel panel" id="forecast">
        <span className="hud-corner top-right" aria-hidden="true" /><span className="hud-corner bottom-left" aria-hidden="true" />
        <div className="panel-heading compact">
          <div><span className="eyebrow">Probability trajectory</span><h2>Forecast horizon</h2></div>
          <div className="live-pill"><span /> {publicDemo ? 'SERVER REPLAY' : 'LOCAL INFERENCE'}</div>
        </div>
        <Suspense fallback={<div className="chart-skeleton"><span /></div>}><ForecastChart data={data} /></Suspense>
      </section>

      <MetricCard icon={<Activity />} label="Risk movement" value={`${data.headline.risk_delta >= 0 ? '+' : ''}${percentage.format(data.headline.risk_delta)}`} detail="Across the forecast horizon" tone={data.headline.risk_delta >= 0 ? 'warning' : 'positive'} />
      <MetricCard icon={<Radar />} label="Lead time" value={data.headline.first_alert_step ? `T+${Math.round(data.headline.first_alert_step * data.model.interval_seconds / 60)}m` : 'No alert'} detail={`Threshold ${percentage.format(data.model.risk_threshold)}`} tone="cyan" />
      <MetricCard icon={<BrainCircuit />} label="Stage confidence" value={percentage.format(data.headline.stage_confidence)} detail={data.headline.peak_stage} tone="violet" />
      <MetricCard icon={<DatabaseZap />} label="Traffic context" value={`${data.source.observed_windows}`} detail="Observed state windows" tone="neutral" />
    </motion.div>
  )
}

function MetricCard({ icon, label, value, detail, tone }: { icon: React.ReactNode; label: string; value: string; detail: string; tone: string }) {
  return (
    <article className={`metric-card panel ${tone}`}>
      <div className="metric-icon">{icon}</div>
      <span>{label}</span>
      <strong>{value}</strong>
      <small>{detail}</small>
    </article>
  )
}

function LoadingState() {
  return <div className="loading-state"><div className="loader-mark"><ShieldCheck size={32} /></div><strong>Loading local world model</strong><span>Replaying network state transitions…</span></div>
}

function ErrorState({ message, onRetry }: { message: string; onRetry: () => void }) {
  return (
    <div className="error-state">
      <Crosshair size={28} />
      <strong>Forecast console could not start</strong>
      <span>{message}</span>
      <button className="button secondary" onClick={onRetry}><RotateCw size={14} /> Retry connection</button>
    </div>
  )
}

export default App
