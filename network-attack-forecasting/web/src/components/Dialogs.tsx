import * as Dialog from '@radix-ui/react-dialog'
import { useMutation } from '@tanstack/react-query'
import {
  Activity,
  BrainCircuit,
  Check,
  ChevronRight,
  CircleAlert,
  Clipboard,
  FileArchive,
  FileUp,
  Gauge,
  Layers3,
  LoaderCircle,
  LockKeyhole,
  MessageSquareText,
  Network,
  ShieldCheck,
  X,
} from 'lucide-react'
import { type DragEvent, type FormEvent, useMemo, useRef, useState } from 'react'
import { analyseTraffic } from '../api'
import type { AnalysisPayload } from '../types'

const percent = new Intl.NumberFormat('en-IN', { style: 'percent', maximumFractionDigits: 0 })

const MAX_UPLOAD_BYTES = 256 * 1024 * 1024
const ACCEPTED_EXTENSIONS = ['.csv', '.pcap', '.pcapng', '.cap']

interface UploadDialogProps {
  open: boolean
  onOpenChange: (open: boolean) => void
  onComplete: (payload: AnalysisPayload) => void
}

export function UploadDialog({ open, onOpenChange, onComplete }: UploadDialogProps) {
  const inputRef = useRef<HTMLInputElement>(null)
  const [file, setFile] = useState<File | null>(null)
  const [dragging, setDragging] = useState(false)
  const [inputFormat, setInputFormat] = useState('auto')
  const [windowSeconds, setWindowSeconds] = useState(60)
  const [steps, setSteps] = useState(5)
  const [topFlows, setTopFlows] = useState(20)
  const mutation = useMutation({
    mutationFn: analyseTraffic,
    onSuccess: (payload) => {
      onComplete(payload)
      onOpenChange(false)
      setFile(null)
    },
  })

  const [fileError, setFileError] = useState<string | null>(null)
  const windowValid = Number.isFinite(windowSeconds) && windowSeconds >= 1 && windowSeconds <= 3600

  const acceptFile = (candidate: File | undefined) => {
    if (!candidate) return
    const extension = candidate.name.slice(candidate.name.lastIndexOf('.')).toLowerCase()
    if (!ACCEPTED_EXTENSIONS.includes(extension)) {
      setFileError(`“${candidate.name}” is not a supported input. Use PCAP, PCAPNG, CAP, or CSV.`)
      return
    }
    if (candidate.size > MAX_UPLOAD_BYTES) {
      setFileError(`“${candidate.name}” is ${formatBytes(candidate.size)} — the local analysis limit is 256 MB.`)
      return
    }
    setFileError(null)
    setFile(candidate)
    mutation.reset()
  }

  const drop = (event: DragEvent<HTMLDivElement>) => {
    event.preventDefault()
    setDragging(false)
    acceptFile(event.dataTransfer.files[0])
  }

  const submit = (event: FormEvent) => {
    event.preventDefault()
    if (!file || !windowValid) return
    const form = new FormData()
    form.append('file', file)
    form.append('input_format', inputFormat)
    form.append('window_seconds', String(windowSeconds))
    form.append('steps', String(steps))
    form.append('top_flows', String(topFlows))
    mutation.mutate(form)
  }

  return (
    <Dialog.Root open={open} onOpenChange={onOpenChange}>
      <Dialog.Portal>
        <Dialog.Overlay className="dialog-overlay" />
        <Dialog.Content className="dialog-content upload-dialog" aria-describedby="upload-description">
          <div className="dialog-head">
            <div className="dialog-head-icon"><FileUp size={21} /></div>
            <div><span className="eyebrow">Local inference pipeline</span><Dialog.Title>Analyse network traffic</Dialog.Title></div>
            <Dialog.Close className="icon-button" aria-label="Close upload dialog"><X size={18} /></Dialog.Close>
          </div>
          <Dialog.Description id="upload-description">Drop raw traffic or state windows. The file is processed in a temporary local directory and removed after inference; the extracted state windows stay in this server's memory so you can replay the capture window by window.</Dialog.Description>
          <form onSubmit={submit}>
            <div
              className={dragging ? 'drop-zone dragging' : file ? 'drop-zone has-file' : 'drop-zone'}
              onDragEnter={(event) => { event.preventDefault(); setDragging(true) }}
              onDragOver={(event) => event.preventDefault()}
              onDragLeave={() => setDragging(false)}
              onDrop={drop}
              onClick={() => inputRef.current?.click()}
              role="button"
              tabIndex={0}
              onKeyDown={(event) => { if (event.key === 'Enter' || event.key === ' ') inputRef.current?.click() }}
            >
              <input ref={inputRef} type="file" accept=".csv,.pcap,.pcapng,.cap" hidden onChange={(event) => acceptFile(event.target.files?.[0])} />
              {file ? <><div className="file-ready"><FileArchive size={26} /><Check size={13} /></div><strong>{file.name}</strong><span>{formatBytes(file.size)} · ready for local analysis</span><small>Click to choose another file</small></> : <><div className="drop-icon"><FileUp size={27} /></div><strong>Drop PCAP or CSV here</strong><span>PCAP · PCAPNG · canonical flow CSV · state-window CSV</span><small>Maximum 256 MB · never uploaded to a cloud service</small></>}
            </div>
            <div className="form-grid">
              <label><span>Input format</span><select value={inputFormat} onChange={(event) => setInputFormat(event.target.value)}><option value="auto">Auto detect</option><option value="pcap">PCAP / PCAPNG</option><option value="flow-csv">Canonical flow CSV</option><option value="state-csv">State-window CSV</option></select></label>
              <label><span>Window size</span><div className="input-with-unit"><input type="number" min="1" max="3600" value={windowSeconds} onChange={(event) => setWindowSeconds(event.target.valueAsNumber)} /><i>sec</i></div></label>
              <label className="range-field"><span>Forecast horizon <b>{steps} steps</b></span><input type="range" min="1" max="20" value={steps} onChange={(event) => setSteps(event.target.valueAsNumber)} /></label>
              <label className="range-field"><span>Flow evidence <b>Top {topFlows}</b></span><input type="range" min="5" max="100" step="5" value={topFlows} onChange={(event) => setTopFlows(event.target.valueAsNumber)} /></label>
            </div>
            <div className="privacy-line"><LockKeyhole size={14} /><span><b>Offline by design.</b> No API keys, external databases, telemetry, or network calls are used during analysis. Replay state is held in memory only and does not survive a restart.</span></div>
            {!windowValid && <div className="form-error"><CircleAlert size={15} />Window size must be between 1 and 3600 seconds.</div>}
            {fileError && <div className="form-error"><CircleAlert size={15} />{fileError}</div>}
            {mutation.isError && <div className="form-error"><CircleAlert size={15} />{mutation.error.message}</div>}
            <div className="dialog-actions">
              <Dialog.Close className="button secondary" type="button">Cancel</Dialog.Close>
              <button className="button primary wide" type="submit" disabled={!file || !windowValid || mutation.isPending}>{mutation.isPending ? <><LoaderCircle className="spin" size={16} /> Running world-model rollout…</> : <><Activity size={16} /> Analyse and load for replay</>}</button>
            </div>
          </form>
        </Dialog.Content>
      </Dialog.Portal>
    </Dialog.Root>
  )
}

interface BriefingDialogProps {
  data: AnalysisPayload | undefined
  open: boolean
  onOpenChange: (open: boolean) => void
}

export function BriefingDialog({ data, open, onOpenChange }: BriefingDialogProps) {
  const [copied, setCopied] = useState(false)
  const script = useMemo(() => data ? buildScript(data) : '', [data])
  const copy = async () => {
    await navigator.clipboard.writeText(script)
    setCopied(true)
    window.setTimeout(() => setCopied(false), 1800)
  }
  return (
    <Dialog.Root open={open} onOpenChange={onOpenChange}>
      <Dialog.Portal>
        <Dialog.Overlay className="dialog-overlay" />
        <Dialog.Content className="dialog-content briefing-dialog" aria-describedby="briefing-description">
          <div className="dialog-head">
            <div className="dialog-head-icon violet"><MessageSquareText size={21} /></div>
            <div><span className="eyebrow">Team briefing</span><Dialog.Title>Explain AEGIS clearly</Dialog.Title></div>
            <Dialog.Close className="icon-button" aria-label="Close briefing"><X size={18} /></Dialog.Close>
          </div>
          <Dialog.Description id="briefing-description">A layered story your whole team can repeat—from the one-line idea to the technical differentiator.</Dialog.Description>
          <div className="briefing-layers">
            <BriefingLayer number="01" icon={ShieldCheck} title="The problem" simple="Attacks unfold over time, but most tools only label traffic after they see it." detail="We need useful warning before compromise is completed." />
            <BriefingLayer number="02" icon={Layers3} title="What we feed it" simple="We turn PCAP or CSV traffic into one network summary per time window." detail={data ? `${data.feature_coverage.flow} flow features + ${data.feature_coverage.packet} packet features.` : 'Flow and packet-level behaviour.'} />
            <BriefingLayer number="03" icon={BrainCircuit} title="What is new" simple="The LSTM learns how the whole network state changes, then rolls itself forward." detail="That is a learned world model—not a static malicious/benign classifier." />
            <BriefingLayer number="04" icon={Gauge} title="What defenders get" simple="A future risk curve, likely ATT&CK stage, suspicious flows, and the reasons why." detail="The output is operational and explainable." />
            <BriefingLayer number="05" icon={Network} title="How we prove it" simple="We use a later chronological test period and compare against logistic regression on the same features." detail="We keep candidate evidence separate from cross-dataset claims." />
          </div>
          {data && <div className="live-brief"><span>Use the current screen</span><p>“Right now the model peaks at <b>{percent.format(data.headline.peak_probability)}</b>, predicts <b>{data.headline.peak_stage}</b>, and {data.headline.first_alert_step ? `crosses its calibrated alert line at T+${data.headline.first_alert_step}` : 'stays below its calibrated alert line'}.”</p></div>}
          <div className="script-box"><div><span>60-second script</span><button onClick={() => void copy()}><Clipboard size={13} />{copied ? 'Copied' : 'Copy script'}</button></div><p>{script}</p></div>
          <div className="briefing-footer"><CircleAlert size={14} /><span>Never say “production ready” or “generalises to every attack.” Say “executable offline candidate with chronological real-data evidence.”</span></div>
        </Dialog.Content>
      </Dialog.Portal>
    </Dialog.Root>
  )
}

function BriefingLayer({ number, icon: Icon, title, simple, detail }: { number: string; icon: typeof ShieldCheck; title: string; simple: string; detail: string }) {
  return <div className="briefing-layer"><span>{number}</span><div><Icon size={17} /></div><section><strong>{title}</strong><p>{simple}</p><small>{detail}</small></section><ChevronRight size={15} /></div>
}

function buildScript(data: AnalysisPayload): string {
  return `Most cyber tools classify what is happening now. AEGIS forecasts what can happen next. It reads PCAP or CSV fully offline, combines ${data.feature_coverage.flow} flow-level and ${data.feature_coverage.packet} packet-level features into time-windowed network states, and learns how one state changes into the next. The world model rolls forward ${data.model.horizon_steps} steps to produce an infiltration-risk timeline, a likely MITRE ATT&CK stage, and signed feature explanations. For evidence, we compare it with logistic regression on exactly the same features and a later chronological test period. The current weights are an executable real-data candidate, not a claim of production readiness or cross-dataset generalisation.`
}

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`
  if (bytes < 1024 ** 2) return `${(bytes / 1024).toFixed(1)} KB`
  return `${(bytes / 1024 ** 2).toFixed(1)} MB`
}
