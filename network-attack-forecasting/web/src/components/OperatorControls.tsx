import {
  Check,
  Clipboard,
  Download,
  FileJson,
  FileText,
  SlidersHorizontal,
} from 'lucide-react'
import { useState } from 'react'
import {
  downloadAnalysisJson,
  downloadAnalysisMarkdown,
  operatorSummary,
} from '../export'
import type { AnalysisPayload } from '../types'

const horizons = [3, 5, 8, 10]

interface OperatorControlsProps {
  data: AnalysisPayload
  horizon: number
  replayMode: boolean
  onHorizonChange: (steps: number) => void
}

export function OperatorControls({
  data,
  horizon,
  replayMode,
  onHorizonChange,
}: OperatorControlsProps) {
  const [action, setAction] = useState<'copy' | 'markdown' | 'json' | 'copy-error' | null>(null)
  const flash = (next: typeof action) => {
    setAction(next)
    window.setTimeout(() => setAction(null), 1600)
  }
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(operatorSummary(data))
      flash('copy')
    } catch {
      flash('copy-error')
    }
  }
  const downloadMarkdown = () => {
    downloadAnalysisMarkdown(data)
    flash('markdown')
  }
  const downloadJson = () => {
    downloadAnalysisJson(data)
    flash('json')
  }

  return (
    <section className="operator-controls" aria-label="Forecast controls and exports">
      <div className="operator-label"><SlidersHorizontal size={14} /><span>FORECAST CONTROL</span></div>
      <div className="horizon-control">
        <span>Forecast horizon</span>
        <div role="group" aria-label="Replay forecast horizon">
          {horizons.map((steps) => (
            <button
              key={steps}
              className={horizon === steps ? 'active' : ''}
              disabled={!replayMode}
              onClick={() => onHorizonChange(steps)}
              title={replayMode ? `${steps} future windows` : 'Choose the horizon before running an uploaded file'}
            >
              K{steps}
            </button>
          ))}
        </div>
        <small>{replayMode ? `${data.model.interval_seconds / 60} minute per step` : `Uploaded result · K${data.model.horizon_steps}`}</small>
      </div>
      <div className="result-identity">
        <span>{data.source.kind === 'uploaded' ? 'LOCAL FILE' : 'REPLAY'}</span>
        <strong title={data.source.name}>{data.source.name}</strong>
        <small>{data.source.input_format} · {data.source.observed_windows} windows</small>
      </div>
      <div className="operator-actions">
        <button onClick={() => void copy()} title="Copy an operator-ready summary"><span className="action-icon">{action === 'copy' ? <Check size={14} /> : <Clipboard size={14} />}</span>{action === 'copy' ? 'Copied' : action === 'copy-error' ? 'Copy blocked' : 'Copy brief'}</button>
        <button onClick={downloadMarkdown} title="Download this forecast as Markdown"><span className="action-icon">{action === 'markdown' ? <Check size={14} /> : <FileText size={14} />}</span>{action === 'markdown' ? 'Saved .md' : 'Report .md'}</button>
        <button onClick={downloadJson} title="Download the complete machine-readable result"><span className="action-icon">{action === 'json' ? <Check size={14} /> : <FileJson size={14} />}</span>{action === 'json' ? 'Saved .json' : 'Raw .json'}</button>
        <span className="download-mark"><Download size={13} /></span>
      </div>
    </section>
  )
}
