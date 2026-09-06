// Theme selection and the bridge that hands the current palette to the charts.
//
// The stylesheet resolves every colour through tokens on :root, so switching
// themes is a single `data-theme` stamp on <html>. Recharts is the exception:
// it needs literal colour strings for SVG attributes, so the tokens are read
// back out of the computed style whenever the resolved theme changes.
//
// The stamp is written straight to the DOM in the same handler that changes the
// preference, not from an effect. A chart reading tokens during the render that
// follows would otherwise measure the outgoing theme, and nothing would
// re-render it once the effect landed.

import { createContext, useCallback, useContext, useEffect, useMemo, useState } from 'react'

export type ThemePreference = 'system' | 'light' | 'dark'
export type ResolvedTheme = 'light' | 'dark'

const STORAGE_KEY = 'aegis-theme'

// Storage throws outright in a locked-down browser rather than returning null,
// and the console has to keep working there - it just forgets the choice.
export function readThemePreference(): ThemePreference {
  try {
    const stored = window.localStorage.getItem(STORAGE_KEY)
    if (stored === 'light' || stored === 'dark' || stored === 'system') return stored
  } catch {
    /* storage unavailable */
  }
  return 'system'
}

/** Stamp <html>. Called before the first render too, so there is no theme flash. */
export function applyThemePreference(preference: ThemePreference): void {
  const root = document.documentElement
  // 'system' deliberately leaves no stamp: the stylesheet's
  // prefers-color-scheme block then owns the decision, including when the
  // viewer changes it mid-session.
  if (preference === 'system') root.removeAttribute('data-theme')
  else root.setAttribute('data-theme', preference)
}

function systemTheme(): ResolvedTheme {
  return window.matchMedia('(prefers-color-scheme: light)').matches ? 'light' : 'dark'
}

export function useTheme() {
  const [preference, setStoredPreference] = useState<ThemePreference>(readThemePreference)
  const [system, setSystem] = useState<ResolvedTheme>(systemTheme)

  useEffect(() => {
    const query = window.matchMedia('(prefers-color-scheme: light)')
    const update = () => setSystem(query.matches ? 'light' : 'dark')
    query.addEventListener('change', update)
    return () => query.removeEventListener('change', update)
  }, [])

  const setPreference = useCallback((next: ThemePreference) => {
    applyThemePreference(next)
    try {
      if (next === 'system') window.localStorage.removeItem(STORAGE_KEY)
      else window.localStorage.setItem(STORAGE_KEY, next)
    } catch {
      /* storage unavailable */
    }
    setStoredPreference(next)
  }, [])

  const resolved: ResolvedTheme = preference === 'system' ? system : preference
  const toggle = useCallback(() => {
    setPreference(resolved === 'dark' ? 'light' : 'dark')
  }, [resolved, setPreference])

  return { preference, resolved, setPreference, toggle }
}

const CHART_TOKENS = [
  'accent',
  'accent-dim',
  'cyan',
  'violet',
  'amber',
  'danger',
  'panel',
  'line',
  't0',
  't6',
  't9',
  's1',
  's4',
] as const

export type ChartTheme = Record<(typeof CHART_TOKENS)[number], string>

// Only reached where the tokens cannot be read at all - a chart rendered before
// the stylesheet lands, or a headless context with no computed style. Each
// theme needs its own set, because falling back to the dark palette in daylight
// would paint a near-black series onto a white panel.
const CHART_FALLBACK: Record<ResolvedTheme, ChartTheme> = {
  dark: {
    accent: '#58a6ff',
    'accent-dim': '#33507d',
    cyan: '#45d8e8',
    violet: '#a78bfa',
    amber: '#f0b64f',
    danger: '#fb6f8d',
    panel: '#0d1526',
    line: 'rgba(150,180,235,.12)',
    t0: '#33425c',
    t6: '#526992',
    t9: '#647da8',
    s1: '#0a0d13',
    s4: '#192233',
  },
  light: {
    accent: '#1665d8',
    'accent-dim': '#9dbaea',
    cyan: '#0a7c91',
    violet: '#643ece',
    amber: '#a5680a',
    danger: '#c32044',
    panel: '#ffffff',
    line: 'rgba(28,58,110,.16)',
    t0: '#b4bfd2',
    t6: '#647797',
    t9: '#4c5f80',
    s1: '#ffffff',
    s4: '#dde3ee',
  },
}

function readChartTokens(theme: ResolvedTheme): ChartTheme {
  const style = getComputedStyle(document.documentElement)
  const entries = CHART_TOKENS.map((token) => {
    const value = style.getPropertyValue(`--${token}`).trim()
    return [token, value || CHART_FALLBACK[theme][token]]
  })
  return Object.fromEntries(entries) as ChartTheme
}

/** The palette as literal colours, refreshed whenever the theme resolves differently. */
export function useChartTheme(resolved: ResolvedTheme): ChartTheme {
  return useMemo(() => readChartTokens(resolved), [resolved])
}

/** Charts are lazily loaded well below the switch, so the palette travels by context. */
export const ChartThemeContext = createContext<ChartTheme>(CHART_FALLBACK.dark)

export function useChartTokens(): ChartTheme {
  return useContext(ChartThemeContext)
}
