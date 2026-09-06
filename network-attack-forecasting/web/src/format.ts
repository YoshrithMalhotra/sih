// Number formatting shared by every panel and chart.
//
// The console used to run every quantity through an `en-IN` compact formatter,
// which renders lakh/crore suffixes. That put "3.4K packets" directly above
// "6.9L bytes" in the same state-vector list, and printed byte totals as
// "6.9LB" in the flow table. Counts and byte volumes are different scales and
// need different ladders, so they get one formatter each.

const compactCount = new Intl.NumberFormat('en', { notation: 'compact', maximumFractionDigits: 1 })

const BYTE_UNITS = ['B', 'KB', 'MB', 'GB', 'TB', 'PB'] as const

/** Flows, packets, ports - anything that is a plain tally. */
export function formatCount(value: number): string {
  if (!Number.isFinite(value)) return '—'
  return compactCount.format(value)
}

/** Byte volumes on the usual 1024 ladder, so a chart axis and a table agree. */
export function formatBytes(value: number): string {
  if (!Number.isFinite(value)) return '—'
  const sign = value < 0 ? '-' : ''
  let size = Math.abs(value)
  let unit = 0
  while (size >= 1024 && unit < BYTE_UNITS.length - 1) {
    size /= 1024
    unit += 1
  }
  // Whole bytes never need a decimal; larger units keep one digit until the
  // mantissa is big enough that the digit is noise.
  const digits = unit === 0 ? 0 : size >= 100 ? 0 : 1
  return `${sign}${size.toFixed(digits)} ${BYTE_UNITS[unit]}`
}
