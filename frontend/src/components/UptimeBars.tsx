/**
 * Small inline charts for the reliability pages. SVG with no chart library:
 * they are a few dozen rectangles, and they must read in RTL (the time axis
 * stays left-to-right, the way every status page draws it).
 */

/** One bar per day. Anything at or below `floor` reaches the bottom, so a
 *  99.5% day and a 100% day look different at a glance. */
export function UptimeBars({ days, floor = 95, title }: {
  days: { date: string; value: number | null }[]
  floor?: number
  title?: (d: { date: string; value: number | null }) => string
}) {
  if (days.length === 0) return <span className="stat-note">—</span>
  const w = 6, gap = 2, h = 24
  const width = days.length * (w + gap)
  return (
    <svg className="uptime-bars" width={width} height={h} viewBox={`0 0 ${width} ${h}`} role="img">
      {days.map((d, i) => {
        const v = d.value
        const bh = v == null ? 3 : Math.max(3, ((Math.max(floor, v) - floor) / (100 - floor)) * h)
        const tone = v == null ? 'none' : v >= 99.9 ? 'ok' : v >= 99 ? 'warn' : 'crit'
        return (
          <rect key={d.date} x={i * (w + gap)} y={h - bh} width={w} height={bh} rx={1}
                className={`ub-${tone}`}>
            <title>{title ? title(d) : `${d.date}: ${v == null ? '—' : v.toFixed(3) + '%'}`}</title>
          </rect>
        )
      })}
    </svg>
  )
}

/** Hourly counts as bars, scaled to the busiest hour. */
export function Sparkline({ values, tone = 'crit' }: { values: number[]; tone?: 'crit' | 'warn' | 'info' }) {
  const max = Math.max(1, ...values)
  const w = 4, gap = 1, h = 22
  const width = values.length * (w + gap)
  return (
    <svg className="sparkline" width={width} height={h} viewBox={`0 0 ${width} ${h}`} role="img">
      {values.map((v, i) => {
        const bh = v === 0 ? 1 : Math.max(2, (v / max) * h)
        return <rect key={i} x={i * (w + gap)} y={h - bh} width={w} height={bh}
                     className={v === 0 ? 'sp-zero' : `sp-${tone}`} />
      })}
    </svg>
  )
}

/** A latency trace for the last results of one check, coloured by outcome. */
export function ResultStrip({ results }: {
  results: { checked_at: string; status: string; latency_ms: number | null; error: string | null }[]
}) {
  if (results.length === 0) return <span className="stat-note">—</span>
  const shown = results.slice(-180)
  const max = Math.max(1, ...shown.map((r) => r.latency_ms || 0))
  const w = 3, gap = 1, h = 40
  const width = shown.length * (w + gap)
  return (
    <svg className="result-strip" width={width} height={h} viewBox={`0 0 ${width} ${h}`} role="img">
      {shown.map((r, i) => {
        const bh = r.status === 'down' ? h : Math.max(2, ((r.latency_ms || 0) / max) * h)
        return (
          <rect key={r.checked_at + i} x={i * (w + gap)} y={h - bh} width={w} height={bh}
                className={`ub-${r.status === 'up' ? 'ok' : r.status === 'degraded' ? 'warn' : 'crit'}`}>
            <title>{`${new Date(r.checked_at).toLocaleString()} · ${r.status}`
              + (r.latency_ms != null ? ` · ${Math.round(r.latency_ms)} ms` : '')
              + (r.error ? ` · ${r.error}` : '')}</title>
          </rect>
        )
      })}
    </svg>
  )
}
