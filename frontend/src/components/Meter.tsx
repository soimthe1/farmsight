import type { LucideIcon } from 'lucide-react'

interface Props {
  icon: LucideIcon
  label: string
  /** 0-100, or null when nothing has been measured. */
  value: number | null
  /** Above this the bar turns amber; above `crit`, red. */
  warn?: number
  crit?: number
  emptyLabel: string
}

/**
 * A horizontal utilisation bar. Same rule as the rings: an unmeasured value
 * shows an empty track and a dash, not a bar of length zero.
 *
 * The bar takes its colour from the value rather than from the caller, so a
 * disk at 94% is red on every page it appears on without anyone remembering
 * to pass the right tone.
 */
export function Meter({ icon: Icon, label, value, warn = 75, crit = 90, emptyLabel }: Props) {
  const tone = value === null ? 'unknown' : value >= crit ? 'crit' : value >= warn ? 'warn' : 'ok'
  return (
    <div className="meter">
      <span className="meter-icon"><Icon size={15} strokeWidth={1.75} /></span>
      <span className="meter-label">{label}</span>
      <span className="meter-track">
        {value !== null && (
          <span className="meter-fill"
                style={{ width: `${Math.max(0, Math.min(100, value))}%`, background: `var(--${tone})` }} />
        )}
      </span>
      <span className="meter-value" title={value === null ? emptyLabel : undefined}>
        {value === null ? '—' : `${Math.round(value)}%`}
      </span>
    </div>
  )
}
