interface Props {
  /** 0-100, or null when nothing has been measured. */
  value: number | null
  label: string
  /** Colour of the filled arc. Defaults to the healthy tone. */
  tone?: 'ok' | 'warn' | 'crit' | 'info' | 'ai'
  size?: number
  /** What the reader sees when value is null - "why is this empty". */
  emptyTitle?: string
}

/**
 * A ring for a bounded percentage: full and empty are both legible without an
 * axis, which is what makes it the right mark for a utilisation figure.
 *
 * A null value draws an empty track with a dash in the middle, never a 0% arc.
 * "No reading has arrived" and "the reading is zero" are completely different
 * statements about a monitored fleet, and drawing them identically is the kind
 * of quiet lie a monitoring tool cannot afford.
 */
export function Gauge({ value, label, tone = 'ok', size = 86, emptyTitle }: Props) {
  const stroke = 7
  const r = (size - stroke) / 2
  const circumference = 2 * Math.PI * r
  const pct = value === null ? 0 : Math.max(0, Math.min(100, value))
  const offset = circumference - (pct / 100) * circumference

  return (
    <div className="gauge">
      <div className="gauge-ring" style={{ width: size, height: size }}
           title={value === null ? emptyTitle : undefined}>
        <svg width={size} height={size} role="img"
             aria-label={`${label}: ${value === null ? '—' : `${value}%`}`}>
          <circle className="gauge-track" cx={size / 2} cy={size / 2} r={r}
                  fill="none" strokeWidth={stroke} />
          {value !== null && (
            <circle className="gauge-value-arc" cx={size / 2} cy={size / 2} r={r}
                    fill="none" strokeWidth={stroke} strokeLinecap="round"
                    stroke={`var(--${tone})`}
                    strokeDasharray={circumference} strokeDashoffset={offset} />
          )}
        </svg>
        <span className={`gauge-centre${value === null ? ' empty' : ''}`}>
          {value === null ? '—' : `${Math.round(value)}%`}
        </span>
      </div>
      <span className="gauge-label">{label}</span>
    </div>
  )
}
