import { Link } from 'react-router-dom'
import type { LucideIcon } from 'lucide-react'

type Tone = 'ok' | 'warn' | 'crit' | 'info' | 'ai' | 'plain'

interface Props {
  label: string
  value: React.ReactNode
  icon: LucideIcon
  /** Tints the icon and, for anything but 'plain', the figure itself. */
  tone?: Tone
  /** The one fact that changes how the number should be read. */
  foot?: React.ReactNode
  footTone?: 'ok' | 'crit'
  to?: string
  /** Makes the tile a toggle: clicking it narrows the list below to what it
   *  counts. A tile that reports "1 critical issue" and cannot be followed is
   *  a dead end - the number is the answer, the click is the next step. */
  onClick?: () => void
  /** Whether this tile's filter is currently the one in effect. */
  active?: boolean
}

/**
 * The unit the summary rows are built from: a count, what it counts, and the
 * context that stops it being misread. The icon is tinted by state so a row of
 * tiles can be scanned by colour before a single figure is read.
 */
export function Tile({
  label, value, icon: Icon, tone = 'plain', foot, footTone, to, onClick, active
}: Props) {
  const body = (
    <>
      <span className="tile-label">{label}</span>
      <span className="tile-row">
        <span className={`tile-value${tone !== 'plain' ? ` ${tone}` : ''}`}>{value}</span>
        <span className={`tile-icon ${tone === 'plain' ? 'info' : tone}`}>
          <Icon size={17} strokeWidth={1.75} />
        </span>
      </span>
      {foot != null && (
        <span className={`tile-foot${footTone ? ` ${footTone}` : ''}`}>{foot}</span>
      )}
    </>
  )

  const cls = `tile${to || onClick ? ' tile-interactive' : ''}${active ? ' tile-active' : ''}`

  if (onClick) {
    // A real button, not a div with a handler: this has to be reachable by
    // keyboard and announce its pressed state, and aria-pressed is what tells
    // a screen reader the list below is currently narrowed.
    return (
      <button type="button" className={cls} onClick={onClick} aria-pressed={!!active}>
        {body}
      </button>
    )
  }
  return to ? <Link to={to} className={cls}>{body}</Link> : <div className={cls}>{body}</div>
}
