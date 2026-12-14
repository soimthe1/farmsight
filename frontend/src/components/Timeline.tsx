import { useTranslation } from 'react-i18next'
import {
  AlertOctagon, FileCode2, RefreshCcw, Server, Siren, Wrench, Activity
} from 'lucide-react'
import type { TimelineEvent } from '../lib/api'
import { pickLocalised, relativeTime } from '../lib/format'

const ICONS = {
  windows_event: Activity,
  state_change: Server,
  config_change: FileCode2,
  pool_recycle: RefreshCcw,
  incident: Siren,
  maintenance: Wrench,
  collection: AlertOctagon
} as const

interface Props {
  events: TimelineEvent[]
  /** Highlighted moment - the incident this timeline is being read around. */
  markerAt?: string
  markerLabel?: string
  emptyText: string
}

/**
 * The answer to "what changed before this broke".
 *
 * Read newest-first like every other list in the app, with the incident's own
 * moment marked in the flow so the reader can see at a glance what sits above
 * the line (after) and what sits below it (before). A recycle three minutes
 * before a latency spike is the whole point of this component, and it only
 * works if the ordering is obvious.
 */
export function Timeline({ events, markerAt, markerLabel, emptyText }: Props) {
  const { t, i18n } = useTranslation()

  if (events.length === 0) {
    return <div style={{ color: 'var(--text-muted)' }}>{emptyText}</div>
  }

  const marker = markerAt ? new Date(markerAt).getTime() : null
  let markerDrawn = false

  return (
    <div className="timeline">
      {events.map((e) => {
        const Icon = ICONS[e.kind] || Activity
        const at = new Date(e.occurred_at).getTime()
        const drawMarker = marker !== null && !markerDrawn && at <= marker
        if (drawMarker) markerDrawn = true
        const reason = String((e.evidence as { reason?: string }).reason || '')

        return (
          <div key={e.id}>
            {drawMarker && (
              <div className="timeline-marker">
                <span>{markerLabel}</span>
              </div>
            )}
            <div className={`timeline-row sev-${e.severity}`}>
              <span className={`timeline-icon tone-${e.severity}`}>
                <Icon size={14} strokeWidth={1.9} />
              </span>
              <div className="timeline-body">
                <div className="timeline-title">
                  {pickLocalised(e as never, 'title', i18n.language)}
                  {e.entity_name && <span className="timeline-entity mono">{e.entity_name}</span>}
                  {reason && <span className={`pill pill-${toneOf(e.severity)}`}>
                    {t(`timeline.reason.${reason}`, reason)}
                  </span>}
                </div>
                {e.detail && <div className="timeline-detail">{e.detail}</div>}
                <div className="timeline-meta">
                  <span>{t(`timeline.kind.${e.kind}`, e.kind)}</span>
                  {e.source && <span className="mono">{e.source}</span>}
                  {e.hostname && <span className="mono">{e.hostname}</span>}
                </div>
              </div>
              <time className="timeline-time" dateTime={e.occurred_at}
                    title={new Date(e.occurred_at).toLocaleString()}>
                {relativeTime(e.occurred_at, t, i18n.language)}
              </time>
            </div>
          </div>
        )
      })}
    </div>
  )
}

function toneOf(severity: string): string {
  return severity === 'critical' ? 'crit' : severity === 'warning' ? 'warn' : 'info'
}
