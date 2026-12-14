import { useEffect, useMemo, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Bug, ChevronDown, ChevronRight, Flame, Layers, Sparkles, Zap } from 'lucide-react'
import { api, type ExceptionGroup, type ExceptionReport } from '../lib/api'
import { Tile } from '../components/Tile'
import { Sparkline } from '../components/UptimeBars'
import { relativeTime } from '../lib/format'
import { useClusterScope } from '../lib/clusterScope'
import { openAssistant } from '../lib/assistantBus'

/**
 * Unhandled exceptions, grouped into distinct bugs.
 *
 * Read from the Application event log IIS already writes - ASP.NET event
 * 1309, .NET Runtime 1026, ASP.NET Core Module errors - so this is what an
 * APM agent's error view shows, without an agent. Busiest first; a bug that
 * first appeared today is marked, because "new since the deployment" is
 * usually the whole story.
 */
export function Exceptions() {
  const { t, i18n } = useTranslation()
  const { param } = useClusterScope()
  const [hours, setHours] = useState(24)
  const [report, setReport] = useState<ExceptionReport | null>(null)
  const [onlyNew, setOnlyNew] = useState(false)
  const [open, setOpen] = useState<string | null>(null)

  useEffect(() => {
    const load = () => api.exceptions(hours, param).then(setReport).catch(() => null)
    load()
    const id = setInterval(load, 60000)
    return () => clearInterval(id)
  }, [hours, param])

  const shown = useMemo(
    () => (report?.groups || []).filter((g) => !onlyNew || g.is_new),
    [report, onlyNew]
  )

  if (!report) return <div className="empty">{t('common.loading')}</div>

  return (
    <>
      <div className="page-head">
        <div>
          <h1>{t('exc.title')}</h1>
          <div className="page-sub">{t('exc.subtitle')}</div>
        </div>
        <select value={hours} onChange={(e) => setHours(Number(e.target.value))} aria-label={t('avail.period')}>
          <option value={1}>{t('exc.lastHour')}</option>
          <option value={24}>{t('exc.last24')}</option>
          <option value={168}>{t('exc.last7d')}</option>
        </select>
      </div>

      <div className="grid grid-4" style={{ marginBlockEnd: 'var(--space-5)' }}>
        <Tile icon={Layers} label={t('exc.groups')} value={report.total_groups}
              active={!onlyNew} onClick={() => setOnlyNew(false)} />
        <Tile icon={Sparkles} tone={report.new_groups ? 'warn' : 'ok'} label={t('exc.newGroups')}
              value={report.new_groups} active={onlyNew} onClick={() => setOnlyNew(!onlyNew)} />
        <Tile icon={Zap} tone={report.occurrences ? 'crit' : 'ok'} label={t('exc.occurrences')}
              value={report.occurrences.toLocaleString()} />
        <Tile icon={Flame} label={t('exc.busiest')}
              value={report.groups[0] ? shortType(report.groups[0].exception_type) : '—'} />
      </div>

      {shown.length === 0 ? (
        <div className="panel empty">
          <div className="empty-title">{t('exc.empty')}</div>
          <div>{t('exc.emptyHint')}</div>
        </div>
      ) : (
        <div className="exc-list">
          {shown.map((g) => (
            <Card key={g.id} g={g} open={open === g.id} onToggle={() => setOpen(open === g.id ? null : g.id)}
                  when={relativeTime(g.last_seen, t, i18n.language)}
                  first={relativeTime(g.first_seen, t, i18n.language)} />
          ))}
        </div>
      )}
    </>
  )
}

function shortType(type: string): string {
  return type.split('.').pop() || type
}

function Card({ g, open, onToggle, when, first }: {
  g: ExceptionGroup; open: boolean; onToggle: () => void; when: string; first: string
}) {
  const { t } = useTranslation()
  return (
    <div className={`exc-card${g.source === 'clr_crash' ? ' sev-critical' : ''}`}>
      <div className="exc-head" onClick={onToggle}>
        {open ? <ChevronDown size={15} /> : <ChevronRight size={15} />}
        <span className="tile-icon crit"><Bug size={15} /></span>
        <div style={{ flex: 1, minWidth: 0 }}>
          <div className="exc-type ltr">
            {shortType(g.exception_type)}
            {g.is_new && <span className="pill pill-warn" style={{ marginInlineStart: 8 }}>{t('exc.new')}</span>}
            {g.source !== 'aspnet' && <span className="pill pill-crit" style={{ marginInlineStart: 8 }}>{t(`exc.src_${g.source}`)}</span>}
          </div>
          <div className="exc-msg ltr">{g.message || '—'}</div>
          <div className="cert-meta">
            <span className="mono">{g.hostname}</span>
            {g.app_path && <span className="mono">{g.app_path}</span>}
            {g.app_pool && <span>{g.app_pool}</span>}
            <span>{t('exc.lastSeen', { when })}</span>
          </div>
        </div>
        <div className="exc-count">
          <span className="exc-big">{g.in_window.toLocaleString()}</span>
          <span className="stat-note">{t('exc.total', { count: g.count })}</span>
          <Sparkline values={g.sparkline} />
        </div>
      </div>
      {open && (
        <div className="exc-body">
          <div className="check-facts">
            <span>{t('exc.firstSeen', { when: first })}</span>
            <span className="mono ltr">{g.exception_type}</span>
          </div>
          {g.request_url && (
            <div><div className="eyebrow">{t('exc.request')}</div><div className="mono ltr">{g.request_url}</div></div>
          )}
          {g.top_frame && (
            <div><div className="eyebrow">{t('exc.where')}</div><div className="mono ltr">{g.top_frame}</div></div>
          )}
          {g.stack && (
            <div><div className="eyebrow">{t('exc.stack')}</div><pre className="exc-stack ltr">{g.stack}</pre></div>
          )}
          <div>
            <button className="btn btn-sm assistant-open" onClick={() => openAssistant({
              title: `${shortType(g.exception_type)} · ${g.app_path || g.hostname}`,
              ask: t('exc.askPrompt', {
                type: g.exception_type, app: g.app_path || '/', host: g.hostname,
                message: (g.message || '').slice(0, 300), frame: g.top_frame || '—', count: g.in_window
              })
            })}>
              <Sparkles size={13} /> {t('exc.ask')}
            </button>
          </div>
        </div>
      )}
    </div>
  )
}
