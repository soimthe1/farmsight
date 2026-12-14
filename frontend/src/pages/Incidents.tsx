import { useEffect, useMemo, useState } from 'react'
import { useSearchParams } from 'react-router-dom'
import { useTranslation } from 'react-i18next'
import { useClusterScope } from '../lib/clusterScope'
import {
  ChevronRight, ChevronLeft, AlertOctagon, AlertTriangle, Clock, Info, Search,
  Sparkles, History, X
} from 'lucide-react'
import { api, type Incident, type SimilarIncident, type TimelineEvent } from '../lib/api'
import { openAssistant } from '../lib/assistantBus'
import { SeverityPill } from '../components/StatusPill'
import { Tabs } from '../components/Tabs'
import { Timeline } from '../components/Timeline'
import { relativeTime, pickLocalised } from '../lib/format'

const FILTERS = ['open', 'acknowledged', 'resolved', 'all'] as const

export function Incidents() {
  const { t, i18n } = useTranslation()
  // Every figure on this page answers for the cluster in scope.
  const { param } = useClusterScope()
  // The Overview tiles link here with the question already asked - "open
  // incidents" and "critical now" are counts of something specific, so landing
  // on an unfiltered list and expecting the reader to re-apply the filter
  // loses the point of clicking.
  const [params, setParams] = useSearchParams()
  const filter = params.get('status') && FILTERS.includes(params.get('status') as never)
    ? (params.get('status') as string)
    : 'open'
  const severity = params.get('severity')   // null = every severity
  const urlQuery = params.get('q') || ''

  const [incidents, setIncidents] = useState<Incident[]>([])
  const [selected, setSelected] = useState<Incident | null>(null)
  const [tab, setTab] = useState('summary')
  const [similar, setSimilar] = useState<Record<string, SimilarIncident[]>>({})
  const [correlated, setCorrelated] = useState<TimelineEvent[]>([])
  const [resolving, setResolving] = useState(false)
  const [resolutionText, setResolutionText] = useState('')
  const [query, setQuery] = useState(urlQuery)
  const ar = i18n.language === 'ar'

  useEffect(() => { setQuery(urlQuery) }, [urlQuery])

  async function load() {
    const rows = await api.incidents(filter, param).catch(() => [])
    // Severity is filtered client-side: /incidents already returns the full
    // row including severity, so this needs no new endpoint or query
    // parameter on the API.
    const next = severity ? rows.filter((r) => r.severity === severity) : rows
    setIncidents(next)
    // Keep the open incident in step with the poll rather than freezing the
    // copy that was clicked - acknowledging it elsewhere should show here.
    setSelected((cur) => (cur ? next.find((r) => r.id === cur.id) || null : null))
  }

  function setFilter(next: string) {
    // Changing the status tab clears the severity narrowing - otherwise
    // clicking "resolved" after arriving from the critical tile silently
    // keeps showing only critical ones, with nothing on screen saying so.
    setParams(next === 'open' ? {} : { status: next })
    setSelected(null)
  }

  useEffect(() => {
    load()
    const id = setInterval(load, 20000)
    return () => clearInterval(id)
  }, [filter, severity, param])

  function open(inc: Incident) {
    setSelected(inc)
    setTab('summary')
    setResolving(false)
    // What changed in the hour before it - fetched with the incident rather
    // than behind its own tab click, because it is the first thing anyone
    // wants and a spinner on the tab would just delay the answer.
    setCorrelated([])
    api.incidentTimeline(inc.id, 60).then(setCorrelated).catch(() => setCorrelated([]))
    if (!(inc.id in similar)) {
      api.similarIncidents(inc.id)
        .then((rows) => setSimilar((s) => ({ ...s, [inc.id]: rows })))
        .catch(() => setSimilar((s) => ({ ...s, [inc.id]: [] })))
    }
  }

  function askAbout(inc: Incident) {
    // Opens the assistant beside this incident rather than navigating to it:
    // the evidence you are asking about stays on screen while you ask. The
    // opening question carries the entity and the window, so the first answer
    // is about this incident rather than a request to describe it.
    const title = pickLocalised(inc as never, 'title', i18n.language)
    const host = inc.affected_entities.find((e) => e.type === 'node')?.name
    openAssistant({
      incidentId: inc.id,
      title,
      ask: t('incidents.investigatePrompt', {
        title,
        host: host || t('common.noData'),
        opened: new Date(inc.opened_at).toLocaleString()
      })
    })
  }

  async function resolveWith(notes: string | null) {
    if (!selected) return
    await api.resolve(selected.id, notes
      ? (ar ? { resolution_notes_ar: notes } : { resolution_notes: notes })
      : undefined)
    setResolving(false)
    setResolutionText('')
    load()
  }

  const visible = useMemo(() => {
    const q = query.trim().toLowerCase()
    if (!q) return incidents
    return incidents.filter((inc) => {
      const title = `${inc.title_en} ${inc.title_ar || ''}`.toLowerCase()
      const hosts = inc.affected_entities.map((e) => e.name).join(' ').toLowerCase()
      const rules = inc.findings.map((f) => f.rule_id).join(' ').toLowerCase()
      return title.includes(q) || hosts.includes(q) || rules.includes(q)
        || inc.correlation_key.toLowerCase().includes(q)
    })
  }, [incidents, query])

  /* ---------------------------------------------------------------- detail */
  if (selected) {
    const inc = selected
    const title = pickLocalised(inc as never, 'title', i18n.language)
    const narrative = ar ? inc.narrative_ar : inc.narrative_en
    const rows = similar[inc.id]

    return (
      <>
        <div className="detail-head">
          <button className="back-link" onClick={() => setSelected(null)}>
            <ChevronLeft size={15} /> {t('incidents.backToIncidents')}
          </button>

          <div className="detail-title-row">
            <SeverityIcon severity={inc.severity} />
            <h1 className="detail-title">{title}</h1>
            <span className={`pill pill-${inc.status === 'resolved' ? 'ok' : 'warn'}`}
                  style={{ marginInlineStart: 'auto' }}>
              {t(`incidents.${inc.status}`, inc.status)}
            </span>
          </div>

          <div className="detail-facts">
            <span>{t('incidents.opened')} {relativeTime(inc.opened_at, t, i18n.language)}</span>
            {inc.affected_entities.map((e) => <span key={e.name} className="mono">{e.name}</span>)}
          </div>
        </div>

        <div className="incident-actions">
          {inc.status === 'open' && (
            <button className="btn" onClick={() => api.acknowledge(inc.id).then(load)}>
              {t('incidents.acknowledge')}
            </button>
          )}
          {inc.status !== 'resolved' && !resolving && (
            <button className="btn btn-primary" onClick={() => { setResolving(true); setResolutionText('') }}>
              {t('incidents.resolve')}
            </button>
          )}
          <button className="btn" onClick={() => askAbout(inc)}>
            <Sparkles size={13} /> {t('incidents.investigate')}
          </button>
        </div>

        {resolving && (
          <div className="panel" style={{ marginBlockEnd: 'var(--space-5)' }}>
            <div className="panel-body">
              <div className="field">
                <label>{t('incidents.resolutionNotes')}</label>
                <textarea rows={3} value={resolutionText}
                          onChange={(e) => setResolutionText(e.target.value)}
                          placeholder={t('incidents.resolutionNotesPlaceholder')} />
              </div>
              <div style={{ display: 'flex', gap: 'var(--space-3)', marginBlockStart: 'var(--space-4)' }}>
                <button className="btn btn-primary" disabled={!resolutionText.trim()}
                        onClick={() => resolveWith(resolutionText)}>
                  {t('incidents.resolveWithNotes')}
                </button>
                <button className="btn btn-ghost" onClick={() => resolveWith(null)}>
                  {t('incidents.resolveSkipNotes')}
                </button>
              </div>
            </div>
          </div>
        )}

        <div className="incident-layout">
          <div style={{ minWidth: 0 }}>
            <Tabs active={tab} onChange={setTab} tabs={[
              { id: 'summary', label: t('incidents.summary') },
              { id: 'changed', label: t('incidents.whatChanged'), count: correlated.length },
              { id: 'evidence', label: t('incidents.evidence'), count: inc.findings.length },
              { id: 'actions', label: t('incidents.recommendations'), count: inc.recommendations.length },
              { id: 'similar', label: t('incidents.similarPastIncidents') }
            ]} />

            {tab === 'summary' && (
              <div className="panel">
                <div className="panel-body">
                  {narrative ? (
                    <>
                      <div className="eyebrow" style={{ marginBlockEnd: 'var(--space-2)' }}>
                        {t('incidents.whatsHappening')}
                      </div>
                      <div className="narrative">{narrative}</div>
                      <p className="stat-note" style={{ marginBlockStart: 'var(--space-3)' }}>
                        {t('incidents.generatedNote')}
                      </p>
                    </>
                  ) : (
                    <div style={{ color: 'var(--text-muted)' }}>{t('incidents.noNarrative')}</div>
                  )}
                </div>
              </div>
            )}

            {tab === 'changed' && (
              <div className="panel">
                <div className="panel-head">
                  <span className="panel-title">{t('incidents.whatChanged')}</span>
                  <span className="stat-note">{t('incidents.whatChangedNote')}</span>
                </div>
                <div className="panel-body">
                  <Timeline events={correlated} markerAt={inc.opened_at}
                            markerLabel={t('incidents.incidentOpened')}
                            emptyText={t('incidents.nothingChanged')} />
                </div>
              </div>
            )}

            {tab === 'evidence' && (
              <div className="panel">
                <div className="panel-body"
                     style={{ display: 'flex', flexDirection: 'column', gap: 'var(--space-4)' }}>
                  {inc.findings.length === 0 && (
                    <div style={{ color: 'var(--text-muted)' }}>{t('common.noData')}</div>
                  )}
                  {inc.findings.map((f) => (
                    <div key={f.id}>
                      <div style={{
                        display: 'flex', justifyContent: 'space-between',
                        gap: 'var(--space-3)', marginBlockEnd: 'var(--space-2)'
                      }}>
                        <span style={{ color: 'var(--text-primary)' }}>
                          {pickLocalised(f as never, 'title', i18n.language)}
                        </span>
                        <span className="pill pill-unknown" style={{ flexShrink: 0 }}>
                          {t(`incidents.detector.${f.detector}`, f.detector)}
                        </span>
                      </div>
                      <div className="evidence">{JSON.stringify(f.evidence, null, 2)}</div>
                    </div>
                  ))}
                </div>
              </div>
            )}

            {tab === 'actions' && (
              <div className="panel">
                <div className="panel-body">
                  {inc.recommendations.length === 0 ? (
                    <div style={{ color: 'var(--text-muted)' }}>{t('common.noData')}</div>
                  ) : inc.recommendations.map((r, i) => (
                    <div className="rec" key={i}>
                      <span className="rec-num">{String(i + 1).padStart(2, '0')}</span>
                      <div style={{ flex: 1 }}>
                        <div className="rec-action">{ar ? r.action_ar || r.action_en : r.action_en}</div>
                        <div className="rec-why">{ar ? r.rationale_ar || r.rationale_en : r.rationale_en}</div>
                      </div>
                      {r.disruptive && (
                        <span className="pill pill-warn" style={{ alignSelf: 'flex-start' }}>
                          <AlertOctagon size={11} /> {t('incidents.disruptive')}
                        </span>
                      )}
                    </div>
                  ))}
                </div>
              </div>
            )}

            {tab === 'similar' && (
              <div className="panel">
                <div className="panel-body">
                  <div className="eyebrow" style={{
                    marginBlockEnd: 'var(--space-3)', display: 'flex',
                    alignItems: 'center', gap: 'var(--space-2)'
                  }}>
                    <History size={13} /> {t('incidents.similarPastIncidents')}
                  </div>
                  {rows === undefined ? (
                    <div className="stat-note">{t('incidents.similarLoading')}</div>
                  ) : rows.length === 0 ? (
                    <div className="stat-note">{t('incidents.similarEmpty')}</div>
                  ) : (
                    <div style={{ display: 'flex', flexDirection: 'column', gap: 'var(--space-2)' }}>
                      {rows.map((s, i) => (
                        <div key={i} className="similar-incident">
                          <div className="similar-incident-head">
                            <span style={{ color: 'var(--text-primary)' }}>{s.title || s.correlation_key}</span>
                            <span className="stat-note mono">
                              {t('incidents.similarScore', { percent: Math.round((s.score || 0) * 100) })}
                            </span>
                          </div>
                          {s.resolution_notes && (
                            <div className="similar-incident-resolution">
                              <span className="pill pill-ok" style={{ marginInlineEnd: 'var(--space-2)' }}>
                                {t('incidents.outcomeResolved')}
                              </span>
                              {s.resolution_notes}
                            </div>
                          )}
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              </div>
            )}
          </div>

          {/* The facts that never change while you read: who, what rule, how
              severe. Kept out of the tabs so switching tab never loses them. */}
          <div className="panel">
            <div className="panel-body meta-rail">
              <div className="meta-item">
                <span className="meta-label">{t('incidents.severityLabel')}</span>
                <span className="meta-value"><SeverityPill severity={inc.severity} /></span>
              </div>
              {inc.affected_entities.map((e) => (
                <div className="meta-item" key={e.name}>
                  <span className="meta-label">{e.type}</span>
                  <span className="meta-value mono">{e.name}</span>
                </div>
              ))}
              {inc.findings[0] && (
                <div className="meta-item">
                  <span className="meta-label">{t('incidents.rule')}</span>
                  <span className="meta-value mono">{inc.findings[0].rule_id}</span>
                </div>
              )}
              <div className="meta-item">
                <span className="meta-label">{t('incidents.firstSeen')}</span>
                <span className="meta-value">{relativeTime(inc.opened_at, t, i18n.language)}</span>
              </div>
              {inc.predicted_breach_at && (
                <div className="meta-item">
                  <span className="meta-label">{t('overview.predicted')}</span>
                  <span className="meta-value">
                    <span className="forecast-badge">
                      <Clock size={12} />{relativeTime(inc.predicted_breach_at, t, i18n.language)}
                    </span>
                  </span>
                </div>
              )}
            </div>
          </div>
        </div>
      </>
    )
  }

  /* ------------------------------------------------------------------ list */
  const counts = FILTERS.reduce<Record<string, number>>((acc, f) => {
    acc[f] = f === filter ? visible.length : 0
    return acc
  }, {})

  return (
    <>
      <div className="page-head">
        <div>
          <h1>{t('incidents.title')}</h1>
          <div className="page-sub">{t('incidents.subtitle')}</div>
        </div>
        {severity && (
          <button className="pill pill-crit" onClick={() => setParams(filter === 'open' ? {} : { status: filter })}
                  title={t('incidents.clearSeverity')}
                  style={{ border: 0, cursor: 'pointer', display: 'inline-flex', alignItems: 'center', gap: '6px' }}>
            {t(`severity.${severity}`, severity)}
            <X size={12} />
          </button>
        )}
      </div>

      <div className="incident-controls">
        <div className="topbar-search cluster-search">
          <Search size={14} />
          <input value={query} onChange={(e) => setQuery(e.target.value)}
                 placeholder={t('incidents.searchPlaceholder')} />
        </div>
        <Tabs variant="chips" active={filter} onChange={setFilter}
              tabs={FILTERS.map((f) => ({ id: f, label: t(`incidents.${f}`), count: counts[f] }))} />
      </div>

      {visible.length === 0 ? (
        <div className="panel empty">
          <div className="empty-title">{query ? t('incidents.noMatches') : t('incidents.empty')}</div>
          <div>{query ? t('incidents.noMatchesHint') : t('incidents.emptyHint')}</div>
        </div>
      ) : (
        <div className="panel">
          <table className="incident-table">
            <thead>
              <tr>
                <th>{t('incidents.severityLabel')}</th>
                <th>{t('incidents.titleColumn')}</th>
                <th>{t('nodes.host')}</th>
                <th>{t('incidents.time')}</th>
                <th>{t('incidents.status')}</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {visible.map((inc) => (
                <tr key={inc.id} onClick={() => open(inc)} style={{ cursor: 'pointer' }}>
                  <td><span className={`sev sev-${inc.severity}`}>{t(`severity.${inc.severity}`)}</span></td>
                  <td>
                    <div style={{ color: 'var(--text-primary)' }}>
                      {pickLocalised(inc as never, 'title', i18n.language)}
                    </div>
                    {inc.predicted_breach_at && (
                      <span className="stat-note">
                        <Clock size={11} /> {relativeTime(inc.predicted_breach_at, t, i18n.language)}
                      </span>
                    )}
                  </td>
                  <td className="mono" style={{ color: 'var(--text-muted)' }}>
                    {inc.affected_entities.map((e) => e.name).join(', ') || '—'}
                  </td>
                  <td style={{ color: 'var(--text-muted)', whiteSpace: 'nowrap' }}>
                    {relativeTime(inc.opened_at, t, i18n.language)}
                  </td>
                  <td>
                    <span className={`pill pill-${inc.status === 'resolved' ? 'ok' : 'warn'}`}>
                      {t(`incidents.${inc.status}`, inc.status)}
                    </span>
                  </td>
                  <td><ChevronRight size={15} color="var(--text-faint)" /></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </>
  )
}

function SeverityIcon({ severity }: { severity: string }) {
  if (severity === 'critical') return <AlertOctagon size={22} color="var(--crit)" />
  if (severity === 'warning') return <AlertTriangle size={22} color="var(--warn)" />
  return <Info size={22} color="var(--info)" />
}
