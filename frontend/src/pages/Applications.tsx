import { useEffect, useMemo, useState } from 'react'
import { useTranslation } from 'react-i18next'
import {
  AppWindow, Activity, Gauge as GaugeIcon, AlertTriangle, Database, Timer,
  Flame, Rocket, ChevronRight, Info, ShieldAlert, Network, X
} from 'lucide-react'
import {
  api, type Application, type ApplicationDetail, type DeploymentImpact,
  type SlownessCause, type UrlStat
} from '../lib/api'
import { useBackdropClose } from '../lib/useBackdropClose'
import { Tile } from '../components/Tile'
import { Tabs } from '../components/Tabs'
import { openAssistant } from '../lib/assistantBus'
import { relativeTime } from '../lib/format'
import { useClusterScope } from '../lib/clusterScope'

/**
 * Applications: what each one costs, and why it is slow.
 *
 * The rest of the product answers at the level of a server, a site or a pool.
 * None of those is the thing anybody owns. An application is - it has a team,
 * a release, and somebody whose phone rings - and this is the only page that
 * asks the question at that level.
 *
 * The ordering is the argument. Applications are ranked by what they take from
 * the servers they run on, so the one at the top is the one worth an hour of
 * somebody's time, and the answer to "why is it slow" is on the same row as
 * the question rather than three clicks away.
 */
export function Applications() {
  const { t, i18n } = useTranslation()
  // Every figure on this page answers for the cluster in scope.
  const { param } = useClusterScope()
  const ar = i18n.language === 'ar'
  const [rows, setRows] = useState<Application[] | null>(null)
  const [slowOnly, setSlowOnly] = useState(false)
  const [hours, setHours] = useState(6)
  const [openId, setOpenId] = useState<string | null>(null)

  useEffect(() => {
    let cancelled = false
    const load = () => api.applications({ hours, cluster: param })
      .then((r) => { if (!cancelled) setRows(r) })
      .catch(() => { if (!cancelled) setRows([]) })
    load()
    const id = setInterval(load, 30000)
    return () => { cancelled = true; clearInterval(id) }
  }, [hours, param])

  const shown = useMemo(
    () => (rows || []).filter((r) => !slowOnly || r.slowness?.slow),
    [rows, slowOnly]
  )

  const totals = useMemo(() => {
    const all = rows || []
    // Counted once per site, not once per application: several applications
    // under one site share one access log, so summing their request counts
    // would report the same traffic two or three times over.
    const bySite = new Map<string, number>()
    for (const r of all) bySite.set(`${r.hostname}|${r.site_name}`, r.requests)
    return {
      count: all.length,
      slow: all.filter((r) => r.slowness?.slow).length,
      practice: all.filter((r) => r.practice_issues.length > 0).length,
      requests: [...bySite.values()].reduce((sum, n) => sum + n, 0)
    }
  }, [rows])

  if (!rows) return <div className="empty">{t('common.loading')}</div>

  return (
    <>
      <div className="page-head">
        <div>
          <h1>{t('apps.title')}</h1>
          <div className="page-sub">{t('apps.subtitle')}</div>
        </div>
        <div className="page-actions">
          <Tabs variant="chips" active={String(hours)} onChange={(v) => setHours(Number(v))}
                tabs={[
                  { id: '1', label: t('apps.window.1h') },
                  { id: '6', label: t('apps.window.6h') },
                  { id: '24', label: t('apps.window.24h') }
                ]} />
        </div>
      </div>

      {rows.length === 0 ? (
        <div className="panel empty">
          <div className="empty-title">{t('apps.empty')}</div>
          <div>{t('apps.emptyHint')}</div>
        </div>
      ) : (
        <>
          <div className="grid grid-4" style={{ marginBlockEnd: 'var(--space-5)' }}>
            <Tile icon={AppWindow} tone="ok" label={t('apps.total')} value={totals.count} />
            <Tile icon={Timer} tone={totals.slow > 0 ? 'warn' : 'ok'}
                  label={t('apps.slowCount')} value={totals.slow} />
            <Tile icon={ShieldAlert} tone={totals.practice > 0 ? 'warn' : 'ok'}
                  label={t('apps.practiceCount')} value={totals.practice} />
            <Tile icon={Activity} tone="ok" label={t('apps.requests')}
                  value={totals.requests.toLocaleString()} />
          </div>

          <div className="panel">
            <div className="panel-head">
              <span className="panel-title">{t('apps.ranked')}</span>
              <label className="switch-inline">
                <input type="checkbox" checked={slowOnly}
                       onChange={(e) => setSlowOnly(e.target.checked)} />
                <span>{t('apps.slowOnly')}</span>
              </label>
            </div>
            <div className="panel-body app-list">
              {shown.length === 0 && (
                <div className="empty">{t('apps.noneSlow')}</div>
              )}
              {shown.map((appRow) => (
                <Row key={appRow.id} app={appRow} ar={ar} t={t}
                     onOpen={() => setOpenId(appRow.id)} />
              ))}
            </div>
          </div>
        </>
      )}

      {openId && (
        <Detail id={openId} hours={hours} ar={ar} onClose={() => setOpenId(null)} />
      )}
    </>
  )
}

/* ------------------------------------------------------------------ row --- */
function Row({ app, ar, t, onOpen }: {
  app: Application; ar: boolean; t: (k: string, o?: any) => string; onOpen: () => void
}) {
  const cause = app.slowness?.primary_cause || null
  return (
    <button className="app-row" onClick={onOpen}>
      <span className={`app-rank tone-${causeTone(cause)}`}>{app.cost_score.toFixed(0)}</span>

      <span className="app-identity">
        <span className="app-name">{app.name}</span>
        <span className="app-meta">
          {app.hostname}
          {app.app_pool && <> · {app.app_pool}</>}
          {app.runtime && <> · .NET {app.runtime}</>}
        </span>
      </span>

      <span className="app-figures">
        {/* Latency, volume and errors come from the site's access log. When a
            site holds several applications IIS cannot say which one served a
            request, so those three are marked as the site's figures rather
            than quietly presented as this application's. */}
        <Figure label={t('apps.p95')} shared={app.site_traffic_shared}
                value={app.p95_ms ? `${Math.round(app.p95_ms)} ms` : '—'} />
        <Figure label={t('apps.reqs')} shared={app.site_traffic_shared}
                value={app.requests ? app.requests.toLocaleString() : '—'} />
        <Figure label={t('apps.errRate')} shared={app.site_traffic_shared}
                value={app.requests ? `${(app.error_rate * 100).toFixed(1)}%` : '—'}
                tone={app.error_rate > 0.05 ? 'crit' : app.error_rate > 0.01 ? 'warn' : undefined} />
        <Figure label={t('apps.cpuShare')} value={`${app.cpu_share.toFixed(0)}%`} />
        <Figure label={t('apps.memory')}
                value={app.memory_mb ? `${Math.round(app.memory_mb)} MB` : '—'} />
      </span>

      <span className="app-verdict">
        {cause ? (
          <span className={`cause-chip tone-${causeTone(cause)}`}>
            <Flame size={12} /> {ar ? cause.title_ar : cause.title_en}
          </span>
        ) : (
          <span className="cause-chip tone-ok">{t('apps.healthy')}</span>
        )}
        {app.practice_issues.length > 0 && (
          <span className="cause-chip tone-warn">
            <ShieldAlert size={12} /> {t('apps.practiceBadge', { count: app.practice_issues.length })}
          </span>
        )}
      </span>

      <ChevronRight size={16} className="app-chevron" />
    </button>
  )
}

function Figure({ label, value, tone, shared }: {
  label: string; value: string; tone?: string; shared?: boolean
}) {
  const { t } = useTranslation()
  return (
    <span className="app-figure">
      <span className="app-figure-value" style={tone ? { color: `var(--${tone})` } : undefined}>
        {value}
        {shared && <span className="app-figure-mark" title={t('apps.siteWide')}>*</span>}
      </span>
      <span className="app-figure-label">{label}</span>
    </span>
  )
}

/* --------------------------------------------------------------- detail --- */
function Detail({ id, hours, ar, onClose }: {
  id: string; hours: number; ar: boolean; onClose: () => void
}) {
  const { t, i18n } = useTranslation()
  const [app, setApp] = useState<ApplicationDetail | null>(null)
  const [impact, setImpact] = useState<DeploymentImpact | null>(null)
  const [tab, setTab] = useState('why')

  useEffect(() => {
    setApp(null)
    api.application(id, hours).then(setApp).catch(() => setApp(null))
    api.deploymentImpact(id).then(setImpact).catch(() => setImpact(null))
  }, [id, hours])

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => { if (e.key === 'Escape') onClose() }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [onClose])

  const backdrop = useBackdropClose(onClose)

  return (
    <div className="drawer-backdrop" {...backdrop}>
      <aside className="drawer"
             role="dialog" aria-label={app?.name || ''}>
        <header className="drawer-head">
          <div>
            <h2>{app?.name || '…'}</h2>
            {app && (
              <div className="page-sub">
                {app.hostname}{app.app_pool && <> · {app.app_pool}</>}
                {app.physical_path && <> · {app.physical_path}</>}
              </div>
            )}
          </div>
          <button className="icon-btn" onClick={onClose} aria-label={t('common.close')}>
            <X size={16} />
          </button>
        </header>

        {!app ? (
          <div className="empty">{t('common.loading')}</div>
        ) : (
          <>
            <Tabs active={tab} onChange={setTab} tabs={[
              { id: 'why', label: t('apps.tab.why') },
              { id: 'urls', label: t('apps.tab.urls'), count: app.slow_urls.length },
              { id: 'deps', label: t('apps.tab.deps'), count: app.dependencies.length },
              { id: 'deploy', label: t('apps.tab.deploy') },
              { id: 'practice', label: t('apps.tab.practice'), count: app.practice_issues.length }
            ]} />

            <div className="drawer-body">
              {tab === 'why' && <Why app={app} ar={ar} />}
              {tab === 'urls' && <Urls app={app} />}
              {tab === 'deps' && <Deps app={app} />}
              {tab === 'deploy' && <Deploy app={app} impact={impact} ar={ar} lang={i18n.language} />}
              {tab === 'practice' && <Practice app={app} ar={ar} />}
            </div>

            <footer className="drawer-foot">
              <button className="btn btn-sm" onClick={() => openAssistant({
                title: app.name,
                ask: t('apps.askAbout', { name: app.name })
              })}>{t('apps.ask')}</button>
              <span className="stat-note">
                {app.metrics_at
                  ? t('apps.measuredAt', { when: relativeTime(app.metrics_at, t, i18n.language) })
                  : t('apps.neverMeasured')}
              </span>
            </footer>
          </>
        )}
      </aside>
    </div>
  )
}

/* ------------------------------------------------------------------ why --- */
function Why({ app, ar }: { app: ApplicationDetail; ar: boolean }) {
  const { t } = useTranslation()
  // all_causes was added after the first rows were written; fall back to the
  // primary plus contributing so an older row still shows its verdict rather
  // than reading as "nothing is wrong".
  const causes = app.slowness?.all_causes?.length
    ? app.slowness.all_causes
    : [app.slowness?.primary_cause, ...(app.slowness?.contributing || [])]
        .filter(Boolean) as SlownessCause[]
  const cpuMachine = Number(app.metrics?.cpu_machine_percent ?? NaN)

  return (
    <>
      <div className="grid grid-4" style={{ marginBlockEnd: 'var(--space-4)' }}>
        <Tile icon={Timer} tone={app.p95_ms > 1000 ? 'warn' : 'ok'} label={t('apps.p95')}
              value={app.p95_ms ? `${Math.round(app.p95_ms)} ms` : '—'} />
        {/* Share of the whole machine, not the per-core figure Windows
            reports - 320% means nothing without knowing the core count. */}
        <Tile icon={GaugeIcon}
              tone={cpuMachine >= 85 ? 'crit' : cpuMachine >= 60 ? 'warn' : 'ok'}
              label={t('apps.cpu')}
              value={Number.isFinite(cpuMachine) ? `${Math.round(cpuMachine)}%`
                : app.cpu_percent ? `${Math.round(app.cpu_percent)}%` : '—'} />
        <Tile icon={AlertTriangle}
              tone={app.exceptions_per_sec > 10 ? 'warn' : 'ok'} label={t('apps.exceptions')}
              value={app.exceptions_per_sec ? app.exceptions_per_sec.toFixed(1) : '—'} />
        <Tile icon={Database}
              tone={app.sql_hard_connects_per_sec > 5 ? 'warn' : 'ok'} label={t('apps.sqlChurn')}
              value={app.sql_hard_connects_per_sec ? app.sql_hard_connects_per_sec.toFixed(1) : '—'} />
      </div>

      {app.unattributable.length > 0 && (
        <div className="notice notice-info">
          <Info size={15} />
          <div>
            <strong>{t('apps.unattributable.title')}</strong>
            <p>{t('apps.unattributable.body', { instances: app.unattributable.join(', ') })}</p>
            <code>{t('apps.unattributable.fix')}</code>
          </div>
        </div>
      )}

      {causes.length === 0 ? (
        <div className="empty">{t('apps.noCause')}</div>
      ) : (
        <div className="cause-list">
          {causes.map((c, i) => <Cause key={c.code} cause={c} ar={ar} primary={i === 0} />)}
        </div>
      )}

      {app.site_traffic_shared && (
        <p className="stat-note">{t('apps.siteWideNote')}</p>
      )}

      {app.slow_requests.length > 0 && (
        <>
          <h3 className="section-title">{t('apps.inFlight')}</h3>
          <p className="stat-note">{t('apps.inFlightHint')}</p>
          <table className="table">
            <thead>
              <tr>
                <th>{t('apps.url')}</th><th>{t('apps.elapsed')}</th>
                <th>{t('apps.stage')}</th><th>{t('apps.seen')}</th>
              </tr>
            </thead>
            <tbody>
              {app.slow_requests.slice(0, 10).map((r, i) => (
                <tr key={i}>
                  <td className="mono">{r.verb} {r.url}</td>
                  <td className="num">{(r.elapsed_ms / 1000).toFixed(1)}s</td>
                  <td>{r.pipeline_state || '—'}</td>
                  <td className="dim">{new Date(r.observed_at).toLocaleTimeString()}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </>
      )}
    </>
  )
}

function Cause({ cause, ar, primary }: { cause: SlownessCause; ar: boolean; primary: boolean }) {
  const { t } = useTranslation()
  return (
    <div className={`cause-card tone-${causeTone(cause)}${primary ? ' primary' : ''}`}>
      <div className="cause-head">
        <span className="cause-title">{ar ? cause.title_ar : cause.title_en}</span>
        {primary && <span className="cause-flag">{t('apps.mostLikely')}</span>}
        <span className="cause-score">{Math.round(cause.score * 100)}</span>
      </div>
      <ul className="cause-evidence">
        {cause.evidence.map((e, i) => <li key={i}>{e}</li>)}
      </ul>
      <p className="cause-remedy">{ar ? cause.remedy_ar : cause.remedy_en}</p>
    </div>
  )
}

/* ----------------------------------------------------------------- urls --- */
function Urls({ app }: { app: ApplicationDetail }) {
  const { t } = useTranslation()
  const [view, setView] = useState<'slow' | 'cost' | 'errors'>('slow')
  const rows: UrlStat[] =
    view === 'slow' ? app.slow_urls : view === 'cost' ? app.top_urls : app.error_urls

  return (
    <>
      <Tabs variant="chips" active={view} onChange={(v) => setView(v as any)} tabs={[
        { id: 'slow', label: t('apps.urls.slow') },
        { id: 'cost', label: t('apps.urls.cost') },
        { id: 'errors', label: t('apps.urls.errors') }
      ]} />
      <p className="stat-note">{t(`apps.urls.hint.${view}`)}</p>
      {rows.length === 0 ? (
        <div className="empty">{t('apps.urls.empty')}</div>
      ) : (
        <table className="table">
          <thead>
            <tr>
              <th>{t('apps.url')}</th><th className="num">{t('apps.hits')}</th>
              <th className="num">{t('apps.p95')}</th><th className="num">{t('apps.max')}</th>
              <th className="num">{t('apps.errorsCol')}</th><th className="num">{t('apps.totalTime')}</th>
            </tr>
          </thead>
          <tbody>
            {rows.map((u) => (
              <tr key={u.url}>
                <td className="mono">{u.url}</td>
                <td className="num">{u.hits.toLocaleString()}</td>
                <td className="num">{Math.round(u.p95_ms)} ms</td>
                <td className="num">{Math.round(u.max_ms)} ms</td>
                <td className="num" style={u.errors ? { color: 'var(--crit)' } : undefined}>
                  {u.errors || '—'}
                </td>
                <td className="num">{(u.total_ms / 1000).toFixed(1)}s</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </>
  )
}

/* ----------------------------------------------------------------- deps --- */
function Deps({ app }: { app: ApplicationDetail }) {
  const { t, i18n } = useTranslation()
  if (app.dependencies.length === 0) {
    return <div className="empty">{t('apps.deps.empty')}</div>
  }
  return (
    <>
      <p className="stat-note">{t('apps.deps.hint')}</p>
      <div className="dep-list">
        {app.dependencies.map((d) => (
          <div key={`${d.address}:${d.port}`} className="dep-row">
            <span className={`dep-kind kind-${d.kind}`}><Network size={13} /> {d.kind}</span>
            <span className="dep-target">
              <span className="dep-name">{d.target || d.address}</span>
              <span className="dep-meta">
                {d.address}:{d.port}
                {d.database && <> · {d.database}</>}
              </span>
            </span>
            <span className="dep-count">
              {d.connections > 0
                ? t('apps.deps.connections', { count: d.connections })
                : t('apps.deps.declared')}
            </span>
            <span className="dim">
              {d.last_seen ? relativeTime(d.last_seen, t, i18n.language) : '—'}
            </span>
          </div>
        ))}
      </div>
    </>
  )
}

/* --------------------------------------------------------------- deploy --- */
function Deploy({ app, impact, ar, lang }: {
  app: ApplicationDetail; impact: DeploymentImpact | null; ar: boolean; lang: string
}) {
  const { t } = useTranslation()
  return (
    <>
      <div className="deploy-head">
        <Rocket size={16} />
        <span>
          {app.last_deploy_at
            ? t('apps.deploy.last', { when: relativeTime(app.last_deploy_at, t, lang) })
            : t('apps.deploy.never')}
        </span>
        {app.assembly_count != null && (
          <span className="stat-note">{t('apps.deploy.assemblies', { count: app.assembly_count })}</span>
        )}
      </div>

      {app.assemblies.length > 0 && (
        <table className="table">
          <thead>
            <tr><th>{t('apps.deploy.assembly')}</th><th>{t('apps.deploy.version')}</th>
                <th>{t('apps.deploy.written')}</th></tr>
          </thead>
          <tbody>
            {app.assemblies.map((a) => (
              <tr key={a.name || ''}>
                <td className="mono">{a.name}</td>
                <td>{a.version || '—'}</td>
                <td className="dim">{a.written ? new Date(a.written).toLocaleString() : '—'}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}

      <h3 className="section-title">{t('apps.deploy.impactTitle')}</h3>
      {!impact || !impact.available ? (
        <div className="empty">{impact?.note || t('apps.deploy.noImpact')}</div>
      ) : (
        <>
          <div className={`notice notice-${impact.verdict === 'regressed' ? 'crit'
            : impact.verdict === 'improved' ? 'ok' : 'info'}`}>
            <Info size={15} />
            <div>
              <strong>{t(`apps.deploy.verdict.${impact.verdict}`)}</strong>
              <p>{ar ? impact.summary_ar : impact.summary_en}</p>
            </div>
          </div>
          <table className="table">
            <thead>
              <tr>
                <th>{t('apps.deploy.measure')}</th>
                <th className="num">{t('apps.deploy.before')}</th>
                <th className="num">{t('apps.deploy.after')}</th>
                <th className="num">{t('apps.deploy.change')}</th>
              </tr>
            </thead>
            <tbody>
              {impact.changes.map((c) => (
                <tr key={c.key} className={c.significant ? '' : 'dim'}>
                  <td>{c.label}</td>
                  <td className="num">{fmt(c.before)}</td>
                  <td className="num">{fmt(c.after)}</td>
                  <td className="num" style={{
                    color: c.significant && c.direction === 'worse' ? 'var(--crit)'
                      : c.significant && c.direction === 'better' ? 'var(--ok)' : undefined
                  }}>
                    {c.percent > 0 ? '+' : ''}{c.percent.toFixed(0)}%
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </>
      )}
    </>
  )
}

/* ------------------------------------------------------------- practice --- */
function Practice({ app, ar }: { app: ApplicationDetail; ar: boolean }) {
  const { t } = useTranslation()
  if (app.practice_issues.length === 0) {
    return <div className="empty">{t('apps.practice.none')}</div>
  }
  return (
    <>
      <p className="stat-note">{t('apps.practice.hint')}</p>
      <div className="cause-list">
        {app.practice_issues.map((p) => (
          <div key={p.code} className={`cause-card tone-${p.severity === 'critical' ? 'crit'
            : p.severity === 'warning' ? 'warn' : 'info'}`}>
            <div className="cause-head">
              <span className="cause-title">{ar ? p.title_ar : p.title_en}</span>
            </div>
            <p className="cause-remedy">{p.detail_en}</p>
          </div>
        ))}
      </div>

      {app.connection_strings.length > 0 && (
        <>
          <h3 className="section-title">{t('apps.practice.connections')}</h3>
          <table className="table">
            <thead>
              <tr><th>{t('apps.practice.csName')}</th><th>{t('apps.practice.csServer')}</th>
                  <th>{t('apps.practice.csDatabase')}</th><th>{t('apps.practice.csAuth')}</th></tr>
            </thead>
            <tbody>
              {app.connection_strings.map((c, i) => (
                <tr key={i}>
                  <td>{String(c.name ?? '—')}</td>
                  <td className="mono">{String(c.server ?? '—')}</td>
                  <td>{String(c.database ?? '—')}</td>
                  <td style={c.credential === 'stored_password' ? { color: 'var(--warn)' } : undefined}>
                    {t(`apps.practice.cred.${String(c.credential ?? 'none')}`)}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </>
      )}
    </>
  )
}

/* --------------------------------------------------------------- helpers --- */
function causeTone(cause: SlownessCause | null): string {
  if (!cause) return 'ok'
  if (cause.score >= 0.75) return 'crit'
  if (cause.score >= 0.5) return 'warn'
  return 'info'
}

function fmt(value: number): string {
  if (value >= 1000) return value.toLocaleString(undefined, { maximumFractionDigits: 0 })
  if (value >= 1) return value.toFixed(1)
  return value.toFixed(3)
}
