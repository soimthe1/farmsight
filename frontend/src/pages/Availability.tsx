import { Fragment, useEffect, useState } from 'react'
import { useTranslation } from 'react-i18next'
import {
  Activity, AlertTriangle, Check, ChevronDown, ChevronRight, Gauge, Pencil, Play, Plus,
  Target, Trash2, X, XCircle
} from 'lucide-react'
import {
  api, type AvailabilityReport, type CheckResult, type CheckTestResult, type Cluster, type Slo,
  type SloIn, type SyntheticCheckIn
} from '../lib/api'
import { Tile } from '../components/Tile'
import { ResultStrip, UptimeBars } from '../components/UptimeBars'
import { relativeTime } from '../lib/format'
import { useClusterScope } from '../lib/clusterScope'
import { useBackdropClose } from '../lib/useBackdropClose'

/**
 * Availability: what a user experiences, measured from outside the server.
 *
 * Every HTTP check is a real request from the collector to a URL people use,
 * judged on status code, content and time. The page answers "is it up, how
 * up has it been, and are we inside our objectives" - the three questions an
 * SLA review asks - before it asks the reader to configure anything.
 */
const emptyCheck: SyntheticCheckIn = {
  name: '', url: 'https://', method: 'GET', expected_status: 200, contains: '',
  timeout_seconds: 10, interval_seconds: 60, latency_warn_ms: null, verify_tls: true,
  cluster_id: null, enabled: true
}
const emptySlo: SloIn = {
  name: '', kind: 'check', check_id: null, site: null, cluster_id: null,
  objective_percent: 99.9, latency_ms: null, window_days: 30
}

type Drawer = null | { kind: 'check'; id?: string } | { kind: 'slo' }

export function Availability() {
  const { t, i18n } = useTranslation()
  const { param } = useClusterScope()
  const [days, setDays] = useState(30)
  const [report, setReport] = useState<AvailabilityReport | null>(null)
  const [slos, setSlos] = useState<Slo[]>([])
  const [clusters, setClusters] = useState<Cluster[]>([])
  const [sites, setSites] = useState<string[]>([])
  const [isAdmin, setIsAdmin] = useState(false)
  const [expanded, setExpanded] = useState<string | null>(null)
  const [results, setResults] = useState<Record<string, CheckResult[]>>({})
  const [drawer, setDrawer] = useState<Drawer>(null)
  const [form, setForm] = useState<SyntheticCheckIn>(emptyCheck)
  const [sloForm, setSloForm] = useState<SloIn>(emptySlo)
  const [test, setTest] = useState<CheckTestResult | null>(null)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')

  async function load() {
    const [r, s] = await Promise.all([
      api.availability(days, param).catch(() => null),
      api.slos(param).catch(() => [])
    ])
    if (r) setReport(r)
    setSlos(s)
  }

  useEffect(() => {
    load()
    const id = setInterval(load, 30000)
    return () => clearInterval(id)
  }, [days, param])

  useEffect(() => {
    api.me().then((m) => setIsAdmin(m.role === 'admin')).catch(() => undefined)
    api.clusters().then(setClusters).catch(() => undefined)
    api.sloSites().then(setSites).catch(() => undefined)
  }, [])

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => { if (e.key === 'Escape') closeDrawer() }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [])

  function closeDrawer() { setDrawer(null); setTest(null); setError('') }
  const backdrop = useBackdropClose(closeDrawer)

  async function toggle(id: string) {
    if (expanded === id) { setExpanded(null); return }
    setExpanded(id)
    const rows = await api.checkResults(id, 24).catch(() => [])
    setResults((prev) => ({ ...prev, [id]: rows }))
  }

  function openCheck(id?: string) {
    const c = report?.checks.find((x) => x.id === id)
    setForm(c ? {
      name: c.name, url: c.url, method: c.method, expected_status: c.expected_status,
      contains: c.contains || '', timeout_seconds: c.timeout_seconds, interval_seconds: c.interval_seconds,
      latency_warn_ms: c.latency_warn_ms, verify_tls: c.verify_tls, cluster_id: c.cluster_id, enabled: c.enabled
    } : { ...emptyCheck, cluster_id: clusters.find((x) => x.slug === param)?.id || null })
    setTest(null)
    setDrawer({ kind: 'check', id })
  }

  const payload = (): SyntheticCheckIn => ({
    ...form,
    contains: form.contains?.trim() || null,
    latency_warn_ms: form.latency_warn_ms || null
  })

  async function runTest() {
    setBusy(true); setError('')
    try { setTest(await api.testCheck(payload())) }
    catch (e) { setError(e instanceof Error ? e.message : String(e)) }
    finally { setBusy(false) }
  }

  async function saveCheck() {
    if (!drawer || drawer.kind !== 'check') return
    setBusy(true); setError('')
    try {
      if (drawer.id) await api.updateCheck(drawer.id, payload())
      else await api.createCheck(payload())
      closeDrawer(); await load()
    } catch (e) { setError(e instanceof Error ? e.message : String(e)) }
    finally { setBusy(false) }
  }

  async function removeCheck(id: string, name: string) {
    if (!window.confirm(t('avail.confirmDelete', { name }))) return
    await api.deleteCheck(id).catch((e) => window.alert(e.message))
    await load()
  }

  async function runNow(id: string) {
    await api.runCheck(id).catch((e) => window.alert(e.message))
    await load()
    if (expanded === id) setResults({ ...results, [id]: await api.checkResults(id, 24).catch(() => []) })
  }

  async function saveSlo() {
    setBusy(true); setError('')
    try {
      await api.createSlo({
        ...sloForm,
        check_id: sloForm.kind === 'check' ? sloForm.check_id : null,
        site: sloForm.kind === 'site' ? sloForm.site : null,
        latency_ms: sloForm.kind === 'site' ? (sloForm.latency_ms || null) : null
      })
      closeDrawer(); await load()
    } catch (e) { setError(e instanceof Error ? e.message : String(e)) }
    finally { setBusy(false) }
  }

  async function removeSlo(s: Slo) {
    if (!window.confirm(t('avail.confirmDeleteSlo', { name: s.name }))) return
    await api.deleteSlo(s.id).catch((e) => window.alert(e.message))
    await load()
  }

  if (!report) return <div className="empty">{t('common.loading')}</div>

  const statusTone = (s: string) => s === 'up' ? 'ok' : s === 'degraded' ? 'warn' : s === 'down' ? 'crit' : 'unknown'
  const pct = (v: number | null, d = 3) => v == null ? '—' : `${v.toFixed(d)}%`
  const ms = (v: number | null) => v == null ? '—' : `${Math.round(v).toLocaleString()} ms`

  return (
    <>
      <div className="page-head">
        <div>
          <h1>{t('avail.title')}</h1>
          <div className="page-sub">{t('avail.subtitle')}</div>
        </div>
        <div className="inline-row">
          <select value={days} onChange={(e) => setDays(Number(e.target.value))} aria-label={t('avail.period')}>
            {[7, 30, 90].map((d) => <option key={d} value={d}>{t('avail.lastDays', { count: d })}</option>)}
          </select>
          {isAdmin && (
            <button className="btn btn-primary" onClick={() => openCheck()}>
              <Plus size={14} /> {t('avail.addCheck')}
            </button>
          )}
        </div>
      </div>

      <div className="grid grid-4" style={{ marginBlockEnd: 'var(--space-5)' }}>
        <Tile icon={Gauge} label={t('avail.overall', { count: days })} value={pct(report.overall_uptime)}
              tone={report.overall_uptime == null ? 'plain'
                : report.overall_uptime >= 99.9 ? 'ok' : report.overall_uptime >= 99 ? 'warn' : 'crit'} />
        <Tile icon={Check} tone="ok" label={t('avail.upNow')} value={report.up} />
        <Tile icon={AlertTriangle} tone={report.degraded ? 'warn' : 'ok'} label={t('avail.degradedNow')} value={report.degraded} />
        <Tile icon={XCircle} tone={report.down ? 'crit' : 'ok'} label={t('avail.downNow')} value={report.down} />
      </div>

      <section className="panel" style={{ marginBlockEnd: 'var(--space-5)' }}>
        <div className="panel-head">
          <span className="panel-title"><Activity size={14} /> {t('avail.checks')}</span>
        </div>
        {report.checks.length === 0 ? (
          <div className="empty">
            <div className="empty-title">{t('avail.empty')}</div>
            <div>{t('avail.emptyHint')}</div>
          </div>
        ) : (
          <table className="table">
            <thead>
              <tr>
                <th />
                <th>{t('avail.check')}</th>
                <th>{t('avail.status')}</th>
                <th className="num">{t('avail.uptime')}</th>
                <th className="num">{t('avail.avg')}</th>
                <th className="num">{t('avail.p95')}</th>
                <th className="num">{t('avail.downtime')}</th>
                <th>{t('avail.daily')}</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {report.checks.map((c) => (
                <Fragment key={c.id}>
                  <tr className={c.enabled ? 'clickable' : 'dim clickable'} onClick={() => toggle(c.id)}>
                    <td>{expanded === c.id ? <ChevronDown size={14} /> : <ChevronRight size={14} />}</td>
                    <td>
                      <div><strong>{c.name}</strong>{c.cluster && <span className="stat-note"> · {c.cluster}</span>}</div>
                      <div className="mono stat-note ltr">{c.method} {c.url}</div>
                    </td>
                    <td>
                      <span className={`pill pill-${statusTone(c.last_status)}`}>{t(`avail.s_${c.last_status}`)}</span>
                      <div className="stat-note">{relativeTime(c.last_checked_at, t, i18n.language)}</div>
                    </td>
                    <td className="num">{pct(c.uptime)}</td>
                    <td className="num">{ms(c.avg_ms)}</td>
                    <td className="num">{ms(c.p95_ms)}</td>
                    <td className="num">{t('avail.minutes', { count: Math.round(c.downtime_minutes) })}</td>
                    <td><UptimeBars days={c.daily.map((d) => ({ date: d.date, value: d.uptime }))} /></td>
                    <td className="row-actions" onClick={(e) => e.stopPropagation()}>
                      {isAdmin && (
                        <>
                          <button className="btn btn-ghost btn-sm" title={t('avail.runNow')} onClick={() => runNow(c.id)}><Play size={13} /></button>
                          <button className="btn btn-ghost btn-sm" title={t('setup.edit')} onClick={() => openCheck(c.id)}><Pencil size={13} /></button>
                          <button className="btn btn-ghost btn-sm" title={t('setup.delete')} onClick={() => removeCheck(c.id, c.name)}><Trash2 size={13} /></button>
                        </>
                      )}
                    </td>
                  </tr>
                  {expanded === c.id && (
                    <tr className="detail-row">
                      <td />
                      <td colSpan={8}>
                        <div className="check-detail">
                          <div>
                            <div className="eyebrow">{t('avail.last24h')}</div>
                            <ResultStrip results={results[c.id] || []} />
                          </div>
                          <div className="check-facts">
                            <span>{t('avail.expects', { status: c.expected_status })}{c.contains ? ` · “${c.contains}”` : ''}</span>
                            <span>{t('avail.every', { count: c.interval_seconds })}</span>
                            {c.last_http_status != null && <span>HTTP {c.last_http_status}</span>}
                            {c.cert_days_left != null && (
                              <span className={c.cert_days_left <= 14 ? 'crit' : c.cert_days_left <= 30 ? 'warn' : ''}>
                                {t('avail.certDays', { count: c.cert_days_left })}
                              </span>
                            )}
                            {c.incidents > 0 && <span>{t('avail.incidents', { count: c.incidents })}</span>}
                          </div>
                          {c.last_error && <div className="notice notice-crit ltr"><XCircle size={14} /> {c.last_error}</div>}
                        </div>
                      </td>
                    </tr>
                  )}
                </Fragment>
              ))}
            </tbody>
          </table>
        )}
      </section>

      <section className="panel">
        <div className="panel-head">
          <span className="panel-title"><Target size={14} /> {t('avail.slos')}</span>
          <span className="stat-note" style={{ flex: 1 }}>{t('avail.slosHint')}</span>
          {isAdmin && (
            <button className="btn btn-sm" onClick={() => { setSloForm(emptySlo); setDrawer({ kind: 'slo' }) }}>
              <Plus size={13} /> {t('avail.addSlo')}
            </button>
          )}
        </div>
        {slos.length === 0 ? (
          <div className="empty">{t('avail.noSlos')}</div>
        ) : (
          <div className="slo-grid">
            {slos.map((s) => {
              const tone = s.status === 'met' ? 'ok' : s.status === 'at_risk' ? 'warn' : s.status === 'breached' ? 'crit' : 'unknown'
              const left = s.budget_remaining_percent
              return (
                <div key={s.id} className={`slo-card sev-${tone}`}>
                  <div className="slo-head">
                    <div style={{ minWidth: 0 }}>
                      <div className="slo-name">{s.name}</div>
                      <div className="stat-note">
                        {s.kind === 'check' ? s.check : t('avail.siteRequests', { site: s.site })}
                        {' · '}{t('avail.window', { count: s.window_days })}
                      </div>
                    </div>
                    <span className={`pill pill-${tone}`}>{t(`avail.slo_${s.status}`)}</span>
                    {isAdmin && (
                      <button className="btn btn-ghost btn-sm" onClick={() => removeSlo(s)} title={t('setup.delete')}>
                        <Trash2 size={13} />
                      </button>
                    )}
                  </div>
                  <div className="slo-figures">
                    <div><span className="slo-big">{pct(s.sli)}</span><span className="stat-note">{t('avail.target', { value: s.objective_percent })}</span></div>
                    <div>
                      <div className="stat-note">{t('avail.budgetLeft')}</div>
                      <div className="budget-bar"><span className={`budget-fill ${tone}`} style={{ inlineSize: `${left ?? 0}%` }} /></div>
                      <div className="stat-note">{left == null ? '—' : `${left.toFixed(1)}%`}
                        {s.burn_rate_1h != null && <> · {t('avail.burn', { value: s.burn_rate_1h })}</>}
                        {s.fast_burn && <span className="pill pill-crit" style={{ marginInlineStart: 6 }}>{t('avail.fastBurn')}</span>}
                      </div>
                    </div>
                  </div>
                  {s.latency && (
                    <div className="stat-note">
                      {t('avail.latencySli', { ms: s.latency_ms, value: pct(s.latency.sli, 2) })}
                    </div>
                  )}
                  <UptimeBars days={s.daily.map((d) => ({ date: d.date, value: d.sli }))}
                              floor={Math.max(50, s.objective_percent - 5)} />
                </div>
              )
            })}
          </div>
        )}
      </section>

      {drawer && (
        <div className="drawer-backdrop" {...backdrop}>
          <aside className="drawer setup-drawer" role="dialog" aria-modal="true">
            <header className="drawer-head">
              <div>
                <h2>{drawer.kind === 'slo' ? t('avail.addSlo') : drawer.id ? t('avail.editCheck') : t('avail.addCheck')}</h2>
                <div className="page-sub">{drawer.kind === 'slo' ? t('avail.sloBlurb') : t('avail.checkBlurb')}</div>
              </div>
              <button className="btn btn-ghost btn-sm" onClick={closeDrawer}><X size={14} /></button>
            </header>
            <div className="drawer-body">
              {error && <div className="login-error setup-error"><AlertTriangle size={15} /><span>{error}</span></div>}

              {drawer.kind === 'check' && (
                <>
                  <div className="field">
                    <label>{t('avail.name')}</label>
                    <input value={form.name} placeholder={t('avail.namePlaceholder')}
                           onChange={(e) => setForm({ ...form, name: e.target.value })} />
                  </div>
                  <div className="field-row" style={{ gridTemplateColumns: '110px 1fr' }}>
                    <div className="field">
                      <label>{t('avail.method')}</label>
                      <select value={form.method} onChange={(e) => setForm({ ...form, method: e.target.value })}>
                        <option>GET</option><option>HEAD</option><option>POST</option>
                      </select>
                    </div>
                    <div className="field">
                      <label>URL</label>
                      <input className="ltr" value={form.url} onChange={(e) => setForm({ ...form, url: e.target.value })} />
                    </div>
                  </div>
                  <div className="field-row">
                    <div className="field">
                      <label>{t('avail.expectedStatus')}</label>
                      <input type="number" value={form.expected_status}
                             onChange={(e) => setForm({ ...form, expected_status: Number(e.target.value) })} />
                    </div>
                    <div className="field">
                      <label>{t('avail.contains')}</label>
                      <input value={form.contains || ''} placeholder={t('avail.containsPlaceholder')}
                             onChange={(e) => setForm({ ...form, contains: e.target.value })} />
                    </div>
                  </div>
                  <div className="field-row">
                    <div className="field">
                      <label>{t('avail.interval')}</label>
                      <select value={form.interval_seconds}
                              onChange={(e) => setForm({ ...form, interval_seconds: Number(e.target.value) })}>
                        {[30, 60, 120, 300, 600].map((s) => <option key={s} value={s}>{t('avail.every', { count: s })}</option>)}
                      </select>
                    </div>
                    <div className="field">
                      <label>{t('avail.timeout')}</label>
                      <input type="number" min={1} max={60} value={form.timeout_seconds}
                             onChange={(e) => setForm({ ...form, timeout_seconds: Number(e.target.value) })} />
                    </div>
                  </div>
                  <div className="field-row">
                    <div className="field">
                      <label>{t('avail.latencyWarn')}</label>
                      <input type="number" min={1} value={form.latency_warn_ms ?? ''} placeholder="2000"
                             onChange={(e) => setForm({ ...form, latency_warn_ms: e.target.value ? Number(e.target.value) : null })} />
                    </div>
                    <div className="field">
                      <label>{t('nodes.cluster')}</label>
                      <select value={form.cluster_id || ''} onChange={(e) => setForm({ ...form, cluster_id: e.target.value || null })}>
                        <option value="">—</option>
                        {clusters.map((c) => <option key={c.id} value={c.id}>{c.name}</option>)}
                      </select>
                    </div>
                  </div>
                  <label className="inline-row">
                    <input type="checkbox" checked={form.verify_tls}
                           onChange={(e) => setForm({ ...form, verify_tls: e.target.checked })} />
                    {t('avail.verifyTls')}
                  </label>
                  <label className="inline-row">
                    <input type="checkbox" checked={form.enabled}
                           onChange={(e) => setForm({ ...form, enabled: e.target.checked })} />
                    {t('avail.enabled')}
                  </label>

                  {test && (
                    <div className={`notice notice-${test.status === 'up' ? 'ok' : test.status === 'degraded' ? 'warn' : 'crit'}`}>
                      {test.status === 'down' ? <XCircle size={15} /> : <Check size={15} />}
                      <div>
                        <strong>{t(`avail.s_${test.status}`)}</strong>
                        {test.http_status != null && <> · HTTP {test.http_status}</>}
                        {test.latency_ms != null && <> · {Math.round(test.latency_ms)} ms</>}
                        {test.error && <p className="ltr">{test.error}</p>}
                        {test.header_checks.filter((h) => h.status === 'fail').length > 0 && (
                          <p>{t('avail.headerFindings', { count: test.header_checks.filter((h) => h.status === 'fail').length })}</p>
                        )}
                      </div>
                    </div>
                  )}
                </>
              )}

              {drawer.kind === 'slo' && (
                <>
                  <div className="field">
                    <label>{t('avail.name')}</label>
                    <input value={sloForm.name} placeholder={t('avail.sloNamePlaceholder')}
                           onChange={(e) => setSloForm({ ...sloForm, name: e.target.value })} />
                  </div>
                  <div className="field">
                    <label>{t('avail.measure')}</label>
                    <select value={sloForm.kind} onChange={(e) => setSloForm({ ...sloForm, kind: e.target.value as 'check' | 'site' })}>
                      <option value="check">{t('avail.measureCheck')}</option>
                      <option value="site">{t('avail.measureSite')}</option>
                    </select>
                  </div>
                  {sloForm.kind === 'check' ? (
                    <div className="field">
                      <label>{t('avail.check')}</label>
                      <select value={sloForm.check_id || ''} onChange={(e) => setSloForm({ ...sloForm, check_id: e.target.value || null })}>
                        <option value="">—</option>
                        {report.checks.map((c) => <option key={c.id} value={c.id}>{c.name}</option>)}
                      </select>
                    </div>
                  ) : (
                    <>
                      <div className="field-row">
                        <div className="field">
                          <label>{t('avail.site')}</label>
                          <select value={sloForm.site || ''} onChange={(e) => setSloForm({ ...sloForm, site: e.target.value || null })}>
                            <option value="">—</option>
                            {sites.map((s) => <option key={s} value={s}>{s}</option>)}
                          </select>
                        </div>
                        <div className="field">
                          <label>{t('nodes.cluster')}</label>
                          <select value={sloForm.cluster_id || ''} onChange={(e) => setSloForm({ ...sloForm, cluster_id: e.target.value || null })}>
                            <option value="">{t('scope.all')}</option>
                            {clusters.map((c) => <option key={c.id} value={c.id}>{c.name}</option>)}
                          </select>
                        </div>
                      </div>
                      <div className="field">
                        <label>{t('avail.latencyTarget')}</label>
                        <input type="number" min={1} value={sloForm.latency_ms ?? ''} placeholder="2000"
                               onChange={(e) => setSloForm({ ...sloForm, latency_ms: e.target.value ? Number(e.target.value) : null })} />
                        <span className="field-hint">{t('avail.latencyTargetHint')}</span>
                      </div>
                    </>
                  )}
                  <div className="field-row">
                    <div className="field">
                      <label>{t('avail.objective')}</label>
                      <select value={sloForm.objective_percent}
                              onChange={(e) => setSloForm({ ...sloForm, objective_percent: Number(e.target.value) })}>
                        {[99, 99.5, 99.9, 99.95, 99.99].map((v) => <option key={v} value={v}>{v}%</option>)}
                      </select>
                    </div>
                    <div className="field">
                      <label>{t('avail.windowLabel')}</label>
                      <select value={sloForm.window_days}
                              onChange={(e) => setSloForm({ ...sloForm, window_days: Number(e.target.value) })}>
                        {[7, 28, 30, 90].map((d) => <option key={d} value={d}>{t('avail.lastDays', { count: d })}</option>)}
                      </select>
                    </div>
                  </div>
                  <p className="stat-note">{t('avail.budgetExplain', {
                    minutes: Math.round(sloForm.window_days * 24 * 60 * (1 - sloForm.objective_percent / 100))
                  })}</p>
                </>
              )}
            </div>
            <footer className="drawer-foot setup-drawer-foot">
              {drawer.kind === 'check' ? (
                <>
                  <button className="btn btn-primary" onClick={saveCheck} disabled={busy || !form.name || form.url.length < 9}>
                    <Check size={14} /> {t('setup.save')}
                  </button>
                  <button className="btn" onClick={runTest} disabled={busy || form.url.length < 9}>
                    {busy ? <span className="spinner" /> : <Play size={14} />} {t('avail.testNow')}
                  </button>
                </>
              ) : (
                <button className="btn btn-primary" onClick={saveSlo}
                        disabled={busy || !sloForm.name || (sloForm.kind === 'check' ? !sloForm.check_id : !sloForm.site)}>
                  <Check size={14} /> {t('setup.save')}
                </button>
              )}
            </footer>
          </aside>
        </div>
      )}
    </>
  )
}
