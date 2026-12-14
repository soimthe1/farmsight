import { useEffect, useState } from 'react'
import { useSearchParams } from 'react-router-dom'
import { useTranslation } from 'react-i18next'
import { useClusterScope } from '../lib/clusterScope'
import {
  ChevronRight, ChevronLeft, Cpu, MemoryStick, HardDrive, Globe, Gauge as GaugeIcon,
  CheckCircle2, XCircle, Sparkles, Layers, FileCode2, RefreshCcw, Play, Square, RotateCw
} from 'lucide-react'
import {
  api, type ConfigChange, type FleetHealth, type Node, type NodeAction, type NodeDetail,
  type PoolDeepDive, type TimelineEvent
} from '../lib/api'
import { StatePill } from '../components/StatusPill'
import { CollectionHint } from '../components/CollectionHint'
import { CollectionBadge, CollectionPanel, collectionVerdict } from '../components/CollectionHealth'
import { Tile } from '../components/Tile'
import { Meter } from '../components/Meter'
import { Tabs } from '../components/Tabs'
import { Timeline } from '../components/Timeline'
import { relativeTime } from '../lib/format'
import { openAssistant } from '../lib/assistantBus'

export function Nodes() {
  const { t, i18n } = useTranslation()
  // Every figure on this page answers for the cluster in scope.
  const { param } = useClusterScope()
  const [nodes, setNodes] = useState<Node[]>([])
  const [detail, setDetail] = useState<NodeDetail | null>(null)
  const [health, setHealth] = useState<FleetHealth | null>(null)
  const [events, setEvents] = useState<TimelineEvent[]>([])
  const [drift, setDrift] = useState<ConfigChange[]>([])
  const [pool, setPool] = useState<PoolDeepDive | null>(null)
  const [tab, setTab] = useState('overview')
  // Actions show only to admins, and only when the installation allows them.
  const [canAct, setCanAct] = useState(false)
  useEffect(() => {
    Promise.all([api.me(), api.publicSettings()])
      .then(([me, ps]) => setCanAct(me.role === 'admin' && ps.remediation_enabled !== false))
      .catch(() => undefined)
  }, [])
  const refreshDetail = () => { if (detail) api.nodeDetail(detail.node.id).then(setDetail).catch(() => undefined) }
  // ?node=<id> - where System Health's problem list sends you.
  const [search, setSearch] = useSearchParams()

  useEffect(() => {
    const load = () => api.nodes(param).then(setNodes).catch(() => undefined)
    load()
    const id = setInterval(load, 20000)
    return () => clearInterval(id)
  }, [param])

  async function open(node: Node) {
    setTab('overview'); setPool(null)
    setDetail(await api.nodeDetail(node.id).catch(() => null))
    setHealth(await api.nodeHealth(node.hostname).catch(() => null))
    setEvents(await api.timeline({ node: node.hostname, hours: 24, limit: 60 }).catch(() => []))
    setDrift(await api.nodeDrift(node.id).catch(() => []))
  }

  useEffect(() => {
    const wanted = search.get('node')
    const node = wanted && nodes.find((n) => n.id === wanted)
    if (node) {
      setSearch({}, { replace: true })
      open(node).then(() => setTab('collection'))
    }
  }, [nodes, search])

  async function openPool(nodeId: string, name: string) {
    setPool(await api.poolDeepDive(nodeId, name).catch(() => null))
  }

  if (!nodes.length) {
    return (
      <div className="panel empty">
        <div className="empty-title">{t('nodes.empty')}</div>
        <div>{t('nodes.emptyHint')}</div>
      </div>
    )
  }

  /* ---------------------------------------------------------------- detail */
  if (detail) {
    const n = detail.node
    return (
      <>
        <div className="detail-head">
          <button className="back-link" onClick={() => setDetail(null)}>
            <ChevronLeft size={15} /> {t('nodes.backToNodes')}
          </button>

          <div className="detail-title-row">
            <h1 className="detail-title mono">{n.hostname}</h1>
            <StatePill state={n.state} live />
            <div style={{ marginInlineStart: 'auto', display: 'flex', gap: 'var(--space-3)', alignItems: 'center' }}>
              <span className="stat-note">
                {t('nodes.lastSeen')}: {relativeTime(n.last_seen, t, i18n.language)}
              </span>
              <button className="btn btn-sm" onClick={() => openAssistant({
                nodeId: n.id, title: n.hostname
              })}>
                <Sparkles size={13} /> {t('assistant.short')}
              </button>
            </div>
          </div>

          <div className="detail-facts">
            <span>IIS {n.iis_version || '—'}</span>
            <span>{n.os_version || '—'}</span>
            <span>{t('nodes.cluster')}: {n.cluster_slug || t('setup.none')}</span>
          </div>
        </div>

        {detail.hint_detail && (
          <div style={{ marginBlockEnd: 'var(--space-5)' }}>
            <CollectionHint hint={detail.hint_detail} />
          </div>
        )}

        {pool && <PoolPanel pool={pool} onClose={() => setPool(null)} />}

        <Tabs active={tab} onChange={setTab} tabs={[
          { id: 'overview', label: t('nav.overview') },
          { id: 'collection', label: t('coll.tab'),
            count: collectionVerdict(n.last_collection).tone === 'ok' ? undefined : 1 },
          { id: 'pools', label: t('nodes.appPools'), count: detail.pools.length },
          { id: 'sites', label: t('nodes.websites'), count: detail.sites.length },
          { id: 'timeline', label: t('timeline.title'), count: events.length },
          { id: 'drift', label: t('drift.title'), count: driftChanges(drift) },
          { id: 'impact', label: t('nodes.blastRadius'), count: detail.blast_radius.length }
        ]} />

        {tab === 'overview' && (
          <>
            <div className="grid grid-4" style={{ marginBlockEnd: 'var(--space-5)' }}>
              <Tile icon={Layers} tone="info" label={t('nodes.appPools')} value={n.pool_count} />
              <Tile icon={Globe} tone="info" label={t('nodes.websites')} value={n.site_count} />
              <Tile icon={GaugeIcon} tone={n.iis_version ? 'ok' : 'plain'}
                    label={t('nodes.iisVersion')} value={n.iis_version || '—'} />
              {/* Never-collected nodes report null, not 0: an unmeasured node
                  has no uptime figure rather than a terrible one. */}
              <Tile icon={CheckCircle2}
                    tone={health?.availability_percent == null ? 'plain'
                      : health.availability_percent >= 99 ? 'ok' : 'warn'}
                    label={t('nodes.uptime30')}
                    value={health?.availability_percent == null
                      ? '—' : `${health.availability_percent}%`} />
            </div>

            <div className="grid grid-2" style={{ marginBlockEnd: 'var(--space-5)' }}>
              <div className="panel">
                <div className="panel-head">
                  <span className="panel-title">{t('nodes.resourceUse')}</span>
                  <span className="stat-note">{t('common.lastHour')}</span>
                </div>
                <div className="panel-body">
                  <div className="meter-list">
                    <Meter icon={Cpu} label={t('overview.cpu')} value={health?.cpu_percent ?? null}
                           emptyLabel={t('overview.noReadings')} />
                    <Meter icon={MemoryStick} label={t('overview.memory')} value={health?.memory_percent ?? null}
                           emptyLabel={t('overview.noReadings')} />
                    <Meter icon={HardDrive} label={t('overview.disk')} value={health?.disk_percent ?? null}
                           emptyLabel={t('overview.noReadings')} />
                  </div>
                  {health?.metrics_available === false && (
                    <p className="stat-note" style={{ marginBlockStart: 'var(--space-4)' }}>
                      {t('overview.metricsOff')}
                    </p>
                  )}
                </div>
              </div>

              {/* Every line here is derived from a field this node actually
                  reported, so the panel cannot show a tick for something that
                  was never checked. */}
              <div className="panel">
                <div className="panel-head"><span className="panel-title">{t('nodes.iisHealth')}</span></div>
                <div className="panel-body">
                  <div className="check-list">
                    <Check ok={n.state !== 'unreachable'} label={t('nodes.checkReachable')}
                           good={t('setup.reachable')} bad={t('setup.notReachable')} />
                    <Check ok={n.site_count > 0} label={t('nodes.checkSites')}
                           good={`${n.site_count}`} bad={t('common.noData')} />
                    <Check ok={n.pool_count > 0} label={t('nodes.checkPools')}
                           good={`${n.pool_count}`} bad={t('common.noData')} />
                    {/* "Something went wrong" was the wrong label here - it is
                        the app's generic failure copy, and beside "No collection
                        errors" it read as the page itself having broken. The
                        actual message is printed underneath. */}
                    <Check ok={!n.last_error} label={t('nodes.checkErrors')}
                           good={t('common.state.healthy')} bad={t('nodes.checkErrorsBad')} />
                  </div>
                  {n.last_error && (
                    <p className="stat-note" style={{ marginBlockStart: 'var(--space-4)', color: 'var(--crit)' }}>
                      {n.last_error}
                    </p>
                  )}
                </div>
              </div>
            </div>

            <div className="panel">
              <div className="panel-head">
                <span className="panel-title">{t('nodes.recentActivity')}</span>
                <button className="btn btn-ghost btn-sm" onClick={() => setTab('timeline')}>
                  {t('common.viewAll')}
                </button>
              </div>
              <div className="panel-body">
                <Timeline events={events.slice(0, 6)} emptyText={t('nodes.noActivity')} />
              </div>
            </div>
          </>
        )}

        {tab === 'collection' && <CollectionPanel lc={n.last_collection} />}

        {tab === 'pools' && (
          <div className="panel">
            <table>
              <thead>
                <tr>
                  <th>{t('nodes.pools')}</th><th>{t('nodes.state')}</th>
                  <th>{t('nodes.runtime')}</th><th>{t('nodes.identity')}</th>
                  <th>{t('nodes.workers')}</th><th />
                </tr>
              </thead>
              <tbody>
                {detail.pools.length === 0 && (
                  <tr><td colSpan={6} style={{ color: 'var(--text-muted)' }}>{t('nodes.noPools')}</td></tr>
                )}
                {detail.pools.map((p) => (
                  <tr key={p.name} style={{ cursor: 'pointer' }}
                      onClick={() => openPool(n.id, p.name)}>
                    <td className="mono">{p.name}</td>
                    <td><StatePill state={p.state === 'Started' ? 'healthy' : 'critical'} /></td>
                    <td className="mono">{p.runtime_version || 'No Managed Code'}</td>
                    <td className="mono">{p.identity_type || '—'}</td>
                    <td className="num">{p.worker_pids.length}</td>
                    <td className="row-actions" onClick={(e) => e.stopPropagation()}>
                      {canAct && <Actions nodeId={n.id} host={n.hostname} kind="pool" name={p.name}
                                          started={p.state === 'Started'} onDone={refreshDetail} />}
                      <ChevronRight size={14} color="var(--text-faint)" />
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}

        {tab === 'sites' && (
          <div className="panel">
            <table>
              <thead>
                <tr>
                  <th>{t('nodes.sites')}</th><th>{t('nodes.state')}</th><th>{t('nodes.certExpiry')}</th><th />
                </tr>
              </thead>
              <tbody>
                {detail.sites.length === 0 && (
                  <tr><td colSpan={4} style={{ color: 'var(--text-muted)' }}>{t('nodes.noSites')}</td></tr>
                )}
                {detail.sites.map((s) => (
                  <tr key={s.name}>
                    <td className="mono">{s.name}</td>
                    <td><StatePill state={s.state === 'Started' ? 'healthy' : 'critical'} /></td>
                    <td style={{ color: 'var(--text-muted)' }}>
                      {s.cert_expiry ? relativeTime(s.cert_expiry, t, i18n.language) : '—'}
                    </td>
                    <td className="row-actions">
                      {canAct && <Actions nodeId={n.id} host={n.hostname} kind="site" name={s.name}
                                          started={s.state === 'Started'} onDone={refreshDetail} />}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}

        {tab === 'timeline' && (
          <div className="panel">
            <div className="panel-head">
              <span className="panel-title">{t('timeline.title')}</span>
              <span className="stat-note">{t('timeline.subtitle')}</span>
            </div>
            <div className="panel-body">
              <Timeline events={events} emptyText={t('timeline.empty')} />
            </div>
          </div>
        )}

        {tab === 'drift' && (
          <div className="panel">
            <div className="panel-head">
              <span className="panel-title">{t('drift.title')}</span>
              <span className="stat-note">{t('drift.subtitle')}</span>
            </div>
            <div className="panel-body">
              {drift.length === 0 ? (
                <div style={{ color: 'var(--text-muted)' }}>{t('drift.empty')}</div>
              ) : (
                <div className="drift-list">
                  {drift.map((rev) => (
                    <div key={rev.sha256} className={`drift-rev sev-${rev.severity}`}>
                      <div className="drift-head">
                        <span className={`dot dot-${rev.severity === 'critical' ? 'crit'
                          : rev.severity === 'warning' ? 'warn' : 'unknown'}`} />
                        <span className="drift-summary">{rev.summary}</span>
                        <span className="timeline-time" title={new Date(rev.captured_at).toLocaleString()}>
                          {relativeTime(rev.captured_at, t, i18n.language)}
                        </span>
                      </div>
                      {rev.parse_error && (
                        <div className="stat-note" style={{ color: 'var(--crit)' }}>{rev.parse_error}</div>
                      )}
                      {rev.changes.length > 0 && (
                        <table className="drift-table">
                          <thead>
                            <tr>
                              <th>{t('drift.setting')}</th>
                              <th>{t('drift.before')}</th>
                              <th>{t('drift.after')}</th>
                            </tr>
                          </thead>
                          <tbody>
                            {rev.changes.map((c) => (
                              <tr key={c.path}>
                                <td>
                                  <div>{c.label || c.setting}</div>
                                  {c.entity && <div className="stat-note mono">{c.entity}</div>}
                                </td>
                                <td className="mono drift-before">{c.before ?? '—'}</td>
                                <td className="mono drift-after">{c.after ?? '—'}</td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      )}
                      {/* Windows records who changed a file only when object
                          access auditing is enabled on it, which it usually is
                          not. Saying so is better than an empty column that
                          looks like a bug - but only where a change was
                          actually made; on the baseline row nobody changed
                          anything and the note would be nonsense. */}
                      {rev.changes.length > 0 && (
                        <div className="stat-note">{t('drift.whoNote')}</div>
                      )}
                    </div>
                  ))}
                </div>
              )}
            </div>
          </div>
        )}

        {tab === 'impact' && (
          <div className="panel">
            <div className="panel-body">
              {detail.blast_radius.length === 0 ? (
                <div style={{ color: 'var(--text-muted)' }}>{t('common.noData')}</div>
              ) : (
                <div className="activity">
                  {detail.blast_radius.map((b, i) => (
                    <div key={i} className="activity-item">
                      <span className="pill pill-unknown">{b.kind}</span>
                      <span className="activity-text mono">{b.name}</span>
                      <StatePill state={b.state} />
                    </div>
                  ))}
                </div>
              )}
            </div>
          </div>
        )}
      </>
    )
  }

  /* ------------------------------------------------------------------ list */
  return (
    <>
      <div className="page-head">
        <div>
          <h1>{t('nodes.title')}</h1>
          <div className="page-sub">{t('nodes.subtitle')}</div>
        </div>
      </div>

      <div className="panel">
        <table>
          <thead>
            <tr>
              <th>{t('nodes.host')}</th>
              <th>{t('nodes.state')}</th>
              <th>{t('nodes.cluster')}</th>
              <th>{t('nodes.iis')}</th>
              <th>{t('nodes.sites')}</th>
              <th>{t('nodes.pools')}</th>
              <th>{t('nodes.collection')}</th>
              <th>{t('nodes.lastSeen')}</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {nodes.map((n) => (
              <tr key={n.id} onClick={() => open(n)} style={{ cursor: 'pointer' }}>
                <td>
                  <div className="mono" style={{ color: 'var(--text-primary)' }}>{n.hostname}</div>
                  {n.display_name && <div className="stat-note">{n.display_name}</div>}
                  {n.last_error && (
                    <div className="stat-note" style={{ color: 'var(--crit)' }}>{n.last_error}</div>
                  )}
                </td>
                <td><StatePill state={n.state} live /></td>
                <td className="mono">{n.cluster_slug || '—'}</td>
                <td className="mono">{n.iis_version || '—'}</td>
                <td className="num">{n.site_count}</td>
                <td className="num">{n.pool_count}</td>
                <td><CollectionBadge lc={n.last_collection} /></td>
                <td style={{ color: 'var(--text-muted)' }}>
                  {relativeTime(n.last_seen, t, i18n.language)}
                </td>
                <td><ChevronRight size={15} color="var(--text-faint)" /></td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </>
  )
}

function Check({ ok, label, good, bad }: { ok: boolean; label: string; good: string; bad: string }) {
  return (
    <div className="check">
      {ok ? <CheckCircle2 size={16} color="var(--ok)" /> : <XCircle size={16} color="var(--crit)" />}
      <span className="check-label">{label}</span>
      <span className={`pill pill-${ok ? 'ok' : 'crit'}`}>{ok ? good : bad}</span>
    </div>
  )
}

function driftChanges(revisions: ConfigChange[]): number {
  return revisions.reduce((n, r) => n + r.changes.length, 0)
}

/**
 * One application pool, in one place.
 *
 * Everything here was already being collected and stored - the configuration
 * with the pool, the sites that name it, the recycles on the timeline, the
 * counters in InfluxDB. The only thing that was missing was somewhere to see
 * them together, which is what turned a five-minute question into four screens.
 */
function PoolPanel({ pool, onClose }: { pool: PoolDeepDive; onClose: () => void }) {
  const { t, i18n } = useTranslation()
  const config = pool.config as Record<string, unknown>

  const facts: Array<[string, React.ReactNode]> = [
    [t('nodes.runtime'), pool.runtime_version || t('common.noData')],
    [t('pool.pipeline'), pool.pipeline_mode || '—'],
    [t('nodes.identity'), pool.identity_type || '—'],
    [t('pool.bitness'), pool.enable32bit ? '32-bit' : '64-bit'],
    [t('pool.idleTimeout'), minutes(config.idle_timeout_min, t)],
    [t('pool.recycleEvery'), minutes(config.recycle_minutes, t)],
    [t('pool.queueLength'), String(config.queue_length ?? '—')],
    [t('pool.rapidFail'), config.rapid_fail === false
      ? <span className="pill pill-crit">{t('pool.disabled')}</span>
      : <span className="pill pill-ok">{t('pool.enabled')}</span>],
    [t('nodes.workers'), pool.worker_pids.length
      ? <span className="mono">{pool.worker_pids.join(', ')}</span>
      : <span className="pill pill-warn">{t('pool.noWorkers')}</span>]
  ]

  return (
    <div className="panel pool-panel">
      <div className="panel-head">
        <Layers size={16} color="var(--info)" />
        <span className="panel-title mono">{pool.name}</span>
        <StatePill state={pool.state === 'Started' ? 'healthy' : 'critical'} />
        <button className="btn btn-sm" onClick={() => openAssistant({
          title: pool.name,
          ask: t('pool.askWhy', { pool: pool.name, host: pool.hostname })
        })}>
          <Sparkles size={13} /> {t('pool.investigate')}
        </button>
        <button className="btn btn-ghost btn-sm" onClick={onClose}>{t('common.close')}</button>
      </div>

      <div className="panel-body">
        <div className="pool-grid">
          {facts.map(([label, value]) => (
            <div className="meta-item" key={label}>
              <span className="meta-label">{label}</span>
              <span className="meta-value">{value}</span>
            </div>
          ))}
        </div>

        <div className="grid grid-2" style={{ marginBlockStart: 'var(--space-5)' }}>
          <div>
            <div className="eyebrow" style={{ marginBlockEnd: 'var(--space-3)' }}>
              <RefreshCcw size={12} /> {t('pool.recycles')}
            </div>
            {Object.keys(pool.recycle_summary).length > 0 && (
              <div className="pool-reasons">
                {Object.entries(pool.recycle_summary).map(([reason, count]) => (
                  <span key={reason} className={`pill pill-${reasonTone(reason)}`}>
                    {t(`timeline.reason.${reason}`, reason)} · {count}
                  </span>
                ))}
              </div>
            )}
            <Timeline events={pool.recycles.slice(0, 8)} emptyText={t('pool.noRecycles')} />
          </div>

          <div>
            <div className="eyebrow" style={{ marginBlockEnd: 'var(--space-3)' }}>
              <Globe size={12} /> {t('pool.sites')}
            </div>
            {pool.sites.length === 0 ? (
              <div style={{ color: 'var(--text-muted)' }}>{t('pool.noSites')}</div>
            ) : (
              <div className="activity">
                {pool.sites.map((s) => (
                  <div key={s.name} className="activity-item">
                    <StatePill state={s.state === 'Started' ? 'healthy' : 'critical'} />
                    <span className="activity-text">
                      <div className="mono">{s.name}</div>
                      {s.cert_expiry && (
                        <div className="stat-note">
                          {t('nodes.certExpiry')} {relativeTime(s.cert_expiry, t, i18n.language)}
                        </div>
                      )}
                    </span>
                  </div>
                ))}
              </div>
            )}

            {pool.metrics.length > 0 && (
              <div style={{ marginBlockStart: 'var(--space-5)' }}>
                <div className="eyebrow" style={{ marginBlockEnd: 'var(--space-2)' }}>
                  <FileCode2 size={12} /> {t('pool.metrics')}
                </div>
                <div className="pool-reasons">
                  {pool.metrics.map((m) => (
                    <span key={m.metric} className="pill pill-unknown">
                      {t(`metrics.${m.metric}`, m.metric)} · {m.points.length}
                    </span>
                  ))}
                </div>
              </div>
            )}
          </div>
        </div>
      </div>
    </div>
  )
}

function minutes(value: unknown, t: (k: string, o?: Record<string, unknown>) => string): string {
  const n = Number(value)
  if (!Number.isFinite(n) || n <= 0) return t('pool.never')
  return t('common.minutes', { count: n })
}

function reasonTone(reason: string): string {
  if (['crash', 'rapid_fail'].includes(reason)) return 'crit'
  if (['memory', 'config'].includes(reason)) return 'warn'
  return 'unknown'
}


/** Start / stop / recycle one pool or site. Every click is confirmed, run over
 *  the node's WinRM account and written to the audit log by the API. */
function Actions({ nodeId, host, kind, name, started, onDone }: {
  nodeId: string; host: string; kind: 'pool' | 'site'; name: string; started: boolean; onDone: () => void
}) {
  const { t } = useTranslation()
  const [busy, setBusy] = useState(false)
  const run = async (action: NodeAction) => {
    if (!window.confirm(t(`act.confirm_${action}`, { name, host }))) return
    setBusy(true)
    try {
      const r = await api.nodeAction(nodeId, action, name)
      if (r.state) window.alert(t('act.done', { name, state: r.state }))
      onDone()
    } catch (e) {
      window.alert((e as Error).message)
    } finally {
      setBusy(false)
    }
  }
  const btn = (action: NodeAction, Icon: typeof Play, label: string) => (
    <button key={action} className="btn btn-ghost btn-sm" disabled={busy} title={label} aria-label={label}
            onClick={() => run(action)}>
      <Icon size={13} />
    </button>
  )
  return (
    <span className="inline-row" style={{ display: 'inline-flex' }}>
      {kind === 'pool' && started && btn('recycle_pool', RotateCw, t('act.recycle'))}
      {started
        ? btn(kind === 'pool' ? 'stop_pool' : 'stop_site', Square, t('act.stop'))
        : btn(kind === 'pool' ? 'start_pool' : 'start_site', Play, t('act.start'))}
    </span>
  )
}
