import { useEffect, useState } from 'react'
import { useTranslation } from 'react-i18next'
import {
  Database, Activity, Brain, LayoutDashboard, Mail, Webhook, Server,
  RefreshCw, CircleCheck, CircleX, CircleMinus, Clock, Radio, AlertTriangle
} from 'lucide-react'
import {
  api, type SystemHealth as Report, type ServiceHealth, type Collector,
  type CollectionRun, type NodeReachability
} from '../lib/api'
import { Tile } from '../components/Tile'
import { ProblemsPanel } from '../components/ProblemsPanel'
import { LogViewer } from '../components/LogViewer'
import { relativeTime } from '../lib/format'
import { useClusterScope } from '../lib/clusterScope'

/**
 * System health: the monitor watching itself.
 *
 * The product could always say whether a web server was healthy and never
 * whether the thing watching it was. That asymmetry is how an air-gapped
 * install goes quiet for a day without anybody noticing: InfluxDB fills its
 * disk, writes start failing, and every screen keeps showing the last value it
 * had. Nothing on any other page would look wrong.
 *
 * Three questions, in the order somebody asks them when a screen looks stale:
 * are my dependencies up, is the collector actually running and what is it
 * bringing back, and can this process reach the estate at all.
 */
const SERVICE_ICONS: Record<string, typeof Database> = {
  postgres: Database, influxdb: Activity, llm: Brain,
  grafana: LayoutDashboard, smtp: Mail, webhook: Webhook
}

export function SystemHealth() {
  const { t, i18n } = useTranslation()
  // Every figure on this page answers for the cluster in scope.
  const { param } = useClusterScope()
  const [report, setReport] = useState<Report | null>(null)
  const [loading, setLoading] = useState(false)

  async function load() {
    setLoading(true)
    try { setReport(await api.systemHealth(true, param)) } catch { /* keep the last good view */ }
    finally { setLoading(false) }
  }

  useEffect(() => {
    load()
    const id = setInterval(load, 30000)
    return () => clearInterval(id)
  }, [param])

  if (!report) return <div className="empty">{t('common.loading')}</div>

  const services = report.services
  const enabled = services.filter((s) => s.enabled)
  const down = enabled.filter((s) => s.reachable === false)
  const nodesUp = report.nodes.filter((n) => n.reachable === true).length
  const nodesDown = report.nodes.filter((n) => n.reachable === false).length
  const last = report.collection.last_run

  return (
    <>
      <div className="page-head">
        <div>
          <h1>{t('sys.title')}</h1>
          <div className="page-sub">{t('sys.subtitle')}</div>
        </div>
        <div className="page-actions">
          <span className="stat-note">
            {t('sys.checkedAt', { when: relativeTime(report.generated_at, t, i18n.language) })}
          </span>
          <button className="btn btn-sm" onClick={load} disabled={loading}>
            <RefreshCw size={14} className={loading ? 'spin' : undefined} />
            {t('sys.recheck')}
          </button>
        </div>
      </div>

      <div className="grid grid-4" style={{ marginBlockEnd: 'var(--space-5)' }}>
        <Tile icon={Database} tone={down.length ? 'crit' : 'ok'} label={t('sys.dependencies')}
              value={`${enabled.length - down.length}/${enabled.length}`} />
        {/* collector_alive comes from the lock the collector process holds;
            `running` only says a cycle was ever recorded. */}
        <Tile icon={Radio}
              tone={report.collector_alive === false ? 'crit' : report.collection.running ? 'ok' : 'warn'}
              label={t('sys.collectorLabel')}
              value={report.collector_alive === false ? t('sys.collectorStopped')
                : report.collection.running ? t('sys.collectorRunning') : t('sys.collectorIdle')} />
        <Tile icon={Clock} tone={cycleTone(last)} label={t('sys.lastCycle')}
              value={last ? relativeTime(last.started_at, t, i18n.language) : '—'} />
        <Tile icon={Server} tone={nodesDown ? 'crit' : 'ok'} label={t('sys.estateReachable')}
              value={`${nodesUp}/${report.nodes.length}`} />
      </div>

      <ProblemsPanel problems={report.problems} />

      {/* ------------------------------------------------------- services --- */}
      <div className="panel" style={{ marginBlockEnd: 'var(--space-5)' }}>
        <div className="panel-head">
          <span className="panel-title">{t('sys.services')}</span>
          <span className="stat-note">{t('sys.servicesHint')}</span>
        </div>
        <div className="panel-body svc-grid">
          {services.map((s) => <ServiceCard key={s.key} service={s} />)}
        </div>
      </div>

      {/* ----------------------------------------------------- collection --- */}
      <div className="panel" style={{ marginBlockEnd: 'var(--space-5)' }}>
        <div className="panel-head">
          <span className="panel-title">{t('sys.collection')}</span>
          <span className="stat-note">
            {t('sys.cadence', {
              metrics: report.collection.metrics_interval_seconds,
              inventory: Math.round(report.collection.inventory_interval_seconds / 60)
            })}
          </span>
        </div>
        <div className="panel-body">
          {report.collection.note ? (
            <div className="notice notice-warn">
              <AlertTriangle size={15} />
              <div><p>{report.collection.note}</p></div>
            </div>
          ) : (
            <>
              <CycleStrip runs={report.collection.recent} />
              <div className="cycle-facts">
                <Fact label={t('sys.cycle')} value={last ? `#${last.cycle}` : '—'} />
                <Fact label={t('sys.duration')}
                      value={last ? `${last.duration_seconds.toFixed(1)}s` : '—'} />
                <Fact label={t('sys.nodesPolled')}
                      value={last ? `${last.reachable}/${last.nodes}` : '—'} />
                <Fact label={t('sys.metricPoints')}
                      value={last ? last.metric_points.toLocaleString() : '—'} />
                <Fact label={t('sys.parallel')} value={String(report.collection.max_parallel_nodes)} />
                <Fact label={t('sys.budget')}
                      value={`${report.collection.node_cycle_budget_seconds}s`} />
                <Fact label={t('sys.retention')} value={t('sys.retentionDays', { count: report.retention_days })} />
              </div>
              {last?.error && (
                <div className="notice notice-crit">
                  <AlertTriangle size={15} />
                  <div>
                    <strong>{t('sys.cycleFailed')}</strong>
                    <p className="mono">{last.error}</p>
                  </div>
                </div>
              )}
              <div className="collector-grid">
                {report.collection.collectors.map((c) => (
                  <CollectorCard key={c.key} collector={c} />
                ))}
              </div>
            </>
          )}
        </div>
      </div>

      {/* --------------------------------------------------------- estate --- */}
      <div className="panel">
        <div className="panel-head">
          <span className="panel-title">{t('sys.estate')}</span>
          <span className="stat-note">{t('sys.estateHint')}</span>
        </div>
        <div className="panel-body">
          {report.nodes.length === 0 ? (
            <div className="empty">{t('sys.noNodes')}</div>
          ) : (
            <table className="table">
              <thead>
                <tr>
                  <th>{t('sys.host')}</th>
                  <th>{t('sys.address')}</th>
                  <th>{t('sys.transport')}</th>
                  <th>{t('sys.reachability')}</th>
                  <th className="num">{t('sys.rtt')}</th>
                  <th>{t('sys.lastCollected')}</th>
                  <th>{t('sys.lastError')}</th>
                </tr>
              </thead>
              <tbody>
                {report.nodes.map((n) => <NodeRow key={n.id} node={n} />)}
              </tbody>
            </table>
          )}
        </div>
      </div>

      <LogViewer />
    </>
  )
}

/* ------------------------------------------------------------- services --- */
function ServiceCard({ service }: { service: ServiceHealth }) {
  const { t } = useTranslation()
  const Icon = SERVICE_ICONS[service.key] || Server
  const state = !service.enabled ? 'off' : service.reachable === true ? 'up'
    : service.reachable === false ? 'down' : 'unknown'

  return (
    <div className={`svc-card state-${state}`}>
      <div className="svc-head">
        <span className="svc-icon"><Icon size={16} strokeWidth={1.75} /></span>
        <span className="svc-name">{service.label}</span>
        <StateDot state={state} />
      </div>

      <div className="svc-endpoint mono" title={service.endpoint || ''}>
        {service.endpoint || t('sys.notConfigured')}
      </div>

      <dl className="svc-facts">
        {service.address && (
          <><dt>{t('sys.address')}</dt><dd className="mono">{service.address}</dd></>
        )}
        {service.version && (
          <><dt>{t('sys.version')}</dt><dd>{service.version}</dd></>
        )}
        {service.latency_ms != null && (
          <><dt>{t('sys.rtt')}</dt><dd>{service.latency_ms.toFixed(1)} ms</dd></>
        )}
        {Object.entries(service.detail || {})
          .filter(([, v]) => v !== null && v !== undefined && v !== '')
          .map(([k, v]) => (
            <span key={k} style={{ display: 'contents' }}>
              <dt>{t(`sys.field.${k}`, { defaultValue: k.replace(/_/g, ' ') })}</dt>
              <dd className={k === 'model' || k === 'database' ? 'mono' : undefined}>
                {String(v)}
              </dd>
            </span>
          ))}
      </dl>

      {service.error && <div className="svc-error mono">{service.error}</div>}
      {!service.enabled && <div className="svc-off">{t('sys.disabled')}</div>}
    </div>
  )
}

function StateDot({ state }: { state: string }) {
  const { t } = useTranslation()
  const Icon = state === 'up' ? CircleCheck : state === 'down' ? CircleX : CircleMinus
  return (
    <span className={`svc-state tone-${state}`} title={t(`sys.state.${state}`)}>
      <Icon size={14} /> {t(`sys.state.${state}`)}
    </span>
  )
}

/* ----------------------------------------------------------- collection --- */
/**
 * One block per recent cycle, newest on the right. Deliberately not a chart:
 * the question is "is it still ticking, and did any of them fail", which is a
 * pattern the eye reads instantly from a row of blocks and has to decode from
 * an axis.
 */
function CycleStrip({ runs }: { runs: CollectionRun[] }) {
  const { t, i18n } = useTranslation()
  const ordered = [...runs].reverse()
  return (
    <div className="cycle-strip" role="img" aria-label={t('sys.cycleStrip')}>
      {ordered.map((r) => (
        <span key={r.cycle}
              className={`cycle-block${r.error ? ' failed' : ''}${r.heavy ? ' heavy' : ''}`}
              title={[
                `#${r.cycle}`,
                relativeTime(r.started_at, t, i18n.language),
                `${r.duration_seconds.toFixed(1)}s`,
                r.heavy ? t('sys.tick.inventory') : t('sys.tick.metrics'),
                r.error || ''
              ].filter(Boolean).join(' · ')} />
      ))}
      <span className="cycle-legend">
        <span className="cycle-block heavy" /> {t('sys.tick.inventory')}
        <span className="cycle-block" /> {t('sys.tick.metrics')}
      </span>
    </div>
  )
}

function Fact({ label, value }: { label: string; value: string }) {
  return (
    <span className="app-figure">
      <span className="app-figure-value">{value}</span>
      <span className="app-figure-label">{label}</span>
    </span>
  )
}

function CollectorCard({ collector }: { collector: Collector }) {
  const { t, i18n } = useTranslation()
  const every = collector.tick === 'inventory'
    ? t('sys.everyMinutes', { count: Math.round(collector.interval_seconds / 60) })
    : t('sys.everySeconds', { count: collector.interval_seconds })
  return (
    <div className={`collector-card tick-${collector.tick}`}>
      <div className="collector-head">
        <span className="collector-name">{t(`sys.collector.${collector.key}`, {
          defaultValue: collector.label
        })}</span>
        <span className={`collector-tick tick-${collector.tick}`}>{every}</span>
      </div>
      <p className="collector-describes">{collector.describes}</p>
      <div className="collector-foot">
        <span className="collector-count">
          {collector.last_count != null
            ? t('sys.lastCount', { count: collector.last_count })
            : t('sys.neverCollected')}
        </span>
        {collector.last_collected_at && (
          <span className="dim">{relativeTime(collector.last_collected_at, t, i18n.language)}</span>
        )}
      </div>
    </div>
  )
}

/* --------------------------------------------------------------- estate --- */
function NodeRow({ node }: { node: NodeReachability }) {
  const { t, i18n } = useTranslation()
  const state = node.reachable === true ? 'up' : node.reachable === false ? 'down' : 'unknown'
  const reason = probeReason(node, t)
  return (
    <tr className={node.enabled ? undefined : 'dim'}>
      <td>
        <span className="node-host">{node.hostname}</span>
        {node.cluster && <span className="node-cluster">{node.cluster}</span>}
      </td>
      <td className="mono">
        {node.address || <span className="dim">{node.dns_error ? t('sys.noDns') : '—'}</span>}
      </td>
      <td className="mono">{node.transport}</td>
      <td>
        <StateDot state={state} />
        {/* The raw errno is kept as a tooltip rather than printed four times
            down the column. What an administrator needs on the page is which
            of the three things failed - the name, the route, or the service -
            and that is a sentence, not [Errno -2]. */}
        {reason && <div className="probe-reason" title={node.dns_error || node.probe_error || ''}>
          {reason}
        </div>}
      </td>
      <td className="num">{formatRtt(node.latency_ms)}</td>
      <td className="dim">
        {node.last_seen ? relativeTime(node.last_seen, t, i18n.language) : t('sys.never')}
      </td>
      <td className="mono" style={{ maxInlineSize: '280px' }}>
        {node.last_error
          ? <span style={{ color: 'var(--crit)' }}>{node.last_error}</span>
          : <span className="dim">—</span>}
      </td>
    </tr>
  )
}

/* -------------------------------------------------------------- helpers --- */
/** Which of the three things failed: the name, the route, or the service.
 *  That distinction decides who gets called, so it is worth saying in words
 *  rather than passing through an errno. */
function probeReason(node: NodeReachability, t: (k: string, o?: any) => string): string | null {
  if (node.dns_error) return t('sys.err.dns')
  const raw = (node.probe_error || '').toLowerCase()
  if (!raw) return null
  if (raw.includes('timed out')) return t('sys.err.timeout', { port: node.port })
  if (raw.includes('refused')) return t('sys.err.refused', { port: node.port })
  if (raw.includes('unreachable') || raw.includes('no route')) return t('sys.err.route')
  return node.probe_error
}

/** Sub-millisecond round trips are real on a local socket, and rounding them
 *  to "0 ms" reads as "not measured". */
function formatRtt(ms: number | null): string {
  if (ms == null) return '—'
  if (ms < 1) return '<1 ms'
  return `${ms.toFixed(0)} ms`
}

/** A cycle that has not run in ten minutes is a stopped collector, whatever
 *  the last one said - the fast tick is twenty seconds. */
function cycleTone(run: CollectionRun | null): 'ok' | 'warn' | 'crit' {
  if (!run) return 'warn'
  if (run.error) return 'crit'
  const age = Date.now() - new Date(run.started_at).getTime()
  if (age > 10 * 60 * 1000) return 'crit'
  if (age > 2 * 60 * 1000) return 'warn'
  return 'ok'
}
