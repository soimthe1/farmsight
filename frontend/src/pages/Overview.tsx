import { useEffect, useMemo, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { useClusterScope } from '../lib/clusterScope'
import {
  Bar, BarChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis
} from 'recharts'
import {
  RefreshCw, TrendingUp, Server, AlertTriangle, ShieldCheck, Sparkles, ArrowRight
} from 'lucide-react'
import {
  api, type FleetHealth, type IncidentTrend, type Overview as OverviewData
} from '../lib/api'
import { relativeTime, pickLocalised } from '../lib/format'
import { Tile } from '../components/Tile'
import { Gauge } from '../components/Gauge'
import { TimeRange } from '../components/TimeRange'
import { openAssistant } from '../lib/assistantBus'



export function Overview() {
  const { t, i18n } = useTranslation()
  // Every figure on this page answers for the cluster in scope.
  const { param, scope, setScope } = useClusterScope()
  const [data, setData] = useState<OverviewData | null>(null)
  const [health, setHealth] = useState<FleetHealth | null>(null)
  const [trend, setTrend] = useState<IncidentTrend | null>(null)
  const [busy, setBusy] = useState(false)
  const [hours, setHours] = useState(24)

  async function load(window = hours) {
    const [o, h, tr] = await Promise.all([
      api.overview(param).catch(() => null),
      api.fleetHealth(param).catch(() => null),
      api.incidentTrend(window, param).catch(() => null)
    ])
    setData(o); setHealth(h); setTrend(tr)
  }

  useEffect(() => {
    load()
    const id = setInterval(() => load(), 20000)
    return () => clearInterval(id)
  }, [hours, param])

  async function collectNow() {
    setBusy(true)
    await api.collectNow().catch(() => undefined)
    await load()
    setBusy(false)
  }

  // Hour labels are built once per trend, not per render: the chart re-renders
  // on every poll and formatting 24 timestamps each time is work for nothing.
  const chartData = useMemo(() => (trend?.points || []).map((p) => ({
    label: new Date(p.hour).toLocaleTimeString(i18n.language, {
      hour: '2-digit', minute: '2-digit', hour12: false
    }),
    opened: p.opened,
    resolved: p.resolved
  })), [trend, i18n.language])

  if (!data) return <div className="empty">{t('common.loading')}</div>

  const healthy = data.nodes_by_state.healthy || 0
  const unreachable = data.nodes_by_state.unreachable || 0
  const trendHasData = (trend?.points || []).some((p) => p.opened > 0 || p.resolved > 0)

  const insight = data.critical_incidents > 0
    ? t('overview.someCritical', { count: data.critical_incidents })
    : data.open_incidents > 0
      ? t('overview.someOpen', { count: data.open_incidents })
      : t('overview.allHealthy')

  return (
    <>
      <div className="page-head">
        <div>
          <h1>{t('overview.title')}</h1>
          <div className="page-sub">{t('overview.subtitle')}</div>
        </div>
        <div style={{ display: 'flex', gap: 'var(--space-3)', alignItems: 'center' }}>
        <TimeRange hours={hours} onChange={setHours} options={[6, 24, 72, 168]} />
        <button className="btn btn-primary" onClick={collectNow} disabled={busy}>
          {busy ? <span className="spinner" /> : <RefreshCw size={14} />}
          {busy ? t('common.collecting') : t('common.collectNow')}
        </button>
        </div>
      </div>

      {/* One row per cluster, ALWAYS across the whole estate even when a scope
          is set. This is the strip somebody reads to decide which farm to open
          next, so narrowing it to the farm they are already in would remove
          the only thing it is for. Sorted worst first for the same reason the
          Clusters page is. */}
      {data.by_cluster.length > 1 && (
        <div className="cluster-strip">
          {[...data.by_cluster]
            .sort((a, b) => clusterRank(a) - clusterRank(b) || a.name.localeCompare(b.name))
            .map((c) => (
              <button key={c.slug ?? 'unassigned'}
                      className={`cluster-chip tone-${clusterTone(c)}${
                        scope === (c.slug ?? '') && scope ? ' active' : ''}`}
                      disabled={!c.slug}
                      onClick={() => c.slug && setScope(scope === c.slug ? '' : c.slug)}
                      title={c.slug ? t('scope.jump', { name: c.name }) : t('scope.unassigned')}>
                <span className="cluster-chip-name">{c.name}</span>
                <span className="cluster-chip-nodes">{c.healthy}/{c.nodes}</span>
                {c.open_incidents > 0 && (
                  <span className="cluster-chip-badge">{c.open_incidents}</span>
                )}
              </button>
            ))}
        </div>
      )}

      {/* ------------------------------------------------------------ tiles */}
      <div className="grid grid-4" style={{ marginBlockEnd: 'var(--space-5)' }}>
        <Tile to="/nodes" icon={Server} tone="ok"
              label={t('overview.nodesMonitored')} value={data.nodes}
              foot={`${healthy} ${t('overview.healthy')}${
                unreachable > 0 ? ` · ${unreachable} ${t('overview.unreachable')}` : ''}`} />

        <Tile to="/incidents?status=open" icon={AlertTriangle}
              tone={data.open_incidents > 0 ? 'warn' : 'ok'}
              label={t('overview.openIncidents')} value={data.open_incidents} />

        <Tile to="/incidents?status=open&severity=critical" icon={ShieldCheck}
              tone={data.critical_incidents > 0 ? 'crit' : 'ok'}
              label={t('overview.criticalNow')} value={data.critical_incidents} />

        <Tile to="#predicted" icon={Sparkles} tone="ai"
              label={t('overview.predicted')} value={data.predicted_issues.length}
              foot={t('overview.agentless')} />
      </div>

      {/* ----------------------------------------------------- incident trend */}
      <div className="panel" style={{ marginBlockEnd: 'var(--space-5)' }}>
        <div className="panel-body">
          <div className="chart-head">
            <span className="chart-title">{t('overview.incidentTrend', { count: hours })}</span>
            <div className="chart-legend">
              <span><i className="legend-dot" style={{ background: 'var(--crit)' }} />{t('overview.opened')}</span>
              <span><i className="legend-dot" style={{ background: 'var(--ok)' }} />{t('overview.resolvedLabel')}</span>
            </div>
          </div>

          <div className="trend-layout">
            <div className="trend-chart">
              {trendHasData ? (
                <ResponsiveContainer width="100%" height={210}>
                  <BarChart data={chartData} margin={{ top: 4, right: 4, bottom: 0, left: -18 }}>
                    <CartesianGrid stroke="var(--chart-grid)" vertical={false} />
                    <XAxis dataKey="label" stroke="var(--chart-axis)" fontSize={11}
                           tickLine={false} axisLine={false}
                           interval={Math.max(0, Math.floor(chartData.length / 8))} />
                    <YAxis stroke="var(--chart-axis)" fontSize={11}
                           tickLine={false} axisLine={false} allowDecimals={false} />
                    <Tooltip cursor={{ fill: 'var(--bg-hover)' }}
                             contentStyle={{
                               background: 'var(--bg-panel)',
                               border: '1px solid var(--border)',
                               borderRadius: 6,
                               color: 'var(--text-primary)',
                               fontSize: 12
                             }} />
                    {/* Stacked, not side by side: the height of a column is the
                        hour's total activity, and the split says what kind. */}
                    <Bar dataKey="opened" stackId="a" fill="var(--crit)" radius={[0, 0, 0, 0]}
                         name={t('overview.opened')} />
                    <Bar dataKey="resolved" stackId="a" fill="var(--ok)" radius={[2, 2, 0, 0]}
                         name={t('overview.resolvedLabel')} />
                  </BarChart>
                </ResponsiveContainer>
              ) : (
                <div className="chart-empty">{t('overview.noTrend')}</div>
              )}
            </div>

            <div className="chart-readout">
              <span className="readout-value">{trend?.total ?? 0}</span>
              <span className="readout-label">{t('overview.totalIncidents')}</span>
              <div className="trend-split">
                <span><b style={{ color: 'var(--crit)' }}>{trend?.open ?? 0}</b> {t('overview.openLabel')}</span>
                {/* Auto-closed and person-closed are split because they are
                    not the same thing, and a single "resolved" number reads as
                    work somebody did. On a healthy estate almost all of these
                    are the collector closing a condition that stopped firing. */}
                <span><b style={{ color: 'var(--ok)' }}>{trend?.resolved ?? 0}</b> {t('overview.resolvedLabel')}</span>
                {(trend?.resolved ?? 0) > 0 && (
                  <span className="stat-note">
                    {t('overview.resolvedSplit', {
                      auto: (trend!.resolved - (trend!.resolved_by_person ?? 0)),
                      person: trend!.resolved_by_person ?? 0
                    })}
                  </span>
                )}
              </div>
            </div>
          </div>
        </div>
      </div>

      {/* ------------------------------------------------ health + AI insight */}
      <div className="grid overview-health" style={{ marginBlockEnd: 'var(--space-5)' }}>
        <div className="panel">
          <div className="panel-head">
            <span className="panel-title">{t('overview.systemHealth')}</span>
            <span className="stat-note">
              {health?.metrics_available === false
                ? t('overview.metricsOff')
                : t('common.lastHour')}
            </span>
          </div>
          <div className="panel-body">
            <div className="gauge-row">
              <Gauge value={health?.availability_percent ?? null}
                     label={t('overview.availability')}
                     tone={(health?.availability_percent ?? 100) >= 99 ? 'ok' : 'warn'}
                     emptyTitle={t('overview.noReadings')} />
              <Gauge value={health?.cpu_percent ?? null} label={t('overview.cpu')}
                     tone={toneFor(health?.cpu_percent)} emptyTitle={emptyWhy(health, t)} />
              <Gauge value={health?.memory_percent ?? null} label={t('overview.memory')}
                     tone={toneFor(health?.memory_percent)} emptyTitle={emptyWhy(health, t)} />
              <Gauge value={health?.disk_percent ?? null} label={t('overview.disk')}
                     tone={toneFor(health?.disk_percent)} emptyTitle={emptyWhy(health, t)} />
            </div>
          </div>
        </div>

        {/* Violet-edged, because this sentence is written from the counts
            rather than measured - the same rule the narratives follow. */}
        <div className="ai-card">
          <div className="ai-card-head">
            <span className="ai-mark"><Sparkles size={15} /></span>
            {t('overview.aiInsight')}
          </div>
          <div className="ai-card-body">{insight}</div>
          <button className="btn btn-sm" onClick={() => openAssistant()}
                  style={{ alignSelf: 'flex-start' }}>
            {t('common.viewDetails')} <ArrowRight size={13} />
          </button>
        </div>
      </div>

      {/* --------------------------------------------------------- forecasts */}
      <div className="panel">
        <div className="panel-head" id="predicted">
          <div style={{ display: 'flex', alignItems: 'center', gap: 'var(--space-3)' }}>
            <TrendingUp size={16} color="var(--ai)" />
            <span className="panel-title">{t('overview.predictedTitle')}</span>
          </div>
        </div>
        <div className="panel-body">
          {data.predicted_issues.length === 0 ? (
            <div style={{ color: 'var(--text-muted)' }}>{t('overview.predictedEmpty')}</div>
          ) : (
            <div style={{ display: 'flex', flexDirection: 'column', gap: 'var(--space-3)' }}>
              {data.predicted_issues.map((p) => (
                <div key={p.id} className="activity-item">
                  <div style={{ flex: 1 }}>
                    <div style={{ color: 'var(--text-primary)' }}>
                      {pickLocalised(p as never, 'title', i18n.language)}
                    </div>
                    {p.confidence != null && (
                      <div className="stat-note">
                        {Math.round(p.confidence * 100)}% {t('overview.confidence')}
                      </div>
                    )}
                  </div>
                  <span className="forecast-badge">
                    {t('overview.breachIn', {
                      time: relativeTime(p.predicted_breach_at, t, i18n.language)
                        .replace(/^in /, '').replace(/^خلال /, '')
                    })}
                  </span>
                </div>
              ))}
            </div>
          )}
          <p className="stat-note" style={{ marginBlockStart: 'var(--space-4)' }}>
            {t('overview.predictedNote')}
          </p>
        </div>
      </div>
    </>
  )
}

function toneFor(value: number | null | undefined): 'ok' | 'warn' | 'crit' {
  if (value == null) return 'ok'
  return value >= 90 ? 'crit' : value >= 75 ? 'warn' : 'ok'
}

/** Why a ring is empty, which is more useful than the fact that it is. */
function emptyWhy(health: FleetHealth | null, t: (k: string) => string): string {
  return health?.metrics_available === false ? t('overview.metricsOff') : t('overview.noReadings')
}

/** Worst first: critical, then degraded, then healthy, then empty. */
function clusterRank(c: { nodes: number; healthy: number; open_incidents: number }): number {
  if (c.nodes === 0) return 3
  if (c.healthy === 0) return 0
  if (c.healthy < c.nodes) return 1
  return 2
}

function clusterTone(c: { nodes: number; healthy: number }): string {
  if (c.nodes === 0) return 'unknown'
  if (c.healthy === 0) return 'crit'
  if (c.healthy < c.nodes) return 'warn'
  return 'ok'
}
