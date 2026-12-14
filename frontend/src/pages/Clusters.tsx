import { useEffect, useMemo, useState } from 'react'
import { useTranslation } from 'react-i18next'
import {
  Area, AreaChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis
} from 'recharts'
import { Network, Search, TrendingDown, TrendingUp, Minus } from 'lucide-react'
import {
  api, type Cluster, type Comparison, type ClusterUptime, type MetricsSeries, type Node
} from '../lib/api'
import { DeviationStrip } from '../components/DeviationStrip'
import { StatePill } from '../components/StatusPill'
import { Tabs } from '../components/Tabs'

const METRICS = ['cpu_percent', 'worker_private_mb', 'queue_depth', 'time_in_gc', 'requests_per_sec']

export function Clusters() {
  const { t } = useTranslation()
  const [clusters, setClusters] = useState<Cluster[]>([])
  const [nodes, setNodes] = useState<Node[]>([])
  const [selected, setSelected] = useState<string | null>(null)
  const [query, setQuery] = useState('')
  const [tab, setTab] = useState('performance')

  const [metric, setMetric] = useState('cpu_percent')
  const [minutes, setMinutes] = useState(30)
  const [comparison, setComparison] = useState<Comparison | null>(null)
  const [uptime, setUptime] = useState<ClusterUptime | null>(null)
  const [series, setSeries] = useState<MetricsSeries | null>(null)

  useEffect(() => {
    api.clusters().then((rows) => {
      setClusters(rows)
      // Open on the farm with the most servers: a peer comparison needs peers.
      if (rows.length && !selected) setSelected([...rows].sort((a, b) => b.node_count - a.node_count)[0].id)
    }).catch(() => undefined)
    api.nodes().then(setNodes).catch(() => undefined)
  }, [])

  useEffect(() => {
    if (!selected) return
    let alive = true
    const load = () => api.comparison(selected, metric, minutes)
      .then((c) => { if (alive) setComparison(c) })
      .catch(() => undefined)
    load()
    const id = setInterval(load, 20000)
    return () => { alive = false; clearInterval(id) }
  }, [selected, metric, minutes])

  useEffect(() => {
    if (!selected) return
    let alive = true
    api.clusterUptime(selected, 30).then((u) => { if (alive) setUptime(u) }).catch(() => setUptime(null))
    return () => { alive = false }
  }, [selected])

  const clusterNodes = useMemo(
    () => nodes.filter((n) => n.cluster_id === selected), [nodes, selected])

  // The headline chart follows one node - the first in the cluster - because
  // the series endpoint is per host. The deviation strip below is what
  // compares them; this is the shape over time, not the comparison.
  useEffect(() => {
    const host = clusterNodes[0]?.hostname
    if (!host) { setSeries(null); return }
    let alive = true
    api.metricsTimeseries(host, metric, minutes)
      .then((s) => { if (alive) setSeries(s) })
      .catch(() => { if (alive) setSeries(null) })
    return () => { alive = false }
  }, [clusterNodes, metric, minutes])

  if (!clusters.length) {
    return (
      <div className="panel empty">
        <div className="empty-title">{t('cluster.noClusters')}</div>
        <div>{t('cluster.noClustersHint')}</div>
      </div>
    )
  }

  // Worst first, then by name. Alphabetical order is an accident of naming:
  // on a page whose job is to say which farm needs attention, the degraded one
  // belongs at the top whatever it happens to be called.
  const visible = clusters
    .filter((c) => !query ||
      `${c.name} ${c.slug} ${c.vip_hostname || ''}`.toLowerCase().includes(query.toLowerCase()))
    .slice()
    .sort((a, b) => rank(a) - rank(b) || a.name.localeCompare(b.name))
  const current = clusters.find((c) => c.id === selected) || null

  const points = (series?.points || []).map((p) => ({
    label: new Date(p.timestamp).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', hour12: false }),
    value: p.value
  }))
  const avg = points.length ? points.reduce((s, p) => s + p.value, 0) / points.length : null
  // Second half against first half: "is this getting worse" is the question a
  // single average cannot answer.
  const delta = trendOf(points.map((p) => p.value))

  return (
    <>
      <div className="page-head">
        <div>
          <h1>{t('cluster.title')}</h1>
          <div className="page-sub">{t('cluster.subtitle')}</div>
        </div>
      </div>

      <div className="topbar-search cluster-search" style={{ marginBlockEnd: 'var(--space-5)' }}>
        <Search size={14} />
        <input value={query} onChange={(e) => setQuery(e.target.value)}
               placeholder={t('cluster.searchPlaceholder')} />
      </div>

      {/* A grid, not a stacked column.
          One full-width row per cluster looks fine with two and breaks with
          seven: the selector alone filled the viewport, so clicking a cluster
          at the top updated a panel several hundred pixels below the fold and
          appeared to do nothing at all. Three to a row keeps every cluster and
          the panel they drive on one screen, and the list scrolls inside
          itself past a dozen so the panel is never pushed off again. */}
      <div className="cluster-grid">
        {visible.map((c) => (
          <button key={c.id}
                  className={`entity-card entity-selectable${selected === c.id ? ' selected' : ''}`}
                  aria-pressed={selected === c.id}
                  onClick={() => setSelected(c.id)}>
            <span className="entity-mark"><Network size={20} strokeWidth={1.75} /></span>
            <span className="entity-id">
              <span className="entity-name">
                {c.name}
                {/* An empty cluster is not a broken one - it has nothing in
                    it yet, which is 'unknown', not 'critical'. */}
                <StatePill state={c.node_count === 0 ? 'unknown'
                  : c.healthy_nodes === c.node_count ? 'healthy'
                  : c.healthy_nodes === 0 ? 'critical' : 'degraded'} />
              </span>
              <span className="entity-meta">
                {t('cluster.nodesOnline', { online: c.healthy_nodes, total: c.node_count })}
                {c.vip_hostname && ` · ${t('cluster.vip')}: ${c.vip_hostname}`}
              </span>
            </span>
            <span className="entity-counts entity-counts-wrap">
              <span>
                <span className="entity-count-label">{t('cluster.nodes')}</span>
                <span className="entity-count-value">{c.node_count}</span>
              </span>
              <span>
                <span className="entity-count-label">{t('nodes.sites')}</span>
                <span className="entity-count-value">
                  {sum(nodes.filter((n) => n.cluster_id === c.id).map((n) => n.site_count))}
                </span>
              </span>
              <span>
                <span className="entity-count-label">{t('nodes.pools')}</span>
                <span className="entity-count-value">
                  {sum(nodes.filter((n) => n.cluster_id === c.id).map((n) => n.pool_count))}
                </span>
              </span>
            </span>
          </button>
        ))}
      </div>

      {current && (
        <>
          <Tabs active={tab} onChange={setTab} tabs={[
            { id: 'performance', label: t('cluster.performance') },
            { id: 'comparison', label: t('cluster.comparison') },
            { id: 'nodes', label: t('nav.nodes'), count: clusterNodes.length },
            { id: 'uptime', label: t('cluster.uptime', { days: uptime?.days ?? 30 }) }
          ]} />

          <div className="panel-controls">
            <select value={metric} onChange={(e) => setMetric(e.target.value)}
                    style={{ width: 'auto' }} aria-label={t('cluster.metric')}>
              {METRICS.map((m) => <option key={m} value={m}>{t(`metrics.${m}`)}</option>)}
            </select>
            <select value={minutes} onChange={(e) => setMinutes(Number(e.target.value))}
                    style={{ width: 'auto' }} aria-label={t('cluster.window')}>
              <option value={15}>15m</option>
              <option value={30}>30m</option>
              <option value={120}>2h</option>
              <option value={720}>12h</option>
            </select>
          </div>

          {tab === 'performance' && (
            <div className="panel">
              <div className="panel-body">
                <div className="chart-head">
                  <span className="chart-title">{t(`metrics.${metric}`)}</span>
                  <span className="stat-note mono">{series?.node || '—'}</span>
                </div>
                <div className="trend-layout">
                  <div className="trend-chart">
                    {points.length > 1 ? (
                      <ResponsiveContainer width="100%" height={200}>
                        <AreaChart data={points} margin={{ top: 4, right: 4, bottom: 0, left: -18 }}>
                          <defs>
                            <linearGradient id="clusterFill" x1="0" y1="0" x2="0" y2="1">
                              <stop offset="0%" stopColor="var(--ok)" stopOpacity={0.35} />
                              <stop offset="100%" stopColor="var(--ok)" stopOpacity={0} />
                            </linearGradient>
                          </defs>
                          <CartesianGrid stroke="var(--chart-grid)" vertical={false} />
                          <XAxis dataKey="label" stroke="var(--chart-axis)" fontSize={11}
                                 tickLine={false} axisLine={false}
                                 interval={Math.max(0, Math.floor(points.length / 8))} />
                          <YAxis stroke="var(--chart-axis)" fontSize={11}
                                 tickLine={false} axisLine={false} />
                          <Tooltip contentStyle={{
                            background: 'var(--bg-panel)', border: '1px solid var(--border)',
                            borderRadius: 6, color: 'var(--text-primary)', fontSize: 12
                          }} />
                          <Area type="monotone" dataKey="value" stroke="var(--ok)" strokeWidth={2}
                                fill="url(#clusterFill)" />
                        </AreaChart>
                      </ResponsiveContainer>
                    ) : (
                      <div className="chart-empty">{t('cluster.noSeries')}</div>
                    )}
                  </div>

                  <div className="chart-readout">
                    <span className="readout-value">{avg == null ? '—' : round(avg)}</span>
                    <span className="readout-label">{t('cluster.average')}</span>
                    {delta != null && (
                      <span className={`readout-delta ${delta > 2 ? 'down' : delta < -2 ? 'up' : 'flat'}`}>
                        {delta > 2 ? <TrendingUp size={13} />
                          : delta < -2 ? <TrendingDown size={13} /> : <Minus size={13} />}
                        {delta > 0 ? '+' : ''}{Math.round(delta)}%
                      </span>
                    )}
                    <span className="readout-label">{t('common.vsPrevious')}</span>
                  </div>
                </div>
              </div>
            </div>
          )}

          {tab === 'comparison' && (
            <div className="panel">
              <div className="panel-head">
                <span className="panel-title">{t('cluster.comparison')}</span>
              </div>
              <div className="panel-body">
                {comparison
                  ? <DeviationStrip data={comparison} />
                  : <div style={{ color: 'var(--text-muted)' }}>{t('common.loading')}</div>}
                <p className="stat-note" style={{ marginBlockStart: 'var(--space-4)' }}>
                  {t('cluster.comparisonNote')}
                </p>
              </div>
            </div>
          )}

          {tab === 'nodes' && (
            <div className="panel">
              <table>
                <thead>
                  <tr>
                    <th>{t('nodes.host')}</th><th>{t('nodes.state')}</th>
                    <th>{t('nodes.sites')}</th><th>{t('nodes.pools')}</th>
                  </tr>
                </thead>
                <tbody>
                  {clusterNodes.length === 0 && (
                    <tr><td colSpan={4} style={{ color: 'var(--text-muted)' }}>{t('nodes.empty')}</td></tr>
                  )}
                  {clusterNodes.map((n) => (
                    <tr key={n.id}>
                      <td className="mono">{n.hostname}</td>
                      <td><StatePill state={n.state} /></td>
                      <td className="num">{n.site_count}</td>
                      <td className="num">{n.pool_count}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}

          {tab === 'uptime' && (
            <div className="panel">
              <div className="panel-head">
                <span className="panel-title">{t('cluster.uptime', { days: uptime?.days ?? 30 })}</span>
                <span className="readout-value" style={{ fontSize: 'var(--step-2)' }}>
                  {uptime ? `${uptime.overall_percent.toFixed(2)}%` : '—'}
                </span>
              </div>
              <div className="panel-body">
                {!uptime || uptime.nodes.length === 0 ? (
                  <div style={{ color: 'var(--text-muted)' }}>{t('common.noData')}</div>
                ) : (
                  <div className="activity">
                    {uptime.nodes.map((n) => (
                      <div key={n.hostname} className="activity-item">
                        <span className="activity-text mono">{n.hostname}</span>
                        <span className="meter-value">{n.uptime_percent.toFixed(2)}%</span>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            </div>
          )}
        </>
      )}
    </>
  )
}

/** Worst first: critical, then degraded, then healthy, then empty. */
function rank(c: Cluster): number {
  if (c.node_count === 0) return 3
  if (c.healthy_nodes === 0) return 0
  if (c.healthy_nodes < c.node_count) return 1
  return 2
}

const sum = (xs: number[]) => xs.reduce((a, b) => a + b, 0)
const round = (n: number) => (Math.abs(n) >= 100 ? Math.round(n) : Math.round(n * 10) / 10)

/** Percentage change from the first half of the window to the second. */
function trendOf(values: number[]): number | null {
  if (values.length < 4) return null
  const half = Math.floor(values.length / 2)
  const before = sum(values.slice(0, half)) / half
  const after = sum(values.slice(half)) / (values.length - half)
  if (!before) return null
  return ((after - before) / before) * 100
}
