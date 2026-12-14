import { useEffect, useMemo, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Network, Server, Layers, Globe, Info, AppWindow, Database } from 'lucide-react'
import { Tabs } from '../components/Tabs'
import { api, type Topology as TopologyData, type TopologyNode } from '../lib/api'
import { useClusterScope } from '../lib/clusterScope'
import { openAssistant } from '../lib/assistantBus'

/** Left-to-right layers. The order is the order of a request: it arrives at the
 *  load balancer, lands on a node, hits a site, reaches an application, which
 *  runs in a pool - and that pool talks to a database, a directory or another
 *  service. The last column is the one that makes this a dependency map rather
 *  than an inventory diagram: it is where the estate's single points of
 *  failure become visible, because four web servers all point at one of them. */
const LAYERS = ['cluster', 'node', 'site', 'application', 'pool', 'backend'] as const
const ICONS = {
  cluster: Network, node: Server, site: Globe,
  application: AppWindow, pool: Layers, backend: Database
} as const

// Six columns rather than four, so each one is narrower: the last column
// holds the databases and directories, and a map whose most important
// column starts off-screen is a map nobody scrolls to the end of.
const COLUMN_WIDTH = 178
const ROW_HEIGHT = 74
const BOX_WIDTH = 148
// Blank space between one cluster's band and the next.
const BAND_GAP = 40
const BOX_HEIGHT = 50

export function Topology() {
  const { t } = useTranslation()
  // The same scope the rest of the application uses, not a control of its own:
  // a reader who narrowed to the DMZ on Incidents expects the map to already
  // agree, and two selectors meaning the same thing is one too many.
  //
  // Drawn all at once an estate of seven farms is 23 boxes in two columns with
  // edges crossing the whole canvas and no way to tell which server belongs to
  // which farm - worse than the list it replaced. So the unscoped view is
  // banded by cluster rather than forbidden: it is the only view that answers
  // the estate-wide question, which farms a single database would take down.
  const { scope, setScope, clusters } = useClusterScope()
  const [data, setData] = useState<TopologyData | null>(null)
  const [selected, setSelected] = useState<string | null>(null)

  useEffect(() => {
    let alive = true
    const load = () => api.topology(scope || undefined)
      .then((d) => { if (alive) setData(d) })
      .catch(() => undefined)
    load()
    const id = setInterval(load, 30000)
    return () => { alive = false; clearInterval(id) }
  }, [scope])

  // Selecting a different cluster invalidates whatever was highlighted.
  useEffect(() => { setSelected(null) }, [scope])

  // Positions are computed rather than stored: the graph is small (a handful of
  // web farms, not a service mesh) and a layered layout is far more readable
  // for a dependency chain than a force-directed cloud, which would move every
  // time the data refreshed.
  //
  // Laid out in BANDS, one per cluster. Filling each column top to bottom
  // independently - which is what this used to do - centres every column on
  // its own, so with more than one cluster a farm at the bottom of column one
  // connects to servers at the top of column two and the grouping that makes
  // the picture mean anything is destroyed. A band keeps a cluster and
  // everything under it on the same horizontal run.
  const layout = useMemo(() => {
    if (!data?.nodes.length) return null

    const byId = new Map(data.nodes.map((n) => [n.id, n]))
    // Forward adjacency, so membership is walked the way a request travels.
    const out = new Map<string, string[]>()
    for (const e of data.edges) {
      if (!out.has(e.from)) out.set(e.from, [])
      out.get(e.from)!.push(e.to)
    }

    // Which cluster owns each node. Backends are deliberately excluded: a
    // database shared by three farms belongs to none of them, and pinning it
    // into the first one that reached it would hide exactly the fan-in that
    // makes it worth drawing.
    const owner = new Map<string, string>()
    const clusterNodes = data.nodes.filter((n) => n.kind === 'cluster')
    for (const root of clusterNodes) {
      const queue = [root.id]
      while (queue.length) {
        const current = queue.shift()!
        if (byId.get(current)?.kind === 'backend') continue
        if (owner.has(current)) continue
        owner.set(current, root.id)
        for (const next of out.get(current) || []) queue.push(next)
      }
    }

    const positions = new Map<string, { x: number; y: number }>()
    const columnOf = (kind: string) => LAYERS.indexOf(kind as (typeof LAYERS)[number])

    let cursor = 0
    const bands: { id: string; top: number; bottom: number }[] = []
    for (const root of clusterNodes) {
      // How many rows this cluster needs is set by its busiest column.
      const perColumn = LAYERS.map((kind) =>
        data.nodes.filter((n) => n.kind === kind && owner.get(n.id) === root.id))
      const rows = Math.max(1, ...perColumn.map((g) => g.length))
      const bandHeight = rows * ROW_HEIGHT

      perColumn.forEach((group, column) => {
        const groupHeight = group.length * ROW_HEIGHT
        group.forEach((node, row) => {
          positions.set(node.id, {
            x: column * COLUMN_WIDTH,
            // Each column centred within ITS OWN band, so a cluster with one
            // server and four applications still reads as one horizontal run.
            y: cursor + row * ROW_HEIGHT + (bandHeight - groupHeight) / 2
          })
        })
      })

      bands.push({ id: root.id, top: cursor, bottom: cursor + bandHeight })
      cursor += bandHeight + BAND_GAP
    }

    // Anything the walk never reached - a node with no cluster, an orphan -
    // goes in a band of its own rather than being dropped from the picture.
    const orphans = data.nodes.filter(
      (n) => n.kind !== 'backend' && !positions.has(n.id))
    if (orphans.length) {
      LAYERS.forEach((kind, column) => {
        orphans.filter((n) => n.kind === kind).forEach((node, row) => {
          positions.set(node.id, { x: column * COLUMN_WIDTH, y: cursor + row * ROW_HEIGHT })
        })
      })
      cursor += Math.max(1, ...LAYERS.map(
        (k) => orphans.filter((n) => n.kind === k).length)) * ROW_HEIGHT + BAND_GAP
    }

    // Backends last, each sitting level with the average of whatever depends
    // on it - so an edge from a pool runs roughly straight across instead of
    // diagonally through three other farms - then pushed apart where two
    // would otherwise overlap.
    const backends = data.nodes.filter((n) => n.kind === 'backend')
    const backendColumn = columnOf('backend') * COLUMN_WIDTH
    const sources = new Map<string, number[]>()
    for (const e of data.edges) {
      if (byId.get(e.to)?.kind !== 'backend') continue
      const from = positions.get(e.from)
      if (from) {
        if (!sources.has(e.to)) sources.set(e.to, [])
        sources.get(e.to)!.push(from.y)
      }
    }
    const placed = backends
      .map((n) => {
        const ys = sources.get(n.id) || []
        return { id: n.id, y: ys.length ? ys.reduce((a, b) => a + b, 0) / ys.length : 0 }
      })
      .sort((a, b) => a.y - b.y)
    let lowest = -Infinity
    for (const entry of placed) {
      const y = Math.max(entry.y, lowest + ROW_HEIGHT)
      positions.set(entry.id, { x: backendColumn, y })
      lowest = y
    }

    // Measured from what was actually placed, not from the running cursor:
    // the cursor carries a trailing band gap and the reserve for an orphan
    // band that may not exist, which showed up as a screen of empty canvas
    // under the last cluster.
    const bottom = Math.max(
      BOX_HEIGHT,
      ...[...positions.values()].map((p) => p.y + BOX_HEIGHT)
    )
    return {
      positions, bands,
      width: LAYERS.length * COLUMN_WIDTH,
      height: bottom + ROW_HEIGHT / 2,
    }
  }, [data])

  // Blast radius, followed directionally: everything the selection depends on
  // (upstream) and everything that depends on it (downstream).
  //
  // Not an undirected flood fill. The cluster sits above every server, so
  // treating edges as bidirectional walks up to the cluster and straight back
  // down into every OTHER server - which highlights the entire estate and
  // answers nothing. Selecting web-02 should show web-02's own sites and pools
  // and the cluster above it, not web-01's.
  const related = useMemo(() => {
    if (!selected || !data) return new Set<string>()
    const out = new Set<string>([selected])
    const walk = (forwards: boolean) => {
      const seen = new Set<string>([selected])
      const queue = [selected]
      while (queue.length) {
        const current = queue.shift()!
        for (const e of data.edges) {
          const [from, to] = forwards ? [e.from, e.to] : [e.to, e.from]
          if (from === current && !seen.has(to)) {
            seen.add(to); out.add(to); queue.push(to)
          }
        }
      }
    }
    walk(true)
    walk(false)
    return out
  }, [selected, data])

  if (!data) return <div className="empty">{t('common.loading')}</div>

  // `available` is always true now that this is built from Postgres; the
  // remaining empty case is a fleet with nothing in it yet.
  if (!layout) {
    return (
      <>
        <Head />
        <div className="panel empty">
          <div className="empty-title">{t('topology.unavailable')}</div>
          <div>{data.note || t('nodes.emptyHint')}</div>
        </div>
      </>
    )
  }

  const node = (id: string) => data.nodes.find((n) => n.id === id)
  const dim = (id: string) => selected !== null && !related.has(id)

  return (
    <>
      <Head />

      {clusters.length > 1 && (
        <Tabs variant="chips" active={scope} onChange={setScope}
              tabs={[
                { id: '', label: t('topology.allClusters') },
                ...clusters.map((c) => ({ id: c.slug, label: c.name }))
              ]} />
      )}

      <div className="panel">
        <div className="panel-head">
          <span className="panel-title">{t('topology.title')}</span>
          <span className="stat-note">
            {scope
              ? t('topology.hint')
              : t('topology.allHint', { count: clusters.length })}
          </span>
        </div>
        <div className="panel-body">
          <div className="topology-legend">
            {LAYERS.map((kind) => {
              const Icon = ICONS[kind]
              return (
                <span key={kind}>
                  <Icon size={13} /> {t(`topology.layer.${kind}`)}
                </span>
              )
            })}
          </div>

          <div className="topology-scroll">
            <svg className="topology-canvas"
                 viewBox={`-20 -20 ${layout.width + 40} ${layout.height + 40}`}
                 width={layout.width + 40} height={layout.height + 40}
                 role="img" aria-label={t('topology.title')}>
              {/* One faint rule per cluster band. Whitespace alone leaves the
                  reader counting rows to work out where one farm ends and the
                  next begins; a line answers it without being read. */}
              {!scope && layout.bands.slice(1).map((band) => (
                <line key={`band-${band.id}`} className="topology-band"
                      x1={-12} x2={layout.width - COLUMN_WIDTH + BOX_WIDTH + 12}
                      y1={band.top - BAND_GAP / 2} y2={band.top - BAND_GAP / 2} />
              ))}

              {data.edges.map((edge, i) => {
                const a = layout.positions.get(edge.from)
                const b = layout.positions.get(edge.to)
                if (!a || !b) return null
                const x1 = a.x + BOX_WIDTH
                const y1 = a.y + BOX_HEIGHT / 2
                const x2 = b.x
                const y2 = b.y + BOX_HEIGHT / 2
                const mid = (x1 + x2) / 2
                return (
                  <path key={i}
                        d={`M ${x1} ${y1} C ${mid} ${y1}, ${mid} ${y2}, ${x2} ${y2}`}
                        className={`topology-edge${
                          dim(edge.from) || dim(edge.to) ? ' dim' : ''}${
                          edge.kind === 'RUNS_IN' ? ' runs-in' : ''}${
                          edge.kind === 'DEPENDS_ON' ? ' depends-on' : ''}${
                          edge.kind === 'DEPENDS_ON' && edge.declared && !edge.connections
                            ? ' declared' : ''}`}>
                    {edge.kind === 'DEPENDS_ON' && (
                      <title>
                        {edge.label}
                        {edge.connections ? ` · ${edge.connections} connections` : ''}
                      </title>
                    )}
                  </path>
                )
              })}

              {data.nodes.map((n) => {
                const pos = layout.positions.get(n.id)
                if (!pos) return null
                const Icon = ICONS[n.kind]
                return (
                  <g key={n.id} transform={`translate(${pos.x}, ${pos.y})`}
                     className={`topology-node${dim(n.id) ? ' dim' : ''}${
                       selected === n.id ? ' selected' : ''}`}
                     onClick={() => setSelected(selected === n.id ? null : n.id)}
                     role="button" tabIndex={0}
                     onKeyDown={(e) => { if (e.key === 'Enter') setSelected(n.id) }}>
                    <rect width={BOX_WIDTH} height={BOX_HEIGHT} rx={7}
                          className={`topology-box tone-${toneOf(n)}`} />
                    <foreignObject x={0} y={0} width={BOX_WIDTH} height={BOX_HEIGHT}>
                      <div className="topology-label">
                        <span className={`topology-dot tone-${toneOf(n)}`}>
                          <Icon size={12} />
                        </span>
                        <span className="topology-text">
                          <span className="topology-name">{n.name}</span>
                          {n.detail && <span className="topology-detail">{n.detail}</span>}
                        </span>
                        {n.kind === 'application' && n.latency_ms != null && (
                          <span className={`topology-latency tone-${latencyTone(n.latency_ms)}`}
                                title={n.cause_title || undefined}>
                            {Math.round(n.latency_ms)}ms
                          </span>
                        )}
                        {n.incidents > 0 && (
                          <span className="topology-badge">{n.incidents}</span>
                        )}
                      </div>
                    </foreignObject>
                  </g>
                )
              })}
            </svg>
          </div>

          {selected && node(selected) && (
            <div className="topology-selection">
              <Info size={15} />
              <span>
                {t('topology.selected', {
                  name: node(selected)!.name,
                  count: related.size - 1
                })}
              </span>
              <button className="btn btn-sm" onClick={() => openAssistant({
                title: node(selected)!.name || undefined,
                ask: t('topology.askAbout', { name: node(selected)!.name })
              })}>
                {t('topology.ask')}
              </button>
              <button className="btn btn-ghost btn-sm" onClick={() => setSelected(null)}>
                {t('common.close')}
              </button>
            </div>
          )}
        </div>
      </div>
    </>
  )
}

function Head() {
  const { t } = useTranslation()
  return (
    <div className="page-head">
      <div>
        <h1>{t('topology.title')}</h1>
        <div className="page-sub">{t('topology.subtitle')}</div>
      </div>
    </div>
  )
}

function maxHeight(groups: TopologyNode[][]): number {
  return Math.max(...groups.map((g) => g.length), 1) * ROW_HEIGHT
}

/** Latency bands, not thresholds from a config file. A second is where a
 *  person starts waiting; four is where they reload the page. */
function latencyTone(ms: number): string {
  if (ms >= 4000) return 'crit'
  if (ms >= 1000) return 'warn'
  return 'ok'
}

function toneOf(n: TopologyNode): string {
  if (n.incidents > 0) return 'crit'
  // An application is coloured by how slow it is and by what is causing that,
  // because on this map "which box is red" should mean "which application is
  // the one people are complaining about" - not merely which one happened to
  // raise an incident.
  if (n.kind === 'application' && n.latency_ms != null) return latencyTone(n.latency_ms)
  const state = (n.state || '').toLowerCase()
  if (['unreachable', 'critical', 'stopped'].includes(state)) return 'crit'
  if (['degraded'].includes(state)) return 'warn'
  if (['healthy', 'started'].includes(state)) return 'ok'
  return 'unknown'
}
