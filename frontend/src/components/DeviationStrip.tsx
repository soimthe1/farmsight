import { useTranslation } from 'react-i18next'
import type { Comparison } from '../lib/api'
import { num } from '../lib/format'

/**
 * The node deviation strip.
 *
 * One column per node, bar height proportional to the metric, with a dashed
 * line across every column at the peer median. The intent is that you read the
 * *shape* before any number: a healthy cluster is a flat row, and a sick node
 * is a single bar standing above the line.
 *
 * This is the view a single-node monitor structurally cannot produce, and it
 * catches the failure mode that matters most on a load-balanced tier - one node
 * degrading while the balancer keeps routing to it.
 */

interface Props {
  data: Comparison
  outlierThreshold?: number
}

export function DeviationStrip({ data, outlierThreshold = 1.5 }: Props) {
  const { t } = useTranslation()

  if (!data.nodes.length) {
    return (
      <div className="empty">
        <div className="empty-title">{t('cluster.noClusters')}</div>
        <div>{t('cluster.noClustersHint')}</div>
      </div>
    )
  }

  const max = Math.max(...data.nodes.map((n) => n.value), data.peer_median, 1)
  // Headroom so the tallest bar never touches the ceiling and the median line
  // stays readable when every node is close to it.
  const scale = max * 1.15
  const medianPct = (data.peer_median / scale) * 100

  return (
    <div>
      <div className="deviation-strip" role="img"
           aria-label={`${data.metric} across ${data.nodes.length} nodes, peer median ${num(data.peer_median)}`}>
        {data.nodes.map((node) => {
          const heightPct = Math.max((node.value / scale) * 100, 2)
          const ratio = data.peer_median > 0 ? node.value / data.peer_median : 1
          const isOutlier = ratio >= outlierThreshold && node.value > data.peer_median
          const isElevated = ratio >= 1.2 && !isOutlier

          const deltaClass =
            Math.abs(node.deviation) < 0.01 ? 'flat' : node.deviation > 0 ? 'up' : 'down'
          const barClass = isOutlier ? 'crit' : isElevated ? 'warn' : ''

          return (
            <div key={node.host} className={`deviation-node${isOutlier ? ' outlier' : ''}`}
                 title={`${node.host}: ${num(node.value)} (median ${num(data.peer_median)})`}>
              <div className="deviation-track">
                <div className={`deviation-bar ${barClass}`} style={{ height: `${heightPct}%` }} />
              </div>
              <div className="deviation-value">{num(node.value)}</div>
              <div className={`deviation-delta ${deltaClass}`}>
                {node.deviation > 0 ? '+' : ''}{num(node.deviation)}
              </div>
              <div className="deviation-host">{node.host}</div>
            </div>
          )
        })}

        {/* Median line sits above the columns and spans all of them, which is
            what makes "out of family" legible rather than requiring arithmetic. */}
        <div className="deviation-median" style={{ bottom: `calc(${medianPct}% + 52px)` }}>
          <span className="deviation-median-label">
            {t('cluster.peerMedian')} {num(data.peer_median)}
          </span>
        </div>
      </div>
    </div>
  )
}
