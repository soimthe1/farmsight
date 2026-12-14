import { useTranslation } from 'react-i18next'
import { AlertTriangle, Timer } from 'lucide-react'
import type { LastCollection } from '../lib/api'
import { Meter } from './Meter'
import { relativeTime } from '../lib/format'

type Tone = 'ok' | 'warn' | 'crit' | 'unknown'

/**
 * One verdict on the last collection, shared by the node list and the node
 * page so the two can never disagree: failing, partial, close to its time
 * limit, finished with errors, or complete.
 */
export function collectionVerdict(lc: LastCollection | null | undefined): { tone: Tone; key: string } {
  if (!lc) return { tone: 'unknown', key: 'never' }
  if (!lc.ok) return { tone: 'crit', key: 'failing' }
  const hourAgo = new Date(Date.now() - 3600_000).toISOString()
  if ((lc.failures || []).filter((f) => f.at > hourAgo).length >= 2) return { tone: 'warn', key: 'intermittent' }
  if (lc.skipped.length || Object.keys(lc.truncated).length) return { tone: 'warn', key: 'partial' }
  if (lc.budget_s && lc.duration_ms > lc.budget_s * 800) return { tone: 'warn', key: 'slow' }
  if (lc.script_error_count) return { tone: 'warn', key: 'errors' }
  return { tone: 'ok', key: 'complete' }
}

export function CollectionBadge({ lc }: { lc: LastCollection | null | undefined }) {
  const { t } = useTranslation()
  const v = collectionVerdict(lc)
  return (
    <span className={`pill pill-${v.tone}`}
          title={lc?.error || (lc?.slowest_stage ? `${lc.slowest_stage}: ${lc.slowest_ms} ms` : '')}>
      {t(`coll.verdict.${v.key}`, { count: lc?.failure_streak ?? 0 })}
      {lc?.ok && <span className="mono"> · {(lc.duration_ms / 1000).toFixed(1)}s</span>}
    </span>
  )
}

/** Everything the node said about its last collection, on its own tab. */
export function CollectionPanel({ lc }: { lc: LastCollection | null }) {
  const { t, i18n } = useTranslation()
  if (!lc) return <div className="panel empty">{t('coll.none')}</div>

  const v = collectionVerdict(lc)
  const stages = Object.entries(lc.timings).sort((a, b) => b[1] - a[1])
  const longest = stages[0]?.[1] || 1
  const missing = [...new Set([...lc.skipped, ...Object.keys(lc.truncated)])]
  const budgetPct = lc.budget_s ? (lc.duration_ms / (lc.budget_s * 1000)) * 100 : null

  return (
    <div className="grid grid-2">
      <div className="panel">
        <div className="panel-head">
          <span className="panel-title">{t('coll.lastRun')}</span>
          <CollectionBadge lc={lc} />
        </div>
        <div className="panel-body">
          <dl className="svc-facts">
            <dt>{t('coll.when')}</dt><dd>{relativeTime(lc.at, t, i18n.language)}</dd>
            <dt>{t('coll.kind')}</dt><dd>{lc.heavy ? t('sys.tick.inventory') : t('sys.tick.metrics')}</dd>
            <dt>{t('coll.duration')}</dt>
            <dd className="mono">{(lc.duration_ms / 1000).toFixed(1)}s / {lc.budget_s}s</dd>
            <dt>{t('coll.counters')}</dt><dd className="mono">{lc.counters}</dd>
            <dt>{t('coll.lastOk')}</dt><dd>{relativeTime(lc.last_ok_at, t, i18n.language)}</dd>
            {lc.failure_streak > 0 && (
              <><dt>{t('coll.streak')}</dt><dd style={{ color: 'var(--crit)' }}>{lc.failure_streak}</dd></>
            )}
          </dl>
          <div className="meter-list" style={{ marginBlockStart: 'var(--space-4)' }}>
            <Meter icon={Timer} label={t('coll.budgetUsed')} value={budgetPct} warn={70} crit={90}
                   emptyLabel="—" />
          </div>
          {lc.error && (
            <div className={`notice notice-${v.tone === 'crit' ? 'crit' : 'warn'}`}
                 style={{ marginBlockStart: 'var(--space-4)' }}>
              <AlertTriangle size={15} />
              <div><p className="mono">{lc.error}</p></div>
            </div>
          )}
          {missing.length > 0 && (
            <div className="notice notice-warn" style={{ marginBlockStart: 'var(--space-4)' }}>
              <AlertTriangle size={15} />
              <div>
                <strong>{t('coll.partialTitle')}</strong>
                <p>{missing.map((s) => lc.truncated[s] ? `${s} (${lc.truncated[s]})` : s).join(', ')}</p>
                <p>{t('coll.partialFix', {
                  key: lc.heavy ? 'inventory_cycle_budget_seconds' : 'node_cycle_budget_seconds'
                })}</p>
              </div>
            </div>
          )}
        </div>
      </div>

      <div className="panel">
        <div className="panel-head">
          <span className="panel-title">{t('coll.stages')}</span>
          <span className="stat-note">{t('coll.stagesHint')}</span>
        </div>
        <div className="panel-body">
          {stages.length === 0 ? <div className="empty">{t('coll.noTimings')}</div> : (
            <div className="meter-list">
              {stages.map(([stage, ms]) => (
                <div key={stage} className="meter" style={{ gridTemplateColumns: '0 140px 1fr 70px' }}>
                  <span />
                  <span className="meter-label mono">{stage}</span>
                  <span className="meter-track">
                    <span className="meter-fill" style={{
                      width: `${(ms / longest) * 100}%`,
                      background: `var(--${missing.includes(stage) ? 'warn' : 'info'})`
                    }} />
                  </span>
                  <span className="meter-value">{ms >= 1000 ? `${(ms / 1000).toFixed(1)}s` : `${ms}ms`}</span>
                </div>
              ))}
            </div>
          )}

          {(lc.failures?.length ?? 0) > 0 && (
            <>
              <div className="panel-title" style={{ marginBlock: 'var(--space-5) var(--space-3)' }}>
                {t('coll.failures24h', { count: lc.failures!.length })}
              </div>
              <table className="table">
                <tbody>
                  {[...lc.failures!].reverse().map((f, i) => (
                    <tr key={i}>
                      <td style={{ whiteSpace: 'nowrap' }}>{relativeTime(f.at, t, i18n.language)}</td>
                      <td>{f.heavy ? t('sys.tick.inventory') : t('sys.tick.metrics')}</td>
                      <td className="mono">{f.error}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </>
          )}

          {lc.script_errors.length > 0 && (
            <>
              <div className="panel-title" style={{ marginBlock: 'var(--space-5) var(--space-3)' }}>
                {t('coll.scriptErrors', { count: lc.script_error_count })}
              </div>
              <table className="table">
                <tbody>
                  {lc.script_errors.map((e, i) => (
                    <tr key={i}>
                      <td className="mono" style={{ whiteSpace: 'nowrap' }}>{e.stage}</td>
                      <td className="mono">{e.message}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
              <p className="stat-note" style={{ marginBlockStart: 'var(--space-3)' }}>{t('coll.scriptErrorsHint')}</p>
            </>
          )}
        </div>
      </div>
    </div>
  )
}
