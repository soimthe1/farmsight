import { useEffect, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Download, RefreshCw, AlertTriangle } from 'lucide-react'
import { api, type LogTail } from '../lib/api'

const LEVEL_TONE: Record<string, string> = {
  critical: 'var(--crit)', error: 'var(--crit)', warning: 'var(--warn)', debug: 'var(--text-faint)'
}

/** The api and collector logs, read in the browser. Admin only (server-side). */
export function LogViewer() {
  const { t } = useTranslation()
  const [service, setService] = useState('collector')
  const [level, setLevel] = useState('warning')
  const [q, setQ] = useState('')
  const [lines, setLines] = useState(300)
  const [tail, setTail] = useState<LogTail | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [loading, setLoading] = useState(false)

  async function load() {
    setLoading(true)
    try {
      setTail(await api.systemLogs(service, lines, level, q.trim() || undefined))
      setError(null)
    } catch (e) {
      const status = (e as { status?: number }).status
      setError(status === 403 ? t('logs.adminOnly') : (e as Error).message)
    } finally { setLoading(false) }
  }

  useEffect(() => { load() }, [service, level, lines])

  return (
    <div className="panel" id="logs" style={{ marginBlockStart: 'var(--space-5)' }}>
      <div className="panel-head">
        <span className="panel-title">{t('logs.title')}</span>
        <span className="stat-note mono">{tail?.path}</span>
      </div>
      <div className="panel-body">
        <form onSubmit={(e) => { e.preventDefault(); load() }}
              style={{ display: 'flex', flexWrap: 'wrap', gap: 'var(--space-3)', marginBlockEnd: 'var(--space-4)' }}>
          <div className="chip-tabs">
            {['collector', 'api'].map((s) => (
              <button key={s} type="button" className={`chip-tab${service === s ? ' active' : ''}`}
                      onClick={() => setService(s)}>{s}.log</button>
            ))}
          </div>
          <select style={{ width: 'auto' }} value={level} onChange={(e) => setLevel(e.target.value)}
                  aria-label={t('logs.level')}>
            {['debug', 'info', 'warning', 'error'].map((l) => (
              <option key={l} value={l}>{t(`logs.lvl.${l}`)}</option>
            ))}
          </select>
          <select style={{ width: 'auto' }} value={lines} onChange={(e) => setLines(Number(e.target.value))}
                  aria-label={t('logs.lines')}>
            {[100, 300, 1000, 2000].map((n) => <option key={n} value={n}>{t('logs.last', { count: n })}</option>)}
          </select>
          <input value={q} onChange={(e) => setQ(e.target.value)}
                 placeholder={t('logs.search')} style={{ flex: '1 1 200px', width: 'auto' }} />
          <button className="btn btn-sm" type="submit" disabled={loading}>
            <RefreshCw size={14} className={loading ? 'spin' : undefined} /> {t('logs.refresh')}
          </button>
          <a className="btn btn-sm" href={api.logDownloadUrl(service)} download>
            <Download size={14} /> {t('logs.download')}
          </a>
        </form>

        {error && (
          <div className="notice notice-warn"><AlertTriangle size={15} /><div><p>{error}</p></div></div>
        )}
        {tail && !tail.exists && (
          <div className="notice notice-warn">
            <AlertTriangle size={15} />
            <div><p>{t(tail.writable ? 'logs.missing' : 'logs.notWritable', { path: tail.path })}</p></div>
          </div>
        )}
        {tail?.exists && (
          tail.entries.length === 0 ? <div className="empty">{t('logs.empty')}</div> : (
            <div className="log-lines mono" style={{
              maxBlockSize: '480px', overflow: 'auto', fontSize: 'var(--step--1)',
              background: 'var(--bg-inset)', padding: 'var(--space-3)', borderRadius: '6px', direction: 'ltr'
            }}>
              {[...tail.entries].reverse().map((e, i) => (
                <div key={i} style={{ whiteSpace: 'pre-wrap', wordBreak: 'break-word',
                                      color: LEVEL_TONE[e.level] || 'var(--text-body)',
                                      borderBlockEnd: '1px solid var(--border-soft)', paddingBlock: '2px' }}>
                  {e.timestamp && <span style={{ color: 'var(--text-faint)' }}>{e.timestamp.slice(0, 19).replace('T', ' ')}Z </span>}
                  {e.event && <strong>{e.event} </strong>}
                  {e.event ? compact(e.text) : e.text}
                </div>
              ))}
            </div>
          )
        )}
      </div>
    </div>
  )
}

/** The JSON line minus what is already printed before it. */
function compact(text: string): string {
  try {
    const { timestamp: _ts, level: _lv, event: _ev, ...rest } = JSON.parse(text)
    return Object.entries(rest).map(([k, v]) => `${k}=${typeof v === 'string' ? v : JSON.stringify(v)}`).join('  ')
  } catch { return text }
}
