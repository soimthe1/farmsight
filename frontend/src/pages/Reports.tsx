import { useEffect, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { ChevronDown, ChevronRight, FileDown, RefreshCw, TrendingUp } from 'lucide-react'
import { api, type Report } from '../lib/api'
import { relativeTime } from '../lib/format'
import { useClusterScope } from '../lib/clusterScope'

export function Reports() {
  const { t, i18n } = useTranslation()
  const ar = i18n.language === 'ar'
  const [reports, setReports] = useState<Report[]>([])
  const [expanded, setExpanded] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  const { param } = useClusterScope()
  const [exportDays, setExportDays] = useState(30)
  const [exportLang, setExportLang] = useState(i18n.language === 'ar' ? 'ar' : 'en')

  async function load() { setReports(await api.reports().catch(() => [])) }

  useEffect(() => { load() }, [])

  async function generate() {
    setBusy(true)
    await api.generateReport().catch(() => undefined)
    await load()
    setBusy(false)
  }

  return (
    <>
      <div className="page-head">
        <div>
          <h1>{t('reports.title')}</h1>
          <div className="page-sub">{t('reports.subtitle')}</div>
        </div>
        <button className="btn btn-primary" onClick={generate} disabled={busy}>
          {busy ? <span className="spinner" /> : <RefreshCw size={14} />}
          {busy ? t('reports.generating') : t('reports.generateNow')}
        </button>
      </div>

      {/* Print-ready reports. The browser's Save as PDF makes the PDF, which
          keeps Arabic shaping and right-to-left layout correct offline. */}
      <section className="panel" style={{ marginBlockEnd: 'var(--space-5)' }}>
        <div className="panel-head">
          <span className="panel-title"><FileDown size={14} /> {t('reports.exportTitle')}</span>
          <span className="stat-note" style={{ flex: 1 }}>{t('reports.exportHint')}</span>
          <select value={exportDays} onChange={(e) => setExportDays(Number(e.target.value))} aria-label={t('avail.period')}>
            {[7, 30, 90].map((d) => <option key={d} value={d}>{t('avail.lastDays', { count: d })}</option>)}
          </select>
          <select value={exportLang} onChange={(e) => setExportLang(e.target.value)} aria-label={t('reports.language')}>
            <option value="en">English</option>
            <option value="ar">العربية</option>
          </select>
        </div>
        <div className="panel-body export-grid">
          {(['executive', 'availability', 'security', 'lifecycle'] as const).map((kind) => (
            <a key={kind} className="export-card" target="_blank" rel="noopener"
               href={api.exportUrl(kind, { days: exportDays, lang: exportLang, cluster: param })}>
              <FileDown size={18} />
              <div>
                <div className="export-name">{t(`reports.export_${kind}`)}</div>
                <div className="stat-note">{t(`reports.export_${kind}_hint`)}</div>
              </div>
            </a>
          ))}
        </div>
      </section>

      {reports.length === 0 ? (
        <div className="panel empty">
          <div className="empty-title">{t('reports.empty')}</div>
          <div>{t('reports.emptyHint')}</div>
        </div>
      ) : (
        <div style={{ display: 'flex', flexDirection: 'column', gap: 'var(--space-3)' }}>
          {reports.map((r) => {
            const open = expanded === r.id
            return (
              <div key={r.id} className="incident">
                <div className="incident-head" onClick={() => setExpanded(open ? null : r.id)}>
                  <div style={{ display: 'flex', gap: 'var(--space-3)', minWidth: 0 }}>
                    {open
                      ? <ChevronDown size={16} style={{ marginBlockStart: 3, flexShrink: 0 }} />
                      : <ChevronRight size={16} style={{ marginBlockStart: 3, flexShrink: 0 }} />}
                    <div style={{ minWidth: 0 }}>
                      <div className="incident-title">
                        {t('reports.windowHours', { count: r.window_hours })} · {new Date(r.period_end).toLocaleString()}
                      </div>
                      <div className="incident-meta">
                        <span>{relativeTime(r.generated_at, t, i18n.language)}</span>
                      </div>
                    </div>
                  </div>
                  <span className={`pill pill-${r.generated_by === 'llm' ? 'ok' : 'unknown'}`} style={{ flexShrink: 0 }}>
                    {r.generated_by === 'llm' ? t('common.generatedBy.llm') : t('common.generatedBy.fallback')}
                  </span>
                </div>

                {open && (
                  <div className="incident-body">
                    <div className="eyebrow" style={{ marginBlockEnd: 'var(--space-2)' }}>{t('reports.summary')}</div>
                    <div className="narrative">{ar ? r.summary_ar : r.summary_en}</div>

                    {r.highlights.length > 0 && (
                      <div style={{ marginBlockStart: 'var(--space-5)' }}>
                        <div className="eyebrow" style={{ marginBlockEnd: 'var(--space-2)' }}>{t('reports.highlights')}</div>
                        <ul className="report-highlights">
                          {r.highlights.map((h, i) => <li key={i}>{h}</li>)}
                        </ul>
                      </div>
                    )}

                    {(r.risk_outlook_en || r.risk_outlook_ar) && (
                      <div style={{ marginBlockStart: 'var(--space-5)' }}>
                        <div className="eyebrow" style={{
                          marginBlockEnd: 'var(--space-2)', display: 'flex',
                          alignItems: 'center', gap: 'var(--space-2)'
                        }}>
                          <TrendingUp size={13} color="var(--signal)" /> {t('reports.riskOutlook')}
                        </div>
                        <div className="narrative">{ar ? (r.risk_outlook_ar || r.risk_outlook_en) : r.risk_outlook_en}</div>
                      </div>
                    )}

                    <p className="stat-note" style={{ marginBlockStart: 'var(--space-4)' }}>
                      {t('reports.generatedNote')}
                    </p>
                  </div>
                )}
              </div>
            )
          })}
        </div>
      )}
    </>
  )
}
