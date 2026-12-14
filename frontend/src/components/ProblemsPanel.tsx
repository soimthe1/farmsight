import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { useNavigate } from 'react-router-dom'
import { CircleCheck, ChevronDown, ChevronRight, ArrowRight } from 'lucide-react'
import type { Problem } from '../lib/api'
import { CollectionHint } from './CollectionHint'

const TONE: Record<Problem['severity'], string> = { critical: 'crit', warning: 'warn', info: 'info' }

/**
 * Everything wrong with the monitoring itself, worst first: what, where, and
 * what to change. Built server-side from the collector's own records, the
 * node's collection report, the dependency probes, the settings check and the
 * log files - facts that used to need a shell on the server to find.
 */
export function ProblemsPanel({ problems }: { problems: Problem[] }) {
  const { t } = useTranslation()
  const [filter, setFilter] = useState<'all' | Problem['area']>('all')
  const areas = [...new Set(problems.map((p) => p.area))]
  const shown = filter === 'all' ? problems : problems.filter((p) => p.area === filter)
  const crit = problems.filter((p) => p.severity === 'critical').length
  const warn = problems.filter((p) => p.severity === 'warning').length

  return (
    <div className="panel" style={{ marginBlockEnd: 'var(--space-5)' }}>
      <div className="panel-head">
        <span className="panel-title">{t('prob.title')}</span>
        <span className="stat-note">
          {problems.length === 0 ? t('prob.none') : t('prob.summary', { crit, warn })}
        </span>
      </div>
      <div className="panel-body">
        {problems.length === 0 ? (
          <div className="notice notice-ok">
            <CircleCheck size={15} />
            <div><p>{t('prob.noneDetail')}</p></div>
          </div>
        ) : (
          <>
            {areas.length > 1 && (
              <div className="chip-tabs" style={{ marginBlockEnd: 'var(--space-4)' }}>
                {(['all', ...areas] as const).map((a) => (
                  <button key={a} type="button" className={`chip-tab${filter === a ? ' active' : ''}`}
                          onClick={() => setFilter(a)}>
                    {t(`prob.area.${a}`)}
                    {a !== 'all' && ` (${problems.filter((p) => p.area === a).length})`}
                  </button>
                ))}
              </div>
            )}
            <table className="table">
              <thead>
                <tr>
                  <th>{t('prob.severity')}</th>
                  <th>{t('prob.where')}</th>
                  <th>{t('prob.what')}</th>
                  <th />
                </tr>
              </thead>
              <tbody>
                {shown.map((p, i) => <ProblemRow key={`${p.where}-${p.title}-${i}`} problem={p} />)}
              </tbody>
            </table>
          </>
        )}
      </div>
    </div>
  )
}

function ProblemRow({ problem: p }: { problem: Problem }) {
  const { t } = useTranslation()
  const navigate = useNavigate()
  // Criticals open by default: they are the ones somebody came here for.
  const [open, setOpen] = useState(p.severity === 'critical')

  function go() {
    if (!p.link) return
    if (p.link.startsWith('#')) {
      document.getElementById(p.link.slice(1))?.scrollIntoView({ behavior: 'smooth' })
    } else {
      navigate(p.link)
    }
  }

  return (
    <>
      <tr onClick={() => setOpen((v) => !v)} style={{ cursor: 'pointer' }}>
        <td><span className={`pill pill-${TONE[p.severity]}`}>{t(`prob.sev.${p.severity}`)}</span></td>
        <td>
          <div className="mono">{p.where}</div>
          <div className="stat-note">{t(`prob.area.${p.area}`)}</div>
        </td>
        <td style={{ color: 'var(--text-primary)' }}>{p.title}</td>
        <td>{open ? <ChevronDown size={15} /> : <ChevronRight size={15} />}</td>
      </tr>
      {open && (
        <tr>
          <td colSpan={4} style={{ background: 'var(--bg-inset)' }}>
            {p.detail && <p className="mono" style={{ margin: 0, whiteSpace: 'pre-wrap' }}>{p.detail}</p>}
            {p.fix && (
              <p style={{ marginBlock: 'var(--space-3) 0' }}>
                <strong>{t('prob.fix')}:</strong> {p.fix}
              </p>
            )}
            {p.hint && (
              <div style={{ marginBlockStart: 'var(--space-4)' }}>
                <CollectionHint hint={p.hint} />
              </div>
            )}
            {p.link && (
              <button type="button" className="btn btn-sm" style={{ marginBlockStart: 'var(--space-4)' }}
                      onClick={go}>
                {p.link.startsWith('#') ? t('prob.openLogs') : t('prob.openNode')} <ArrowRight size={13} />
              </button>
            )}
          </td>
        </tr>
      )}
    </>
  )
}
