import { useEffect, useMemo, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { ShieldCheck, ShieldAlert, ShieldX, CalendarClock, AlertTriangle, X } from 'lucide-react'
import { api, type CertificateReport, type CertificateRow } from '../lib/api'
import { Tile } from '../components/Tile'
import { relativeTime } from '../lib/format'
import { useClusterScope } from '../lib/clusterScope'

/**
 * Certificates, worst first.
 *
 * One list, and no filter is applied until the reader asks for one: the
 * question this page exists to answer is "what is about to break, and why",
 * and a control that has to be operated before an answer appears is a tax on
 * everybody who just wanted to look. The ordering does the work by default -
 * anything needing attention is already at the top.
 *
 * The summary tiles are the exception, and they earn it by coming after the
 * answer rather than before it. A tile reading "1 critical issue" that cannot
 * be followed is a dead end; clicking it narrows the list to exactly what it
 * counted. Clicking it again, or the total, puts the whole list back.
 */
type Filter = null | 'expiring' | 'expired' | 'critical'

export function Certificates() {
  const { t, i18n } = useTranslation()
  // Every figure on this page answers for the cluster in scope.
  const { param } = useClusterScope()
  const [report, setReport] = useState<CertificateReport | null>(null)
  const [filter, setFilter] = useState<Filter>(null)

  useEffect(() => {
    const load = () => api.certificates(undefined, param).then(setReport).catch(() => null)
    load()
    const id = setInterval(load, 60000)
    return () => clearInterval(id)
  }, [param])

  // The predicates are the same ones the API counts with, so a tile and the
  // list it opens can never disagree about what they are describing.
  const shown = useMemo(() => {
    const all = report?.certificates || []
    if (filter === 'expiring') {
      return all.filter((c) => c.days_left != null && c.days_left >= 0 && c.days_left <= 30)
    }
    if (filter === 'expired') return all.filter((c) => c.days_left != null && c.days_left < 0)
    if (filter === 'critical') {
      return all.filter((c) => c.issues.some((i) => i.severity === 'critical'))
    }
    return all
  }, [report, filter])

  if (!report) return <div className="empty">{t('common.loading')}</div>

  const toggle = (next: Exclude<Filter, null>) =>
    setFilter((current) => (current === next ? null : next))

  return (
    <>
      <div className="page-head">
        <div>
          <h1>{t('certs.title')}</h1>
          <div className="page-sub">{t('certs.subtitle')}</div>
        </div>
      </div>

      {report.certificates.length === 0 ? (
        <div className="panel empty">
          <div className="empty-title">{t('certs.empty')}</div>
          <div>{report.note}</div>
        </div>
      ) : (
        <>
          <div className="grid grid-4" style={{ marginBlockEnd: 'var(--space-5)' }}>
            <Tile icon={ShieldCheck} tone="ok" label={t('certs.total')}
                  value={report.certificates.length}
                  active={filter === null} onClick={() => setFilter(null)} />
            <Tile icon={CalendarClock} tone={report.expiring_30 > 0 ? 'warn' : 'ok'}
                  label={t('certs.expiring30')} value={report.expiring_30}
                  active={filter === 'expiring'} onClick={() => toggle('expiring')} />
            <Tile icon={ShieldX} tone={report.expired > 0 ? 'crit' : 'ok'}
                  label={t('certs.expired')} value={report.expired}
                  active={filter === 'expired'} onClick={() => toggle('expired')} />
            <Tile icon={ShieldAlert} tone={report.critical_issues > 0 ? 'crit' : 'ok'}
                  label={t('certs.criticalIssues')} value={report.critical_issues}
                  active={filter === 'critical'} onClick={() => toggle('critical')} />
          </div>

          <div className="panel">
            {filter && (
              <div className="panel-head filter-bar">
                {/* Counted in certificates, not in issues. The critical tile
                    counts issues and one certificate can carry several, so
                    echoing its figure here would look like the list had lost
                    rows. */}
                <span className="panel-title">
                  {t('certs.showing', {
                    shown: shown.length, total: report.certificates.length
                  })}
                </span>
                <button className="btn btn-ghost btn-sm" onClick={() => setFilter(null)}>
                  <X size={13} /> {t('certs.clearFilter')}
                </button>
              </div>
            )}
            <div className="panel-body cert-list">
              {shown.length === 0 ? (
                <div className="empty">{t('certs.noneMatch')}</div>
              ) : shown.map((c) => (
                <Card key={`${c.hostname}-${c.thumbprint}`} cert={c}
                      when={c.not_after ? relativeTime(c.not_after, t, i18n.language) : '—'} />
              ))}
            </div>
          </div>
        </>
      )}
    </>
  )
}

function Card({ cert, when }: { cert: CertificateRow; when: string }) {
  const { t } = useTranslation()
  const tone = cert.severity === 'critical' ? 'crit'
    : cert.severity === 'warning' ? 'warn'
    : cert.severity === 'info' ? 'info' : 'ok'

  return (
    <div className={`cert-card sev-${cert.severity}`}>
      <div className="cert-head">
        <span className={`tile-icon ${tone}`}>
          {cert.severity === 'ok' ? <ShieldCheck size={16} /> : <ShieldAlert size={16} />}
        </span>
        <div style={{ flex: 1, minWidth: 0 }}>
          <div className="cert-name">
            {/* A missing certificate has no subject to name it by, so the
                thumbprint the binding asked for is the only identity it has -
                and that is exactly what somebody needs to go and look for. */}
            {cert.installed
              ? (cert.common_name || cert.subject || cert.thumbprint)
              : t('certs.notInstalledTitle')}
            {!cert.installed && (
              <span className="pill pill-crit" style={{ marginInlineStart: 'var(--space-2)' }}>
                {t('certs.notInstalled')}
              </span>
            )}
          </div>
          <div className="cert-meta">
            <span className="mono">{cert.hostname}</span>
            {!cert.installed && <span className="mono">{cert.thumbprint}</span>}
            {cert.sites.length > 0 && <span>{cert.sites.join(', ')}</span>}
            {cert.issuer && <span>{t('certs.issuedBy')} {shortIssuer(cert.issuer)}</span>}
          </div>
        </div>
        <div className="cert-expiry">
          <span className={`cert-days ${daysTone(cert.days_left)}`}>
            {cert.days_left == null ? '—' : t('certs.days', { count: cert.days_left })}
          </span>
          <span className="stat-note">{cert.installed ? when : '—'}</span>
        </div>
      </div>

      {/* The facts a reader would otherwise open certlm.msc to find. */}
      <div className="cert-facts">
        {cert.dns_names.length > 0 && (
          <span className="cert-fact mono">{cert.dns_names.slice(0, 3).join(', ')}
            {cert.dns_names.length > 3 ? ` +${cert.dns_names.length - 3}` : ''}</span>
        )}
        {cert.signature && <span className="cert-fact">{cert.signature}</span>}
        {cert.key_size && <span className="cert-fact">{cert.key_size}-bit</span>}
        {cert.self_signed && <span className="pill pill-warn">{t('certs.selfSigned')}</span>}
        {cert.chain_ok === false && <span className="pill pill-crit">{t('certs.chainBroken')}</span>}
      </div>

      {cert.issues.length > 0 && (
        <div className="cert-issues">
          {cert.issues.map((issue, i) => (
            <div key={i} className={`cert-issue sev-${issue.severity}`}>
              <AlertTriangle size={13} />
              <div>
                <div className="cert-issue-title">{issue.title}</div>
                <div className="cert-issue-detail">{issue.detail}</div>
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  )
}

/** Colours the days figure by expiry only, and only when expiry is the
 *  problem. A comfortable date printed in green beside a card flagged critical
 *  for a broken chain reads as a contradiction - the number is about time, so
 *  it stays neutral unless time is what is wrong. */
function daysTone(days: number | null): string {
  if (days == null) return ''
  if (days <= 14) return 'crit'
  if (days <= 30) return 'warn'
  return ''
}

/** Issuer DNs are long and mostly boilerplate; the CN is the part that identifies it. */
function shortIssuer(issuer: string): string {
  const match = /CN\s*=\s*([^,]+)/.exec(issuer)
  return (match ? match[1] : issuer).trim()
}
