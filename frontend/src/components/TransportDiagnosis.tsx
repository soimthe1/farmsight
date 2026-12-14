import { useTranslation } from 'react-i18next'
import { CheckCircle2, XCircle, MinusCircle, Wand2 } from 'lucide-react'
import type { Diagnosis } from '../lib/api'
import { CommandBlock } from './CollectionHint'

/**
 * The transport probe's report.
 *
 * `CollectionHint` answers "what might be wrong" from an error string, which
 * is all that is available when nothing was tested. This answers "what is
 * wrong", because every line of it was measured against the node: which ports
 * answered, what the listener said it accepts before any credential was sent,
 * and the exact result of each authentication attempt.
 *
 * The attempt table is deliberately shown in full rather than summarised. An
 * operator looking at a hardened production node does not want a verdict they
 * have to take on trust - they want the evidence, in a form they can paste to
 * whoever owns the Group Policy that caused it.
 */
function verdictTone(code: string): 'ok' | 'warn' | 'crit' {
  if (code === 'ok') return 'ok'
  if (code === 'settings_wrong' || code === 'envelope_too_small') return 'warn'
  return 'crit'
}

function transportLabel(a: { auth: string; port: number; ssl: boolean; encryption: string }) {
  return `${a.auth.toUpperCase()} · ${a.ssl ? 'https' : 'http'}:${a.port} · ${a.encryption}`
}

export function TransportDiagnosis({
  report, onApply, applying
}: {
  report: Diagnosis
  /** Absent when there is nothing to apply to yet - the node has not been
   *  created, or the caller does not own its settings. */
  onApply?: (settings: NonNullable<Diagnosis['verdict']['recommend']>) => void
  applying?: boolean
}) {
  const { t } = useTranslation()
  const v = report.verdict
  const tone = verdictTone(v.code)
  const listener = report.http.find((h) => h.is_winrm)

  return (
    <div className="panel" style={{ borderColor: `var(--${tone === 'ok' ? 'ok' : tone === 'warn' ? 'warn' : 'crit'})` }}>
      <div className="panel-head">
        <span className="panel-title">{t('diag.title')}</span>
        <span className={`pill pill-${tone}`}>{t(`diag.code.${v.code}`, v.code)}</span>
      </div>
      <div className="panel-body">
        <p style={{ marginBlockStart: 0 }}>{v.cause}</p>
        <p style={{ color: 'var(--text-muted)' }}>{v.fix}</p>

        {/* ---- what the probe proved works, and the one-click application --- */}
        {v.recommend && (
          <div className="diag-recommend">
            <div>
              <div className="eyebrow">{t('diag.working')}</div>
              <div className="mono" dir="ltr">{transportLabel({
                auth: v.recommend.winrm_auth, port: v.recommend.winrm_port,
                ssl: v.recommend.winrm_use_ssl, encryption: v.recommend.encryption
              })}</div>
            </div>
            {onApply && (
              <button className="btn btn-primary btn-sm" type="button" disabled={applying}
                      onClick={() => onApply(v.recommend!)}>
                <Wand2 size={13} /> {applying ? t('diag.applying') : t('diag.apply')}
              </button>
            )}
          </div>
        )}

        <CommandBlock commands={v.commands} />

        {/* ---- what answered on each port ---------------------------------- */}
        <div className="eyebrow" style={{ marginBlockStart: 'var(--space-4)' }}>{t('diag.listener')}</div>
        <ul className="tight-list">
          {report.ports.map((p) => {
            const h = report.http.find((x) => x.port === p.port)
            return (
              <li key={`${p.port}-${p.ssl}`}>
                <span className="mono" dir="ltr">{p.ssl ? 'https' : 'http'}:{p.port}</span>{' '}
                {!p.open ? t('diag.portClosed')
                  : h?.is_winrm ? t('diag.portWinrm', { ms: p.latency_ms })
                  : h?.reached ? t('diag.portOther', { status: h.status ?? '—', server: h.server || '—' })
                  : t('diag.portOpenNoAnswer')}
              </li>
            )
          })}
        </ul>

        {/* The single most useful fact in the report, and it costs no
            credential: the server naming the mechanisms it will accept. */}
        {listener && listener.auth_schemes.length > 0 && (
          <div className="stat-note">
            {t('diag.offered')}{' '}
            <span className="mono" dir="ltr">{listener.auth_schemes.join(', ')}</span>
          </div>
        )}

        {/* ---- the evidence ----------------------------------------------- */}
        {report.attempts.length > 0 && (
          <>
            <div className="eyebrow" style={{ marginBlockStart: 'var(--space-4)' }}>
              {t('diag.attempts', { tried: report.attempts.length, planned: report.attempts_planned })}
            </div>
            <table className="table diag-table">
              <thead>
                <tr>
                  <th>{t('diag.colTransport')}</th>
                  <th>{t('diag.colResult')}</th>
                  <th className="num">{t('diag.colMs')}</th>
                </tr>
              </thead>
              <tbody>
                {report.attempts.map((a, i) => (
                  <tr key={i}>
                    <td className="mono" dir="ltr">{transportLabel(a)}</td>
                    <td>
                      <span className="inline-row">
                        {a.ok ? <CheckCircle2 size={13} color="var(--ok)" /> : <XCircle size={13} color="var(--crit)" />}
                        <span>{a.ok ? t('diag.succeeded')
                          : t(`diag.err.${a.error_class}`, a.error_class || 'unknown')}</span>
                      </span>
                      {!a.ok && a.error && (
                        <div className="stat-note mono" dir="ltr" style={{ whiteSpace: 'normal' }}>{a.error}</div>
                      )}
                    </td>
                    <td className="num" dir="ltr">{a.duration_ms}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </>
        )}

        {/* ---- the failure that only ever shows up on real collection ------ */}
        {report.payload && (
          <div className="inline-row" style={{ marginBlockStart: 'var(--space-3)' }}>
            {report.payload.ok ? <CheckCircle2 size={13} color="var(--ok)" />
              : <MinusCircle size={13} color="var(--warn)" />}
            <span className="stat-note">
              {report.payload.ok
                ? t('diag.payloadOk', { kb: Math.round(report.payload.tested_bytes / 1024) })
                : t('diag.payloadFailed', { kb: Math.round(report.payload.tested_bytes / 1024) })}
            </span>
          </div>
        )}

        <div className="stat-note" style={{ marginBlockStart: 'var(--space-3)' }}>
          {t('diag.tookMs', { ms: report.duration_ms })}
        </div>
      </div>
    </div>
  )
}
