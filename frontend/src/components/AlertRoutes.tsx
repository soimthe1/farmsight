import { useEffect, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Send, Trash2 } from 'lucide-react'
import { api, type AlertRoute, type AlertRouteIn, type Cluster } from '../lib/api'

/**
 * Alert routing: which incidents go to which team, over Teams, a webhook or
 * e-mail. Additive to the global notification settings - the operations
 * channel keeps getting everything; a route also sends an application's
 * incidents to the people who own it.
 */
const BLANK: AlertRouteIn = { name: '', cluster: null, match: '', min_severity: 'warning', channel: 'teams', target: '' }

export function AlertRoutes({ clusters, formOpen, onCloseForm, onCount }: {
  clusters: Cluster[]; formOpen: boolean; onCloseForm: () => void; onCount: (n: number) => void
}) {
  const { t } = useTranslation()
  const [routes, setRoutes] = useState<AlertRoute[]>([])
  const [form, setForm] = useState<AlertRouteIn>(BLANK)
  const [err, setErr] = useState('')
  const [test, setTest] = useState<{ ok: boolean; error: string | null } | null>(null)
  const [busy, setBusy] = useState(false)

  const load = () => api.alertRoutes().then((r) => { setRoutes(r); onCount(r.length) }).catch(() => undefined)
  useEffect(() => { load() }, [])
  useEffect(() => { if (formOpen) { setForm(BLANK); setErr(''); setTest(null) } }, [formOpen])

  const save = async () => {
    setBusy(true); setErr('')
    try {
      await api.createAlertRoute(form)
      onCloseForm(); load()
    } catch (e) { setErr((e as Error).message) } finally { setBusy(false) }
  }
  const sendTest = async () => {
    setBusy(true); setTest(null); setErr('')
    try { setTest(await api.testAlertRoute(form)) } catch (e) { setErr((e as Error).message) } finally { setBusy(false) }
  }
  const remove = (r: AlertRoute) => {
    if (window.confirm(t('routes.confirmDelete', { name: r.name }))) {
      api.deleteAlertRoute(r.id).then(load).catch((e) => setErr((e as Error).message))
    }
  }

  return (
    <>
      {formOpen && (
        <div className="panel" style={{ marginBlockEnd: 'var(--space-4)', padding: 'var(--space-4)' }}>
          <div className="field-row">
            <div className="field">
              <label>{t('routes.name')}</label>
              <input value={form.name} autoFocus placeholder={t('routes.namePlaceholder')}
                     onChange={(e) => setForm({ ...form, name: e.target.value })} />
            </div>
            <div className="field">
              <label>{t('routes.channel')}</label>
              <select value={form.channel}
                      onChange={(e) => setForm({ ...form, channel: e.target.value as AlertRouteIn['channel'] })}>
                <option value="teams">{t('routes.ch_teams')}</option>
                <option value="webhook">{t('routes.ch_webhook')}</option>
                <option value="email">{t('routes.ch_email')}</option>
              </select>
            </div>
          </div>
          <div className="field">
            <label>{form.channel === 'email' ? t('routes.recipients') : t('routes.url')}</label>
            <input className="mono ltr" value={form.target}
                   placeholder={form.channel === 'email' ? 'web-team@example.com, oncall@example.com' : 'https://...'}
                   onChange={(e) => setForm({ ...form, target: e.target.value })} />
            <span className="field-hint">{t(`routes.hint_${form.channel}`)}</span>
          </div>
          <div className="field-row">
            <div className="field">
              <label>{t('routes.cluster')}</label>
              <select value={form.cluster || ''} onChange={(e) => setForm({ ...form, cluster: e.target.value || null })}>
                <option value="">{t('routes.anyCluster')}</option>
                {clusters.map((c) => <option key={c.id} value={c.slug}>{c.name}</option>)}
              </select>
            </div>
            <div className="field">
              <label>{t('routes.minSeverity')}</label>
              <select value={form.min_severity}
                      onChange={(e) => setForm({ ...form, min_severity: e.target.value as AlertRouteIn['min_severity'] })}>
                <option value="info">{t('severity.info')}</option>
                <option value="warning">{t('severity.warning')}</option>
                <option value="critical">{t('severity.critical')}</option>
              </select>
            </div>
          </div>
          <div className="field">
            <label>{t('routes.match')}</label>
            <input value={form.match || ''} placeholder={t('routes.matchPlaceholder')}
                   onChange={(e) => setForm({ ...form, match: e.target.value })} />
            <span className="field-hint">{t('routes.matchHint')}</span>
          </div>
          {err && <div className="login-error">{err}</div>}
          {test && (
            <div className={`pill pill-${test.ok ? 'ok' : 'crit'}`} style={{ marginBlockEnd: 'var(--space-3)' }}>
              {test.ok ? t('routes.testOk') : t('routes.testFailed', { error: test.error })}
            </div>
          )}
          <div className="inline-row">
            <button className="btn" disabled={busy || !form.target} onClick={sendTest}>
              <Send size={13} /> {t('routes.test')}
            </button>
            <button className="btn btn-primary" disabled={busy || !form.name || !form.target} onClick={save}>
              {t('routes.save')}
            </button>
            <button className="btn btn-ghost" onClick={onCloseForm}>{t('setup.cancel')}</button>
          </div>
        </div>
      )}

      {!formOpen && err && <div className="login-error">{err}</div>}
      {routes.length === 0 ? <div className="empty">{t('routes.none')}</div> : (
        <table className="table">
          <thead>
            <tr>
              <th>{t('routes.name')}</th><th>{t('routes.channel')}</th><th>{t('routes.filters')}</th>
              <th>{t('routes.target')}</th><th />
            </tr>
          </thead>
          <tbody>
            {routes.map((r) => (
              <tr key={r.id}>
                <td>{r.name}</td>
                <td>{t(`routes.ch_${r.channel}`)}</td>
                <td className="dim">
                  {[r.cluster || t('routes.anyCluster'), `≥ ${t(`severity.${r.min_severity}`)}`, r.match && `“${r.match}”`]
                    .filter(Boolean).join(' · ')}
                </td>
                <td className="mono ltr dim">{r.target}</td>
                <td className="row-actions">
                  <button className="btn btn-ghost btn-sm" title={t('setup.delete')} onClick={() => remove(r)}>
                    <Trash2 size={13} />
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </>
  )
}
