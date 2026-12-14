import { useEffect, useMemo, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { CalendarClock, Copy, Download, Server, ShieldAlert, ShieldCheck, ShieldX, Globe } from 'lucide-react'
import { api, type LifecycleReport, type PostureCheck, type PostureFinding, type SecurityPosture } from '../lib/api'
import { Tile } from '../components/Tile'
import { Tabs } from '../components/Tabs'
import { useClusterScope } from '../lib/clusterScope'

/**
 * Security posture: what a scanner or an auditor would find, found first.
 *
 * Graded from data already collected - SCHANNEL settings, applicationHost
 * and web.config, pool identities, certificates, and the headers users
 * actually receive - with the exact command that fixes each failure. Failing
 * findings come first; passing ones are collapsed so the page reads as a
 * to-do list rather than a compliance wall.
 */
type View = 'findings' | 'servers' | 'urls' | 'lifecycle'

export function Security() {
  const { t, i18n } = useTranslation()
  const ar = i18n.language === 'ar'
  const { param } = useClusterScope()
  const [data, setData] = useState<SecurityPosture | null>(null)
  const [view, setView] = useState<View>('findings')
  const [showPassing, setShowPassing] = useState(false)
  const [life, setLife] = useState<LifecycleReport | null>(null)

  useEffect(() => { api.lifecycle(param).then(setLife).catch(() => null) }, [param])

  useEffect(() => {
    const load = () => api.securityPosture(param).then(setData).catch(() => null)
    load()
    const id = setInterval(load, 120000)
    return () => clearInterval(id)
  }, [param])

  const findings = useMemo(() => {
    const all = data?.findings || []
    return showPassing ? all : all.filter((f) => f.failing.length > 0)
  }, [data, showPassing])

  if (!data) return <div className="empty">{t('common.loading')}</div>
  const gradeTone = data.grade === 'A' || data.grade === 'B' ? 'ok' : data.grade === 'C' ? 'warn' : data.grade === '-' ? 'plain' : 'crit'

  return (
    <>
      <div className="page-head">
        <div>
          <h1>{t('sec.title')}</h1>
          <div className="page-sub">{t('sec.subtitle')}</div>
        </div>
        <a className="btn" target="_blank" rel="noopener"
           href={api.exportUrl('security', { days: 30, lang: i18n.language, cluster: param })}>
          <Download size={14} /> {t('sec.export')}
        </a>
      </div>

      <div className="grid grid-4" style={{ marginBlockEnd: 'var(--space-5)' }}>
        <Tile icon={ShieldCheck} tone={gradeTone} label={t('sec.grade')}
              value={<span className="grade-badge">{data.grade}</span>}
              foot={data.score != null ? t('sec.score', { score: data.score }) : undefined} />
        <Tile icon={ShieldX} tone={data.critical ? 'crit' : 'ok'} label={t('sec.critical')} value={data.critical} />
        <Tile icon={ShieldAlert} tone={data.failed ? 'warn' : 'ok'} label={t('sec.failed')} value={data.failed} />
        <Tile icon={ShieldCheck} tone="ok" label={t('sec.passed')} value={data.passed} />
      </div>

      <div style={{ marginBlockEnd: 'var(--space-4)' }}>
        <Tabs active={view} onChange={(id) => setView(id as View)} tabs={[
          { id: 'findings', label: t('sec.view_findings'), count: data.findings.filter((f) => f.failing.length).length },
          { id: 'servers', label: t('sec.view_servers'), count: data.nodes.length },
          { id: 'urls', label: t('sec.view_urls'), count: data.urls.length },
          { id: 'lifecycle', label: t('life.tab'), count: life ? life.counts.eol + life.counts.ending : undefined }
        ]} />
      </div>

      {view === 'findings' && (
        <section className="panel">
          <div className="panel-head">
            <span className="panel-title">{t('sec.findings')}</span>
            <label className="inline-row stat-note" style={{ marginInlineStart: 'auto' }}>
              <input type="checkbox" checked={showPassing} onChange={(e) => setShowPassing(e.target.checked)} />
              {t('sec.showPassing')}
            </label>
          </div>
          <div className="panel-body posture-list">
            {findings.length === 0
              ? <div className="empty">{data.score == null ? t('sec.noData') : t('sec.allPass')}</div>
              : findings.map((f) => <FindingRow key={f.id} f={f} ar={ar} />)}
          </div>
        </section>
      )}

      {view === 'servers' && (
        <div className="posture-list">
          {data.nodes.length === 0 && <div className="panel empty">{t('sec.noData')}</div>}
          {data.nodes.map((n) => (
            <section key={n.node_id} className="panel">
              <div className="panel-head">
                <span className="panel-title"><Server size={14} /> {n.hostname}</span>
                <span className="stat-note">{n.os_version}{n.iis_version ? ` · IIS ${n.iis_version}` : ''}</span>
                <span className={`grade-badge small tone-${toneOf(n.grade)}`} style={{ marginInlineStart: 'auto' }}>{n.grade}</span>
                <span className="stat-note">{n.score != null ? t('sec.score', { score: n.score }) : ''}</span>
              </div>
              <div className="panel-body posture-list">
                {n.checks.filter((c) => showPassing || c.status !== 'pass').map((c) => <CheckRow key={c.id} c={c} ar={ar} />)}
              </div>
            </section>
          ))}
        </div>
      )}

      {view === 'urls' && (
        <div className="posture-list">
          {data.urls.length === 0 && <div className="panel empty">{t('sec.noUrls')}</div>}
          {data.urls.map((u) => (
            <section key={u.url} className="panel">
              <div className="panel-head">
                <span className="panel-title"><Globe size={14} /> {u.name}</span>
                <span className="mono stat-note ltr">{u.url}</span>
                <span className={`grade-badge small tone-${toneOf(u.grade)}`} style={{ marginInlineStart: 'auto' }}>{u.grade}</span>
              </div>
              <div className="panel-body posture-list">
                {u.checks.map((c) => <CheckRow key={c.id} c={c} ar={ar} />)}
              </div>
            </section>
          ))}
        </div>
      )}
      {view === 'lifecycle' && <Lifecycle data={life} cluster={param} />}
    </>
  )
}

const LIFE_TONE = { eol: 'crit', ending: 'warn', extended: 'info', supported: 'ok', unknown: 'unknown' } as const

function Lifecycle({ data, cluster }: { data: LifecycleReport | null; cluster?: string }) {
  const { t, i18n } = useTranslation()
  const [showSupported, setShowSupported] = useState(false)
  if (!data) return <div className="panel empty">{t('common.loading')}</div>
  const rows = data.items.filter((i) => showSupported || i.status !== 'supported')
  return (
    <>
      <div className="grid grid-4" style={{ marginBlockEnd: 'var(--space-4)' }}>
        <Tile icon={CalendarClock} tone={data.counts.eol ? 'crit' : 'ok'} label={t('life.eol')} value={data.counts.eol} />
        <Tile icon={CalendarClock} tone={data.counts.ending ? 'warn' : 'ok'} label={t('life.ending')} value={data.counts.ending} />
        <Tile icon={CalendarClock} tone="plain" label={t('life.extended')} value={data.counts.extended} />
        <Tile icon={CalendarClock} tone="ok" label={t('life.supported')} value={data.counts.supported} />
      </div>
      <section className="panel">
        <div className="panel-head">
          <span className="panel-title">{t('life.title')}</span>
          <label className="inline-row stat-note" style={{ marginInlineStart: 'auto' }}>
            <input type="checkbox" checked={showSupported} onChange={(e) => setShowSupported(e.target.checked)} />
            {t('life.showSupported')}
          </label>
          <a className="btn" target="_blank" rel="noopener"
             href={api.exportUrl('lifecycle', { days: 30, lang: i18n.language, cluster })}>
            <Download size={14} /> {t('life.export')}
          </a>
        </div>
        {rows.length === 0 ? (
          <div className="empty">{data.items.length ? t('life.allSupported') : t('life.noData')}</div>
        ) : (
          <table>
            <thead>
              <tr><th>{t('life.status')}</th><th>{t('life.product')}</th><th>{t('life.where')}</th>
                  <th>{t('life.ends')}</th><th>{t('life.advice')}</th></tr>
            </thead>
            <tbody>
              {rows.map((i, n) => (
                <tr key={n}>
                  <td><span className={`pill pill-${LIFE_TONE[i.status]}`}>{t(`life.${i.status}`)}</span></td>
                  <td><b>{i.product}</b> <span className="mono">{i.version}</span></td>
                  <td className="mono ltr">{i.app ? `${i.host} · ${i.app}` : i.host}</td>
                  <td className="num">
                    {i.end || '—'}
                    {i.days_left != null && i.days_left >= 0 && i.status !== 'supported' &&
                      <div className="stat-note">{t('life.daysLeft', { count: i.days_left })}</div>}
                  </td>
                  <td style={{ color: 'var(--text-muted)' }}>{t(`life.advice_${i.kind}`)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
        <div className="panel-body stat-note">{t('life.note')}</div>
      </section>
    </>
  )
}

function toneOf(grade: string) {
  return grade === 'A' || grade === 'B' ? 'ok' : grade === 'C' ? 'warn' : grade === '-' ? 'unknown' : 'crit'
}

function sevPill(severity: string, t: (k: string) => string) {
  const tone = severity === 'critical' ? 'crit' : severity === 'warning' ? 'warn' : 'info'
  return <span className={`pill pill-${tone}`}>{t(`severity.${severity}`)}</span>
}

function Fix({ command }: { command: string }) {
  const { t } = useTranslation()
  const [copied, setCopied] = useState(false)
  return (
    <div className="posture-fix">
      <code className="ltr">{command}</code>
      <button className="btn btn-ghost btn-sm" title={t('sec.copy')} onClick={() => {
        navigator.clipboard?.writeText(command).then(() => { setCopied(true); setTimeout(() => setCopied(false), 1500) })
      }}>
        <Copy size={13} /> {copied ? t('sec.copied') : ''}
      </button>
    </div>
  )
}

function FindingRow({ f, ar }: { f: PostureFinding; ar: boolean }) {
  const { t } = useTranslation()
  const failing = f.failing.length > 0
  return (
    <div className={`posture-row ${failing ? `sev-${f.severity}` : 'pass'}`}>
      <div className="posture-head">
        {failing ? sevPill(f.severity, t) : <span className="pill pill-ok">{t('sec.pass')}</span>}
        <span className="posture-cat">{f.category}</span>
        <strong>{ar ? f.title_ar : f.title_en}</strong>
      </div>
      {failing && (
        <div className="stat-note">
          {t('sec.failingOn', { count: f.failing.length })}: <span className="mono">{f.failing.slice(0, 10).join(', ')}
          {f.failing.length > 10 ? ` +${f.failing.length - 10}` : ''}</span>
        </div>
      )}
      {failing && f.remediation && <Fix command={f.remediation} />}
    </div>
  )
}

function CheckRow({ c, ar }: { c: PostureCheck; ar: boolean }) {
  const { t } = useTranslation()
  return (
    <div className={`posture-row ${c.status === 'fail' ? `sev-${c.severity}` : c.status}`}>
      <div className="posture-head">
        {c.status === 'fail' ? sevPill(c.severity, t)
          : <span className={`pill pill-${c.status === 'pass' ? 'ok' : 'unknown'}`}>{t(`sec.${c.status}`)}</span>}
        <span className="posture-cat">{c.category}</span>
        <strong>{ar ? c.title_ar : c.title_en}</strong>
      </div>
      <div className="stat-note ltr-detail">{c.detail}</div>
      {c.remediation && <Fix command={c.remediation} />}
    </div>
  )
}
