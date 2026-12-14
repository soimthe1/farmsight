import { useEffect, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { ExternalLink } from 'lucide-react'
import { api, type PublicSettings } from '../lib/api'

/**
 * Grafana is embedded rather than reimplemented. The React views answer "what
 * is wrong and what should I do"; Grafana answers "show me the exact series".
 * Rebuilding that second job would be months of work for a worse result.
 */
export function Dashboards() {
  const { t, i18n } = useTranslation()
  const [settings, setSettings] = useState<PublicSettings | null>(null)

  useEffect(() => { api.publicSettings().then(setSettings).catch(() => undefined) }, [])

  if (!settings) return <div className="empty">{t('common.loading')}</div>
  if (!settings.grafana.enabled) return <div className="panel empty">{t('dashboards.disabled')}</div>

  const base = settings.grafana.embed_base.replace(/\/$/, '')
  const uid = settings.grafana.default_dashboard_uid
  const theme = 'dark'
  const src = `${base}/d/${uid}/farmsight-overview?orgId=1&kiosk=tv&theme=${theme}`

  return (
    <>
      <div className="page-head">
        <div>
          <h1>{t('dashboards.title')}</h1>
          <div className="page-sub">{t('dashboards.subtitle')}</div>
        </div>
        <a className="btn" href={src.replace('&kiosk=tv', '')} target="_blank" rel="noreferrer">
          <ExternalLink size={14} /> {t('dashboards.openInGrafana')}
        </a>
      </div>

      {/* dir=ltr on the frame: Grafana's own layout is LTR, and forcing RTL on
          an embedded app produces a mirrored mess rather than a translation. */}
      <iframe className="embed-frame" src={src} title={t('dashboards.title')} dir="ltr" />
    </>
  )
}
