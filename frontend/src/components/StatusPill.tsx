import { useTranslation } from 'react-i18next'
import { stateClass, severityClass } from '../lib/format'

export function StatePill({ state, live = false }: { state: string; live?: boolean }) {
  const { t } = useTranslation()
  const cls = stateClass(state)
  return (
    <span className={`pill pill-${cls}`}>
      <span className={`dot dot-${cls}${live && cls === 'crit' ? ' live' : ''}`} />
      {t(`common.state.${state}`, state)}
    </span>
  )
}

export function SeverityPill({ severity }: { severity: string }) {
  const { t } = useTranslation()
  return (
    <span className={`pill pill-${severityClass(severity)}`}>
      {t(`common.severity.${severity}`, severity)}
    </span>
  )
}
