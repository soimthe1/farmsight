import { useTranslation } from 'react-i18next'

interface Props {
  hours: number
  onChange: (hours: number) => void
  options?: number[]
}

export function TimeRange({ hours, onChange, options = [1, 6, 24, 72, 168] }: Props) {
  const { t } = useTranslation()
  return (
    <select className="time-range" value={hours}
            onChange={(e) => onChange(Number(e.target.value))}
            aria-label={t('common.lastHours', { count: hours })}>
      {options.map((h) => (
        <option key={h} value={h}>
          {h === 1 ? t('common.lastHour') : t('common.lastHours', { count: h })}
        </option>
      ))}
    </select>
  )
}
