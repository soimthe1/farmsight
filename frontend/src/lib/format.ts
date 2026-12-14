import type { TFunction } from 'i18next'

export function relativeTime(iso: string | null, t: TFunction, locale: string): string {
  if (!iso) return t('nodes.never')
  const diffMs = Date.now() - new Date(iso).getTime()
  const future = diffMs < 0
  const mins = Math.abs(Math.round(diffMs / 60000))

  let span: string
  if (mins < 60) span = t('common.minutes', { count: mins })
  else if (mins < 1440) span = t('common.hours', { count: Math.round(mins / 60) })
  else span = t('common.days', { count: Math.round(mins / 1440) })

  return future ? t('common.in', { time: span }) : t('common.ago', { time: span })
}

export function severityClass(severity: string): string {
  if (severity === 'critical') return 'crit'
  if (severity === 'warning') return 'warn'
  return 'info'
}

export function stateClass(state: string): string {
  if (state === 'healthy') return 'ok'
  if (state === 'degraded') return 'warn'
  if (state === 'critical' || state === 'unreachable') return 'crit'
  return 'unknown'
}

/** Locale-aware number formatting. Arabic uses Western digits here on purpose:
 *  operators read these alongside hostnames and log output, and mixing digit
 *  systems in a single view causes more misreads than it solves. */
export function num(value: number, digits = 1): string {
  return value.toLocaleString('en-US', { maximumFractionDigits: digits })
}

export function pickLocalised<T extends Record<string, unknown>>(
  obj: T, base: string, locale: string
): string {
  const key = locale === 'ar' ? `${base}_ar` : `${base}_en`
  return (obj[key] as string) || (obj[`${base}_en`] as string) || ''
}
