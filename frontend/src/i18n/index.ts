import i18n from 'i18next'
import { initReactI18next } from 'react-i18next'
import en from './en.json'
import ar from './ar.json'

export const LOCALES = ['en', 'ar'] as const
export type Locale = (typeof LOCALES)[number]

const stored = (localStorage.getItem('farmsight_locale') as Locale) || 'en'

i18n.use(initReactI18next).init({
  resources: { en: { translation: en }, ar: { translation: ar } },
  lng: stored,
  fallbackLng: 'en',
  interpolation: { escapeValue: false }
})

/**
 * Direction is set on <html>, not on a wrapper element. Every directional
 * style in theme.css uses logical properties, so this one line flips the
 * entire layout - sidebar side, table alignment, icon order, everything.
 */
export function applyLocale(locale: Locale) {
  i18n.changeLanguage(locale)
  localStorage.setItem('farmsight_locale', locale)
  document.documentElement.lang = locale
  document.documentElement.dir = locale === 'ar' ? 'rtl' : 'ltr'
}

applyLocale(stored)

export default i18n
