import { useTranslation } from 'react-i18next'
import { applyLocale } from '../i18n'

/** EN | عربي as one segmented control, styled like the theme switch: the current language is filled. */
export function LanguageToggle() {
  const { i18n } = useTranslation()
  const ar = i18n.language === 'ar'
  return (
    <div className="seg-switch lang-seg" role="group" aria-label="Language / اللغة">
      <button type="button" lang="en" aria-pressed={!ar} title="English" onClick={() => applyLocale('en')}>EN</button>
      <button type="button" lang="ar" aria-pressed={ar} title="العربية" onClick={() => applyLocale('ar')}>عربي</button>
    </div>
  )
}
