import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Moon, Sun } from 'lucide-react'
import { applyTheme, currentTheme, type Theme } from '../lib/theme'

/** Light | Dark as one segmented control. */
export function ThemeToggle() {
  const { t } = useTranslation()
  const [theme, setTheme] = useState<Theme>(currentTheme)
  const pick = (next: Theme) => { applyTheme(next); setTheme(next) }
  return (
    <div className="seg-switch" role="group" aria-label={t('nav.theme')}>
      {([['light', Sun, 'nav.themeLight'], ['dark', Moon, 'nav.themeDark']] as const).map(([value, Icon, label]) => (
        <button key={value} type="button" aria-pressed={theme === value} title={t(label)} onClick={() => pick(value)}>
          <Icon size={16} aria-hidden="true" />
        </button>
      ))}
    </div>
  )
}
