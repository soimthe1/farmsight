/**
 * Theme selection.
 *
 * The UI kit ships a dark and a light board, and theme.css carries both as
 * two sets of values for the same tokens. All this has to do is put the right
 * name on <html> and remember the choice.
 *
 * Dark is the default rather than "follow the system", deliberately: this runs
 * on wall displays and in operations rooms that are kept dark, and a monitor
 * that flips to white because someone's laptop changed at sunset is a worse
 * default than one that stays where it was put. The system preference is only
 * consulted when the operator has never expressed one.
 */
export const THEMES = ['dark', 'light'] as const
export type Theme = (typeof THEMES)[number]

const KEY = 'farmsight_theme'

function stored(): Theme | null {
  try {
    const v = localStorage.getItem(KEY)
    return v === 'dark' || v === 'light' ? v : null
  } catch {
    return null   // private mode, or storage blocked by policy
  }
}

export function currentTheme(): Theme {
  const saved = stored()
  if (saved) return saved
  const prefersLight = typeof window !== 'undefined'
    && window.matchMedia?.('(prefers-color-scheme: light)').matches
  return prefersLight ? 'light' : 'dark'
}

export function applyTheme(theme: Theme) {
  document.documentElement.dataset.theme = theme
  try { localStorage.setItem(KEY, theme) } catch { /* not fatal - the page still renders */ }
}

applyTheme(currentTheme())
