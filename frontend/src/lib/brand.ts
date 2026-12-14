// The product's name and look come from ONE brand.json (branding/brand.local, else branding/brand.example),
// served by the API, never from code.
import i18n from '../i18n'

export type Brand = {
  name: string; name_ar: string; short_name: string; slug: string
  tagline: string; tagline_ar: string; theme_color: string; title: string; theme: boolean; art?: boolean
}

let current: Brand = {
  name: 'FarmSight', name_ar: 'FarmSight', short_name: 'FarmSight', slug: 'farmsight',
  tagline: '', tagline_ar: '', theme_color: '#171512', title: 'FarmSight', theme: false,
}

export const brand = () => current
export const LOGO_URL = '/api/v1/brand/logo'

/** Load once before the first screen: names (into i18n as app.name / app.tagline), tab title, favicon, theme CSS. */
export async function loadBrand(): Promise<void> {
  try {
    const res = await fetch('/api/v1/brand')
    if (res.ok) current = await res.json()
  } catch { /* built-in name is used */ }
  i18n.addResource('en', 'translation', 'app.name', current.name)
  i18n.addResource('ar', 'translation', 'app.name', current.name_ar)
  if (current.tagline) i18n.addResource('en', 'translation', 'app.tagline', current.tagline)
  if (current.tagline_ar) i18n.addResource('ar', 'translation', 'app.tagline', current.tagline_ar)
  document.title = current.title
  // Versioned by brand slug, so a browser drops an icon cached from the other edition.
  const icon = document.querySelector<HTMLLinkElement>("link[rel~='icon']")
    ?? document.head.appendChild(Object.assign(document.createElement('link'), { rel: 'icon', type: 'image/svg+xml' }))
  icon.href = `/api/v1/brand/favicon?v=${encodeURIComponent(current.slug)}`
  document.querySelector('meta[name="theme-color"]')?.setAttribute('content', current.theme_color)
  // Chrome background art (sidebar, sign-in board): the brand's own mark, see theme.css --brand-art.
  if (current.art) document.documentElement.style.setProperty('--brand-art', `url(/api/v1/brand/art?v=${current.slug})`)
  if (current.theme) {
    document.head.appendChild(Object.assign(document.createElement('link'), { rel: 'stylesheet', href: '/api/v1/brand/theme' }))
  }
}
