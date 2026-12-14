import { useEffect, useState } from 'react'
import { NavLink, Outlet, useLocation, useNavigate } from 'react-router-dom'
import { ErrorBoundary } from './ErrorBoundary'
import { useTranslation } from 'react-i18next'
import {
  Activity, Boxes, Server, AlertTriangle, BarChart3, Sparkles, FileText, Settings,
  LogOut, Search, ChevronDown, Bell, Network, ShieldCheck, AppWindow, HeartPulse, Gauge, Bug, Lock
} from 'lucide-react'
import { BrandMark } from './Brand'
import { brand } from '../lib/brand'
import { LanguageToggle } from './LanguageToggle'
import { ThemeToggle } from './ThemeToggle'
import { useClusterScope } from '../lib/clusterScope'
import { AssistantPanel, PIN_KEY, storedPin } from './AssistantPanel'
import { openAssistant } from '../lib/assistantBus'
import { api, type PublicSettings } from '../lib/api'

interface Props { openIncidents: number; user: { name: string; role: string } | null }

export function Layout({ openIncidents, user }: Props) {
  const { t } = useTranslation()
  const { scope, setScope, clusters } = useClusterScope()
  const navigate = useNavigate()
  const location = useLocation()
  const [settings, setSettings] = useState<PublicSettings | null>(null)
  const [query, setQuery] = useState('')

  // The assistant is a panel, not a page, so its open state belongs to the
  // shell. Pinned means "keep it there" and survives a reload; unpinned it is
  // opened for a question and dismissed after.
  const [assistantOpen, setAssistantOpen] = useState(storedPin)
  const [assistantPinned, setAssistantPinned] = useState(storedPin)

  useEffect(() => { api.publicSettings().then(setSettings).catch(() => undefined) }, [])

  function setPinned(next: boolean) {
    setAssistantPinned(next)
    try { localStorage.setItem(PIN_KEY, next ? '1' : '0') } catch { /* storage may be blocked */ }
    if (next) setAssistantOpen(true)
  }

  // Dashboards is a window onto a Grafana instance - it embeds one, it does
  // not draw anything itself. Offering the link when no Grafana is configured
  // just leads to a page that says so, which is a worse answer than not
  // offering it: the reader clicks expecting a feature and finds an apology.
  const grafanaEnabled = settings?.grafana.enabled ?? false

  // Assistant is deliberately absent: it lives in the right-hand panel now, so
  // asking a question no longer costs you the page you were reading.
  // Grouped: a heading
  // per group, a one-line description under every item.
  type Item = { to: string; icon: typeof Activity; key: string; badge?: number; end?: boolean }
  const groups: [string, Item[]][] = [
    ['workspace', [
      { to: '/', icon: Activity, key: 'overview', end: true },
      { to: '/incidents', icon: AlertTriangle, key: 'incidents', badge: openIncidents },
    ]],
    ['fleet', [
      { to: '/clusters', icon: Boxes, key: 'clusters' },
      { to: '/map', icon: Network, key: 'map' },
      { to: '/nodes', icon: Server, key: 'nodes' },
      ...(grafanaEnabled ? [{ to: '/dashboards', icon: BarChart3, key: 'dashboards' }] : []),
    ]],
    ['applications', [
      { to: '/applications', icon: AppWindow, key: 'applications' },
      { to: '/availability', icon: Gauge, key: 'availability' },
      { to: '/exceptions', icon: Bug, key: 'exceptions' },
    ]],
    ['assurance', [
      { to: '/security', icon: Lock, key: 'security' },
      { to: '/certificates', icon: ShieldCheck, key: 'certificates' },
      { to: '/reports', icon: FileText, key: 'reports' },
    ]],
    ['system', [
      { to: '/system', icon: HeartPulse, key: 'system' },
      { to: '/setup', icon: Settings, key: 'setup' },
    ]],
  ]

  // The top bar names the current page (suite standard); detail routes keep their section's name.
  const pageKey = groups.flatMap(([, items]) => items)
    .find((i) => (i.to === '/' ? location.pathname === '/' : location.pathname.startsWith(i.to)))?.key ?? 'overview'

  async function signOut() {
    await api.logout().catch(() => undefined)
    // A full reload re-reads the session, which lands on the sign-in page.
    window.location.assign('/')
  }

  function search(e: React.FormEvent) {
    e.preventDefault()
    const q = query.trim()
    if (!q) return
    // One field, one destination. Incidents is where a hostname, a rule name
    // or a pool name all mean something, so that is where a search goes.
    navigate(`/incidents?q=${encodeURIComponent(q)}`)
  }

  return (
    <div className={`shell${assistantOpen ? ' with-aside' : ''}`}>
      <aside className="sidebar">
        <div className="brand">
          <BrandMark size={40} />
          <div className="brand-text">
            <span className="brand-name">{brand().name}</span>
            {brand().name_ar !== brand().name && <span className="brand-name-ar" lang="ar">{brand().name_ar}</span>}
          </div>
        </div>

        <nav className="nav" aria-label={t('nav.overview')}>
          {groups.map(([group, items]) => (
            <div className="nav-group" key={group}>
              <div className="nav-heading">{t(`nav.group.${group}`)}</div>
              {items.map(({ to, icon: Icon, key, badge, end }) => (
                <NavLink key={to} to={to} end={end}
                         className={({ isActive }) => `nav-item${isActive ? ' active' : ''}`}>
                  <Icon size={18} strokeWidth={1.75} aria-hidden="true" />
                  <span className="nav-text">
                    <span className="nav-label">{t(`nav.${key}`)}</span>
                    <span className="nav-desc">{t(`nav.desc.${key}`)}</span>
                  </span>
                  {badge ? <span className="nav-badge">{badge}</span> : null}
                </NavLink>
              ))}
            </div>
          ))}
        </nav>

      </aside>

      <div className="main">
        {settings?.demo && <div className="demo-banner" role="note">{t('demo.banner')}</div>}
        <header className="topbar">
          <div className="topbar-page">
            <h1>{t(`nav.${pageKey}`)}</h1>
            <p>{t(`nav.desc.${pageKey}`)}</p>
          </div>
          <form className="topbar-search" onSubmit={search} role="search">
            <Search size={14} />
            <input value={query} onChange={(e) => setQuery(e.target.value)}
                   placeholder={t('common.searchPlaceholder')} aria-label={t('common.search')} />
          </form>

          <div className="topbar-tools">
            {/* The scope every cluster-aware page reads. In the top bar rather
                than on each page because it is one decision, not eight, and
                because a reader who set it on Incidents expects Certificates
                to already agree. Hidden on a single-cluster estate, where the
                control would only ever have one meaningful position. */}
            {clusters.length > 1 && (
              <label className="scope-picker" title={t('scope.title')}>
                <Boxes size={14} />
                <select value={scope} onChange={(e) => setScope(e.target.value)}
                        aria-label={t('scope.title')}>
                  <option value="">{t('scope.all')}</option>
                  {clusters.map((c) => <option key={c.id} value={c.slug}>{c.name}</option>)}
                </select>
              </label>
            )}
            <button className="btn btn-sm assistant-open" onClick={() => openAssistant()}
                    title={t('assistant.open')}>
              <Sparkles size={14} /> <span className="assistant-open-label">{t('assistant.short')}</span>
            </button>
            <NavLink to="/incidents?status=open"
                     className={`icon-btn${openIncidents > 0 ? ' icon-btn-dot' : ''}`}
                     title={t('nav.incidents')}>
              <Bell size={16} />
            </NavLink>
            <ThemeToggle />
            <LanguageToggle />
            <UserMenu user={user} onSignOut={signOut} />
          </div>
        </header>

        <div className="content"><ErrorBoundary key={location.pathname}><Outlet /></ErrorBoundary></div>
      </div>

      <AssistantPanel
        open={assistantOpen}
        pinned={assistantPinned}
        onOpenChange={setAssistantOpen}
        onPinnedChange={setPinned}
      />
    </div>
  )
}

/** Who is signed in: a bordered pill (initials, name, role, chevron) opening the account panel. */
function UserMenu({ user, onSignOut }: { user: Props['user']; onSignOut: () => void }) {
  const { t } = useTranslation()
  if (!user) return null
  const role = user.role === 'admin' ? t('auth.roleAdmin') : t('auth.roleViewer')
  return (
    <details className="umenu">
      <summary className="um-chip" aria-label={user.name}>
        <span className="um-avatar" aria-hidden="true">{initials(user.name)}</span>
        <span className="um-text"><b dir="auto">{user.name}</b><small>{role}</small></span>
        <ChevronDown size={15} className="um-caret" aria-hidden="true" />
      </summary>
      <div className="um-panel">
        <div className="um-id">
          <span className="um-avatar um-avatar-lg" aria-hidden="true">{initials(user.name)}</span>
          <span className="um-text"><b dir="auto">{user.name}</b><span className="um-role">{role}</span></span>
        </div>
        <div className="um-foot">
          <button className="btn btn-ghost btn-sm um-signout" onClick={onSignOut}><LogOut size={14} /> {t('nav.signOut')}</button>
        </div>
      </div>
    </details>
  )
}

function initials(name: string): string {
  return name.split(/[\s._-]+/).filter(Boolean).slice(0, 2).map((p) => p[0]?.toUpperCase()).join('')
}
