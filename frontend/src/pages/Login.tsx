import { useEffect, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { useTranslation } from 'react-i18next'
import { BrandMark } from '../components/Brand'
import { LanguageToggle } from '../components/LanguageToggle'
import { ThemeToggle } from '../components/ThemeToggle'
import { api } from '../lib/api'
import { brand } from '../lib/brand'

export function Login({ onSignedIn }: { onSignedIn: () => void }) {
  const { t, i18n } = useTranslation()
  const navigate = useNavigate()
  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const [error, setError] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  const [demo, setDemo] = useState(false)
  useEffect(() => { api.publicSettings().then((s) => setDemo(!!s.demo)).catch(() => undefined) }, [])

  async function submit(e: React.FormEvent) {
    e.preventDefault()
    setBusy(true); setError(null)
    try {
      await api.login(username, password)
      onSignedIn()
      navigate('/')
    } catch (err) {
      // 401 is a wrong password; anything else (AD unreachable, server down)
      // carries its own explanation from the API client.
      const status = (err as { status?: number }).status
      setError(status === 401 ? t('login.failed') : (err as Error).message)
    } finally {
      setBusy(false)
    }
  }

  // House style: every label in both languages, the active one first.
  const other = i18n.getFixedT(i18n.language === 'ar' ? 'en' : 'ar')
  const b = brand()
  const both = (key: string) => (
    <>{t(key)} <span className="login-alt" lang={i18n.language === 'ar' ? 'en' : 'ar'}>{other(key)}</span></>
  )

  // Two panels: the brand board on the
  // start side, the form card on the end side; below 900px only the card.
  const hasAr = b.name_ar !== b.name
  return (
    <div className="signin">
      <aside className="signin-brand" aria-hidden="true">
        <BrandMark size={112} />
        {hasAr && <div className="signin-brand-ar" lang="ar">{b.name_ar}</div>}
        <div className="signin-brand-en">{b.name}</div>
        {b.tagline && (
          <div className="signin-brand-tag">
            {i18n.language === 'ar' ? b.tagline_ar : b.tagline}
          </div>
        )}
      </aside>

      <main className="signin-side">
        <div className="signin-switches"><ThemeToggle /><LanguageToggle /></div>
        <div className="login-card">
          <div className="login-head">
            <BrandMark size={56} />
            <h1 className="login-title">{b.name}{hasAr && <span lang="ar">{b.name_ar}</span>}</h1>
            <p className="login-sub">{t('login.subtitle')}</p>
            {demo && <p className="demo-hint">{t('demo.signin')}</p>}
          </div>

          <form className="login-form" onSubmit={submit}>
            {error && <div className="login-error" role="alert">{error}</div>}

            <div className="field">
              <label htmlFor="u">{both('login.username')}</label>
              <input id="u" value={username} autoComplete="username" autoFocus
                     onChange={(e) => setUsername(e.target.value)} required />
            </div>

            <div className="field">
              <label htmlFor="p">{both('login.password')}</label>
              <input id="p" type="password" value={password} autoComplete="current-password"
                     onChange={(e) => setPassword(e.target.value)} required />
            </div>

            <button className="btn btn-primary login-submit" type="submit" disabled={busy}>
              {busy ? <><span className="spinner" /> {t('login.signingIn')}</> : t('login.submit')}
            </button>
          </form>
        </div>
      </main>
    </div>
  )
}
