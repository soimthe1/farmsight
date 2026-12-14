import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { AlertTriangle, ChevronDown, ChevronRight, Copy, Check, Server, Monitor } from 'lucide-react'
import type { HintDetail } from '../lib/api'

/**
 * Renders the remediation for a failing node: what went wrong, what fixes it,
 * and the exact command to run - plus the fleet-wide options, since "enable
 * WinRM" is not a thing anyone does by hand across a real estate.
 *
 * The commands are the point of this component, so copying them has to work in
 * the environment this actually ships into: plain HTTP behind nginx on an
 * air-gapped network. navigator.clipboard is undefined outside a secure
 * context, so a clipboard-only implementation would silently do nothing on
 * every deployment that matters - hence the execCommand fallback and the
 * "select it yourself" final state.
 */
export function CommandBlock({ commands }: { commands: string[] }) {
  const { t } = useTranslation()
  const [state, setState] = useState<'idle' | 'copied' | 'failed'>('idle')
  const text = commands.join('\n')

  async function copy() {
    try {
      if (navigator.clipboard?.writeText) {
        await navigator.clipboard.writeText(text)
        setState('copied')
      } else {
        // Plain-HTTP origin: no clipboard API. This path is the normal one
        // in production, not an edge case.
        const ta = document.createElement('textarea')
        ta.value = text
        ta.setAttribute('readonly', '')
        ta.style.position = 'fixed'
        ta.style.opacity = '0'
        document.body.appendChild(ta)
        ta.select()
        const ok = document.execCommand('copy')
        document.body.removeChild(ta)
        setState(ok ? 'copied' : 'failed')
      }
    } catch {
      setState('failed')
    }
    setTimeout(() => setState('idle'), 2500)
  }

  if (!commands.length) return null

  return (
    <div style={{ position: 'relative', marginBlockStart: 'var(--space-2)' }}>
      <pre className="mono" style={{
        margin: 0, padding: 'var(--space-3)', paddingInlineEnd: '4.5rem',
        background: 'var(--surface-sunken, rgba(0,0,0,0.18))',
        borderRadius: 'var(--radius-sm, 4px)', overflowX: 'auto',
        fontSize: '0.8rem', lineHeight: 1.6, whiteSpace: 'pre',
        userSelect: 'text'
      }} dir="ltr">{text}</pre>
      <button className="btn btn-ghost btn-sm" onClick={copy} type="button"
              style={{ position: 'absolute', insetInlineEnd: 'var(--space-2)', insetBlockStart: 'var(--space-2)' }}>
        {state === 'copied' ? <Check size={12} /> : <Copy size={12} />}
        {state === 'copied' ? t('hint.copied') : state === 'failed' ? t('hint.copyFailed') : t('hint.copy')}
      </button>
    </div>
  )
}

export function CollectionHint({ hint }: { hint: HintDetail }) {
  const { t } = useTranslation()
  const [showScale, setShowScale] = useState(false)

  return (
    <div className="panel" style={{ borderColor: 'var(--warn)' }}>
      <div className="panel-head">
        <span className="panel-title" style={{ display: 'flex', alignItems: 'center', gap: 'var(--space-2)' }}>
          <AlertTriangle size={14} /> {t('hint.title')}
        </span>
        <span className="pill pill-unknown" style={{ display: 'inline-flex', alignItems: 'center', gap: '4px' }}>
          {hint.run_on === 'monitor' ? <Monitor size={12} /> : <Server size={12} />}
          {hint.run_on === 'monitor' ? t('hint.runOnMonitor') : t('hint.runOnNode')}
        </span>
      </div>
      <div className="panel-body">
        <p style={{ marginBlockStart: 0 }}>{hint.cause}</p>
        <p style={{ color: 'var(--text-muted)' }}>{hint.fix}</p>

        <CommandBlock commands={hint.commands} />

        {hint.causes.length > 0 && (
          <div style={{ marginBlockStart: 'var(--space-4)' }}>
            <div className="eyebrow">{t('hint.likelyCauses')}</div>
            <ol style={{ paddingInlineStart: '1.2rem', margin: 0 }}>
              {hint.causes.map((c, i) => (
                <li key={i} style={{ marginBlockStart: 'var(--space-3)' }}>
                  <div>{c.cause}</div>
                  <CommandBlock commands={c.commands} />
                </li>
              ))}
            </ol>
          </div>
        )}

        {hint.at_scale?.options?.length ? (
          <div style={{ marginBlockStart: 'var(--space-4)' }}>
            <button className="btn btn-ghost btn-sm" type="button"
                    onClick={() => setShowScale((v) => !v)}>
              {showScale ? <ChevronDown size={13} /> : <ChevronRight size={13} />}
              {t('hint.atScaleTitle')}
            </button>
            {showScale && (
              <div style={{ marginBlockStart: 'var(--space-3)' }}>
                {hint.at_scale.options.map((o, i) => (
                  <div key={i} style={{ marginBlockEnd: 'var(--space-4)' }}>
                    <div style={{ fontWeight: 600 }}>{o.method}</div>
                    <div className="stat-note">{o.detail}</div>
                    <CommandBlock commands={o.commands} />
                  </div>
                ))}
              </div>
            )}
          </div>
        ) : null}
      </div>
    </div>
  )
}
