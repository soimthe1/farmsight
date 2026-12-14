import { useEffect, useRef, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Pin, PinOff, Send, Sparkles, X } from 'lucide-react'
import { api, type AssistantAskResponse } from '../lib/api'
import { onAssistantOpen, type AssistantScope } from '../lib/assistantBus'

interface ChatMessage {
  role: 'user' | 'assistant'
  content: string
  meta?: AssistantAskResponse
}

/** Questions worth putting in front of someone who has not thought of one yet.
 *  Kept short and answerable from monitored data - the assistant is grounded,
 *  so a prompt it cannot answer from the fleet would only teach distrust. */
const SUGGESTION_KEYS = ['s1', 's2', 's3', 's4'] as const

const PIN_KEY = 'farmsight_assistant_pinned'

function storedPin(): boolean {
  try { return localStorage.getItem(PIN_KEY) === '1' } catch { return false }
}

interface Props {
  open: boolean
  pinned: boolean
  onOpenChange: (open: boolean) => void
  onPinnedChange: (pinned: boolean) => void
}

/**
 * The assistant, docked to the side of whatever you are reading.
 *
 * It was a page in the left-hand nav, which meant asking about an incident
 * cost you the incident: you navigated away from the evidence to ask about it,
 * then navigated back to act. As a panel it sits beside the thing in question,
 * and "ask about this" keeps that thing on screen.
 *
 * Pinning is the difference between a tool you consult and one you work
 * alongside. Unpinned, it closes when it has answered; pinned, it stays across
 * pages and reloads, because someone working through a list of incidents wants
 * it there for all of them.
 */
export function AssistantPanel({ open, pinned, onOpenChange, onPinnedChange }: Props) {
  const { t, i18n } = useTranslation()
  const ar = i18n.language === 'ar'

  const [scope, setScope] = useState<AssistantScope>({})
  const [messages, setMessages] = useState<ChatMessage[]>([])
  const [input, setInput] = useState('')
  const [busy, setBusy] = useState(false)
  const bottomRef = useRef<HTMLDivElement>(null)
  const inputRef = useRef<HTMLInputElement>(null)

  useEffect(() => onAssistantOpen((next) => {
    setScope(next)
    onOpenChange(true)
    if (next.ask) void ask(next.ask, next)
    else setTimeout(() => inputRef.current?.focus(), 80)
  }))

  useEffect(() => {
    bottomRef.current?.scrollIntoView({ behavior: 'smooth', block: 'end' })
  }, [messages, busy])

  async function ask(question: string, withScope: AssistantScope = scope) {
    if (!question.trim() || busy) return
    const history = messages.slice(-8).map((m) => ({ role: m.role, content: m.content }))
    setInput('')
    setMessages((m) => [...m, { role: 'user', content: question }])
    setBusy(true)
    try {
      const res = await api.askAssistant({
        question,
        history,
        incident_id: withScope.incidentId,
        node_id: withScope.nodeId,
        cluster_id: withScope.clusterId
      })
      const answer = (ar ? res.answer_ar : res.answer_en) || res.answer_en
      setMessages((m) => [...m, { role: 'assistant', content: answer, meta: res }])
    } catch (e) {
      setMessages((m) => [...m, { role: 'assistant', content: (e as Error).message }])
    } finally {
      setBusy(false)
    }
  }

  if (!open) return null

  return (
    <aside className="assistant-panel" aria-label={t('assistant.title')}>
      <header className="assistant-head">
        <Sparkles size={15} />
        <span className="assistant-title">{t('assistant.title')}</span>
        <button className="icon-btn" onClick={() => onPinnedChange(!pinned)}
                title={pinned ? t('assistant.unpin') : t('assistant.pin')}
                aria-pressed={pinned}>
          {pinned ? <Pin size={14} /> : <PinOff size={14} />}
        </button>
        <button className="icon-btn" onClick={() => onOpenChange(false)} title={t('common.close')}>
          <X size={15} />
        </button>
      </header>

      {scope.title && (
        <div className="chat-scope">
          <Sparkles size={13} />
          <span>{t('assistant.scopedToIncident', { title: scope.title })}</span>
          <button className="btn btn-ghost btn-sm" onClick={() => setScope({})}>
            <X size={12} />
          </button>
        </div>
      )}

      <div className="assistant-log">
        {messages.length === 0 ? (
          <div className="assistant-greeting">
            <span className="assistant-orb"><Sparkles size={26} /></span>
            <h3>{t('assistant.greeting')}</h3>
            <p>{t('assistant.subtitle')}</p>

            <div className="assistant-try">{t('assistant.tryAsking')}</div>
            <div className="assistant-suggestions">
              {SUGGESTION_KEYS.map((k) => {
                const question = t(`assistant.suggestions.${k}`)
                return (
                  <button key={k} className="suggestion" onClick={() => ask(question)}>
                    <Sparkles size={12} /> {question}
                  </button>
                )
              })}
            </div>
          </div>
        ) : (
          messages.map((m, i) => (
            <div key={i} className={`chat-msg chat-${m.role}`}>
              <div className="chat-msg-label">
                {m.role === 'user' ? t('assistant.you') : t('assistant.assistantName')}
              </div>
              <div className="chat-msg-body">{m.content}</div>

              {m.meta && (
                <div className="chat-msg-meta">
                  <span className={`pill pill-${m.meta.generated_by === 'llm' ? 'ai' : 'unknown'}`}>
                    {m.meta.generated_by === 'llm' ? t('assistant.llmBadge') : t('assistant.fallbackBadge')}
                  </span>
                  {m.meta.grounded_in.length > 0 && (
                    <span className="stat-note">
                      {t('assistant.groundedIn')}: {m.meta.grounded_in.map((g) => g.name).join(', ')}
                    </span>
                  )}
                </div>
              )}

              {m.meta && m.meta.caveats.length > 0 && (
                <ul className="chat-caveats">
                  {m.meta.caveats.map((c, ci) => <li key={ci}>{c}</li>)}
                </ul>
              )}
            </div>
          ))
        )}

        {busy && (
          <div className="chat-msg chat-assistant chat-thinking">
            <span className="spinner" /> {t('assistant.thinking')}
          </div>
        )}
        <div ref={bottomRef} />
      </div>

      <div className="assistant-compose">
        <div className="assistant-input">
          <input
            ref={inputRef}
            value={input}
            onChange={(e) => setInput(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === 'Enter' && !e.shiftKey) { e.preventDefault(); ask(input) }
            }}
            placeholder={t('assistant.placeholder')}
            disabled={busy}
          />
          <button className="btn btn-primary btn-sm" onClick={() => ask(input)}
                  disabled={busy || !input.trim()} title={t('assistant.send')}>
            <Send size={14} />
          </button>
        </div>
        {/* The boundary this assistant is built around, stated where it is
            about to be used rather than buried in a help page. */}
        <p className="assistant-disclaimer">{t('assistant.readOnlyNote')}</p>
      </div>
    </aside>
  )
}

export { storedPin, PIN_KEY }
