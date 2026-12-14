/**
 * Opening the assistant from anywhere.
 *
 * The assistant used to be a page, so "ask about this incident" was a link.
 * Now that it is a panel docked beside whatever you are looking at, that stops
 * being navigation: the whole point is that the incident stays on screen while
 * you ask about it. A window event carries the request, matching how the app
 * already signals an expired session, and keeps every page free of a context
 * provider it would otherwise have to be wrapped in.
 */
export interface AssistantScope {
  incidentId?: string
  nodeId?: string
  clusterId?: string
  title?: string
  /** Optional opening question, sent as soon as the panel opens. */
  ask?: string
}

const EVENT = 'farmsight:assistant'

export function openAssistant(scope: AssistantScope = {}) {
  window.dispatchEvent(new CustomEvent<AssistantScope>(EVENT, { detail: scope }))
}

export function onAssistantOpen(handler: (scope: AssistantScope) => void) {
  const listener = (e: Event) => handler((e as CustomEvent<AssistantScope>).detail || {})
  window.addEventListener(EVENT, listener)
  return () => window.removeEventListener(EVENT, listener)
}
