import { Component, type ReactNode } from 'react'
import { AlertTriangle } from 'lucide-react'

/**
 * A rendering bug on one page used to blank the whole app, navigation
 * included. This keeps the shell alive, says what broke, and resets when the
 * user navigates (Layout keys it by path).
 */
export class ErrorBoundary extends Component<{ children: ReactNode }, { error: Error | null }> {
  state = { error: null as Error | null }

  static getDerivedStateFromError(error: Error) { return { error } }

  componentDidCatch(error: Error) { console.error('page crashed', error) }

  render() {
    if (!this.state.error) return this.props.children
    return (
      <div className="notice notice-crit" style={{ margin: 'var(--space-5) 0' }}>
        <AlertTriangle size={15} />
        <div>
          <strong>This page failed to display.</strong>
          <p className="mono">{this.state.error.message}</p>
          <p>
            <button className="btn btn-sm" onClick={() => this.setState({ error: null })}>Try again</button>{' '}
            <button className="btn btn-sm btn-ghost" onClick={() => window.location.reload()}>Reload</button>
          </p>
        </div>
      </div>
    )
  }
}
