interface Tab { id: string; label: string; count?: number }

interface Props {
  tabs: Tab[]
  active: string
  onChange: (id: string) => void
  /** 'underline' for a change of view, 'chips' for a filter over one list. */
  variant?: 'underline' | 'chips'
}

export function Tabs({ tabs, active, onChange, variant = 'underline' }: Props) {
  if (variant === 'chips') {
    return (
      <div className="chip-tabs" role="tablist">
        {tabs.map((tab) => (
          <button key={tab.id} role="tab" aria-selected={active === tab.id}
                  className={`chip-tab${active === tab.id ? ' active' : ''}`}
                  onClick={() => onChange(tab.id)}>
            {tab.label}
            {tab.count != null && tab.count > 0 && <span className="tab-count">{tab.count}</span>}
          </button>
        ))}
      </div>
    )
  }

  return (
    <div className="tabs" role="tablist">
      {tabs.map((tab) => (
        <button key={tab.id} role="tab" aria-selected={active === tab.id}
                className={`tab${active === tab.id ? ' active' : ''}`}
                onClick={() => onChange(tab.id)}>
          {tab.label}
          {tab.count != null && tab.count > 0 && <span className="tab-count">{tab.count}</span>}
        </button>
      ))}
    </div>
  )
}
