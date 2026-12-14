import { createContext, useContext, useEffect, useMemo, useState } from 'react'
import { api, type Cluster } from './api'

/**
 * One cluster scope for the whole application.
 *
 * Before this, the only screen that knew clusters existed was the Clusters
 * page. Everything else - incidents, certificates, applications, the health
 * rings, the estate list - averaged the DMZ together with payroll and reported
 * a figure that was true of neither, with no way to narrow it. The alternative
 * to a shared scope is a filter control on eight pages, each of which the
 * reader has to set separately and none of which remembers the others.
 *
 * So: one selector in the top bar, one value, and every cluster-aware page
 * reads it. "All clusters" stays the default on a single-cluster estate and
 * for anybody who wants the estate-wide view.
 */
interface Scope {
  /** Cluster slug, or '' for every cluster. */
  scope: string
  setScope: (slug: string) => void
  clusters: Cluster[]
  /** Convenience for API calls: undefined rather than '' so the query
   *  parameter is omitted entirely rather than sent empty. */
  param: string | undefined
}

const KEY = 'farmsight.cluster-scope'
const ClusterScopeContext = createContext<Scope>({
  scope: '', setScope: () => undefined, clusters: [], param: undefined
})

function stored(): string {
  try { return localStorage.getItem(KEY) || '' } catch { return '' }
}

export function ClusterScopeProvider({ children }: { children: React.ReactNode }) {
  const [scope, setScopeState] = useState<string>(stored)
  const [clusters, setClusters] = useState<Cluster[]>([])

  useEffect(() => {
    api.clusters()
      .then((rows) => {
        setClusters(rows)
        // A remembered scope for a cluster that has since been deleted would
        // make every page 404. Drop it rather than leave the app unusable.
        setScopeState((current) =>
          current && !rows.some((c) => c.slug === current) ? '' : current)
      })
      .catch(() => undefined)
  }, [])

  const setScope = (slug: string) => {
    setScopeState(slug)
    try { localStorage.setItem(KEY, slug) } catch { /* storage may be blocked */ }
  }

  const value = useMemo<Scope>(
    () => ({ scope, setScope, clusters, param: scope || undefined }),
    [scope, clusters])

  return <ClusterScopeContext.Provider value={value}>{children}</ClusterScopeContext.Provider>
}

export function useClusterScope(): Scope {
  return useContext(ClusterScopeContext)
}
