import { useEffect, useState } from 'react'
import { BrowserRouter, Navigate, Route, Routes, useNavigate } from 'react-router-dom'
import { Layout } from './components/Layout'
import { Login } from './pages/Login'
import { Overview } from './pages/Overview'
import { Clusters } from './pages/Clusters'
import { Topology } from './pages/Topology'
import { Applications } from './pages/Applications'
import { Certificates } from './pages/Certificates'
import { Availability } from './pages/Availability'
import { Exceptions } from './pages/Exceptions'
import { Security } from './pages/Security'
import { Nodes } from './pages/Nodes'
import { Incidents } from './pages/Incidents'
import { Dashboards } from './pages/Dashboards'
import { Reports } from './pages/Reports'
import { Setup } from './pages/Setup'
import { SystemHealth } from './pages/SystemHealth'
import { api } from './lib/api'
import { ClusterScopeProvider, useClusterScope } from './lib/clusterScope'

function Session() {
  const navigate = useNavigate()
  // The bell counts what is open IN SCOPE. An unscoped badge would show a
  // count the page underneath does not contain, which reads as a bug.
  const { param } = useClusterScope()
  const [user, setUser] = useState<{ name: string; role: string } | null>(null)
  const [checked, setChecked] = useState(false)
  const [openIncidents, setOpenIncidents] = useState(0)

  async function check() {
    try {
      const me = await api.me()
      setUser({ name: me.name, role: me.role })
    } catch {
      setUser(null)
    } finally {
      setChecked(true)
    }
  }

  useEffect(() => {
    check()
    // A 401 from any call means the session expired mid-session; bounce once
    // rather than letting every panel render its own error.
    const onUnauthorized = () => { setUser(null); navigate('/login') }
    window.addEventListener('farmsight:unauthorized', onUnauthorized)
    return () => window.removeEventListener('farmsight:unauthorized', onUnauthorized)
  }, [])

  useEffect(() => {
    if (!user) return
    const load = () => api.overview(param)
      .then((o) => setOpenIncidents(o.critical_incidents))
      .catch(() => undefined)
    load()
    const id = setInterval(load, 30000)
    return () => clearInterval(id)
  }, [user, param])

  if (!checked) return null

  return (
    <Routes>
      <Route path="/login" element={
        user ? <Navigate to="/" replace /> : <Login onSignedIn={check} />
      } />
      <Route path="/" element={
        user ? <Layout openIncidents={openIncidents} user={user} />
             : <Navigate to="/login" replace />
      }>
        <Route index element={<Overview />} />
        <Route path="clusters" element={<Clusters />} />
        <Route path="map" element={<Topology />} />
        <Route path="applications" element={<Applications />} />
        <Route path="certificates" element={<Certificates />} />
        <Route path="availability" element={<Availability />} />
        <Route path="exceptions" element={<Exceptions />} />
        <Route path="security" element={<Security />} />
        <Route path="nodes" element={<Nodes />} />
        <Route path="incidents" element={<Incidents />} />
        <Route path="dashboards" element={<Dashboards />} />
        <Route path="reports" element={<Reports />} />
        <Route path="system" element={<SystemHealth />} />
        <Route path="setup" element={<Setup />} />
      </Route>
      <Route path="*" element={<Navigate to="/" replace />} />
    </Routes>
  )
}

export default function App() {
  return (
    <BrowserRouter>
      <ClusterScopeProvider>
        <Session />
      </ClusterScopeProvider>
    </BrowserRouter>
  )
}
