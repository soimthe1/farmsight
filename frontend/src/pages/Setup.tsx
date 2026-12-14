import { Fragment, useEffect, useMemo, useState } from 'react'
import { useTranslation } from 'react-i18next'
import {
  Plus, Trash2, CheckCircle2, XCircle, Pencil, X, Check, ShieldCheck,
  AlertTriangle, Pause, Play, KeyRound, Server, Boxes, CalendarClock, ChevronRight,
  Stethoscope, Bell
} from 'lucide-react'
import {
  api, type Credential, type Cluster, type Node, type TestResult,
  type MaintenanceWindow, type CredentialTestResult, type Diagnosis, type AuthMethod
} from '../lib/api'
import { useBackdropClose } from '../lib/useBackdropClose'
import { CollectionHint } from '../components/CollectionHint'
import { TransportDiagnosis } from '../components/TransportDiagnosis'
import { AlertRoutes } from '../components/AlertRoutes'

/**
 * Setup, as a flow rather than a pile.
 *
 * The three things on this page are not a list of settings, they are a chain:
 * a credential is what a server signs in with, and servers are what a cluster
 * groups. Stacked one above the other in a scrolling page that relationship is
 * invisible, the order is a guess, and adding a second server means scrolling
 * past everything already added to reach the form.
 *
 * So: the chain is drawn along the top with the relationship written on the
 * connectors, one stage is open at a time, the list scrolls inside its own box
 * rather than growing the page, and every form opens in a drawer. Nothing on
 * this page is more than one click and zero scrolling away.
 */
type Stage = 'credentials' | 'servers' | 'clusters' | 'maintenance' | 'alerts'
type DrawerState =
  | { kind: 'credential'; mode: 'create' | 'edit' }
  | { kind: 'server'; mode: 'create' | 'edit' }
  | { kind: 'cluster'; mode: 'create' | 'edit' }
  | { kind: 'window'; mode: 'create' }
  | null

function autoSlugFrom(name: string): string {
  return name.toLowerCase().trim().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 63)
}

/** Every write on this page can be refused by the API for a reason the
 *  operator can act on - a name already taken, a credential still in use, a
 *  cluster that no longer exists. Before this, those came back as unhandled
 *  promise rejections and the form simply did nothing, which reads as a bug in
 *  the app rather than an answer to what was asked. */
function messageOf(e: unknown): string {
  return e instanceof Error ? e.message : String(e)
}

function ErrorNote({ message, onDismiss }: { message: string; onDismiss: () => void }) {
  return (
    <div className="login-error setup-error">
      <AlertTriangle size={15} />
      <span style={{ flex: 1 }}>{message}</span>
      <button className="btn btn-ghost btn-sm" onClick={onDismiss}><X size={13} /></button>
    </div>
  )
}

export function Setup() {
  const { t } = useTranslation()
  const [creds, setCreds] = useState<Credential[]>([])
  const [clusters, setClusters] = useState<Cluster[]>([])
  const [nodes, setNodes] = useState<Node[]>([])
  const [windows, setWindows] = useState<MaintenanceWindow[]>([])
  const [routeCount, setRouteCount] = useState(0)
  const [routeForm, setRouteForm] = useState(false)
  useEffect(() => { api.alertRoutes().then((r) => setRouteCount(r.length)).catch(() => undefined) }, [])

  const [stage, setStage] = useState<Stage>('credentials')
  const [drawer, setDrawer] = useState<DrawerState>(null)

  const [credErr, setCredErr] = useState('')
  const [clusterErr, setClusterErr] = useState('')
  const [nodeErr, setNodeErr] = useState('')
  const [winErr, setWinErr] = useState('')

  /* ------------------------------------------------------------ new rows -- */
  const [cred, setCred] = useState({ name: '', domain: '', username: '', password: '', probeHost: '' })
  const [cluster, setCluster] = useState({
    slug: '', name: '', vip_hostname: '', vip_url: '', lb_type: 'none'
  })
  const [node, setNode] = useState({
    hostname: '', credential_id: '', cluster_id: '',
    winrm_port: 5985, winrm_use_ssl: false, winrm_auth: 'ntlm',
    winrm_encryption: 'auto'
  })

  /* ------------------------------------------------------------- editing -- */
  const [editCred, setEditCred] = useState<
    { id: string; name: string; domain: string; username: string; password: string } | null>(null)
  const [editCluster, setEditCluster] = useState<
    { id: string; slug: string; name: string; vip_hostname: string; vip_url: string; lb_type: string } | null>(null)
  const [editNode, setEditNode] = useState<
    { id: string; hostname: string; display_name: string; cluster_id: string
      credential_id: string; winrm_port: number; winrm_use_ssl: boolean; winrm_auth: string
      winrm_encryption: string } | null>(null)

  /* ------------------------------------------------------- verification -- */
  const [verdict, setVerdict] = useState<CredentialTestResult | null>(null)
  const [verifying, setVerifying] = useState(false)
  const [test, setTest] = useState<TestResult | null>(null)
  const [testing, setTesting] = useState(false)
  /* The transport probe. Kept separate from `test` because it can also be run
     on its own, against a node that was saved before anyone noticed it was
     failing. */
  const [diag, setDiag] = useState<Diagnosis | null>(null)
  const [diagnosing, setDiagnosing] = useState(false)
  const [applying, setApplying] = useState(false)
  /* Empty until loaded, and the options stay enabled in the meantime: a
     failed lookup must never leave the form unusable. */
  const [authMethods, setAuthMethods] = useState<AuthMethod[]>([])

  const [isAdmin, setIsAdmin] = useState(true)
  useEffect(() => { api.me().then((m) => setIsAdmin(m.role === 'admin')).catch(() => undefined) }, [])

  const [win, setWin] = useState({ scopeType: 'cluster', scopeId: '', reason: '', startsAt: '', endsAt: '' })

  async function refresh() {
    const [c, cl, n, w] = await Promise.all([
      api.credentials().catch(() => []),
      api.clusters().catch(() => []),
      api.nodes().catch(() => []),
      api.maintenanceWindows().catch(() => [])
    ])
    setCreds(c); setClusters(cl); setNodes(n); setWindows(w)
  }

  useEffect(() => { refresh() }, [])
  useEffect(() => {
    api.authMethods().then((r) => setAuthMethods(r.methods)).catch(() => setAuthMethods([]))
  }, [])

  /** Unavailable methods are shown but disabled, with the reason given.
   *  Hiding them would leave an operator hunting for Kerberos; offering them
   *  produced a raw library error that read like a fault on the node. */
  function authOption(value: string, label: string) {
    const method = authMethods.find((m) => m.value === value)
    const blocked = method ? !method.available : false
    return (
      <option key={value} value={value} disabled={blocked}>
        {label}{blocked ? ` \u2014 ${t('setup.authUnavailable')}` : ''}
      </option>
    )
  }

  function authNote(value: string): string {
    return authMethods.find((m) => m.value === value)?.note || ''
  }

  // Escape closes whatever is open. A drawer with no keyboard exit is a trap
  // for anyone who opened it by accident.
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => { if (e.key === 'Escape') closeDrawer() }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [])

  const backdrop = useBackdropClose(closeDrawer)

  function closeDrawer() {
    setDrawer(null); setEditCred(null); setEditCluster(null); setEditNode(null)
    setVerdict(null); setTest(null); setDiag(null)
  }

  /* ---------------------------------------------------------- credentials */
  async function verifyCredential() {
    setVerifying(true); setVerdict(null); setCredErr('')
    try {
      setVerdict(await api.testCredential({
        domain: cred.domain || null, username: cred.username, password: cred.password,
        hostname: cred.probeHost || null,
        winrm_port: Number(node.winrm_port), winrm_use_ssl: node.winrm_use_ssl,
        winrm_auth: node.winrm_auth, winrm_encryption: node.winrm_encryption
      }))
    } catch (e) { setCredErr(messageOf(e)) } finally { setVerifying(false) }
  }

  async function addCredential() {
    setCredErr('')
    try {
      await api.createCredential({
        name: cred.name, domain: cred.domain || null,
        username: cred.username, password: cred.password
      })
      setCred({ name: '', domain: '', username: '', password: '', probeHost: '' })
      closeDrawer(); refresh()
    } catch (e) { setCredErr(messageOf(e)) }
  }

  async function saveCredential() {
    if (!editCred) return
    setCredErr('')
    try {
      await api.updateCredential(editCred.id, {
        name: editCred.name, domain: editCred.domain || null, username: editCred.username,
        // Empty means "leave the stored password alone" - the API never sends
        // it back, so there is nothing to round-trip.
        ...(editCred.password ? { password: editCred.password } : {})
      })
      closeDrawer(); refresh()
    } catch (e) { setCredErr(messageOf(e)) }
  }

  async function removeCredential(c: Credential) {
    if (!confirm(t('setup.confirmDelete', { name: c.name }))) return
    setCredErr('')
    try { await api.deleteCredential(c.id); refresh() } catch (e) { setCredErr(messageOf(e)) }
  }

  /* -------------------------------------------------------------- clusters */
  async function addCluster() {
    setClusterErr('')
    try {
      await api.createCluster({
        slug: cluster.slug, name: cluster.name,
        vip_hostname: cluster.vip_hostname || null,
        vip_url: cluster.vip_url || null,
        lb_type: cluster.lb_type
      })
      setCluster({ slug: '', name: '', vip_hostname: '', vip_url: '', lb_type: 'none' })
      closeDrawer(); refresh()
    } catch (e) { setClusterErr(messageOf(e)) }
  }

  async function saveCluster() {
    if (!editCluster) return
    setClusterErr('')
    try {
      await api.updateCluster(editCluster.id, {
        name: editCluster.name,
        vip_hostname: editCluster.vip_hostname || null,
        vip_url: editCluster.vip_url || null,
        lb_type: editCluster.lb_type
      })
      closeDrawer(); refresh()
    } catch (e) { setClusterErr(messageOf(e)) }
  }

  async function removeCluster(c: Cluster) {
    if (!confirm(t('setup.confirmDeleteCluster', { name: c.name, count: c.node_count }))) return
    setClusterErr('')
    try { await api.deleteCluster(c.id); refresh() } catch (e) { setClusterErr(messageOf(e)) }
  }

  /* ----------------------------------------------------------------- nodes */
  /** Test the node; returns the transport settings that actually worked.
   *  When the form's settings fail, the server tries the other port/auth/
   *  encryption combinations itself and hands back `adjusted` - those go
   *  straight into the form, so "WinRM is enabled" is all anyone needs. */
  async function testConnection(): Promise<{ result: TestResult; settings: typeof node }> {
    setTesting(true); setTest(null); setDiag(null); setNodeErr('')
    const result = await api.testNode({
      hostname: node.hostname, credential_id: node.credential_id,
      cluster_id: node.cluster_id || null, winrm_port: Number(node.winrm_port),
      winrm_use_ssl: node.winrm_use_ssl, winrm_auth: node.winrm_auth,
      winrm_encryption: node.winrm_encryption
    }).catch((e) => ({ reachable: false, error: messageOf(e) }) as TestResult)
    const settings = result.adjusted ? { ...node, ...result.adjusted } : node
    if (result.adjusted) setNode(settings)
    setTest(result)
    // Only worth showing when nothing worked; an auto-fix needs no evidence.
    if (result.diagnosis && !result.reachable) setDiag(result.diagnosis)
    setTesting(false)
    return { result, settings }
  }

  /** Run the probe on its own - for a saved node that is already failing, or
   *  when the operator wants the evidence before touching anything. */
  async function runDiagnose(nodeId?: string) {
    setDiagnosing(true); setDiag(null); setNodeErr('')
    try {
      setDiag(await api.diagnoseNode(nodeId
        ? { node_id: nodeId }
        : {
            hostname: node.hostname, credential_id: node.credential_id,
            winrm_port: Number(node.winrm_port), winrm_use_ssl: node.winrm_use_ssl,
            winrm_auth: node.winrm_auth, winrm_encryption: node.winrm_encryption
          }))
    } catch (e) { setNodeErr(messageOf(e)) } finally { setDiagnosing(false) }
  }

  /** Put the settings the probe proved into whichever form is open, or
   *  straight onto a saved node. Nothing is applied that was not measured -
   *  `recommend` is null unless a command actually ran over that transport. */
  async function applyRecommended(r: NonNullable<Diagnosis['verdict']['recommend']>) {
    setApplying(true); setNodeErr('')
    try {
      if (editNode) {
        await api.updateNode(editNode.id, {
          winrm_auth: r.winrm_auth, winrm_port: r.winrm_port,
          winrm_use_ssl: r.winrm_use_ssl, winrm_encryption: r.encryption
        })
        setEditNode({
          ...editNode, winrm_auth: r.winrm_auth, winrm_port: r.winrm_port,
          winrm_use_ssl: r.winrm_use_ssl, winrm_encryption: r.encryption
        })
        refresh()
      } else {
        setNode({
          ...node, winrm_auth: r.winrm_auth, winrm_port: r.winrm_port,
          winrm_use_ssl: r.winrm_use_ssl, winrm_encryption: r.encryption
        })
      }
      setDiag(null); setTest(null)
    } catch (e) { setNodeErr(messageOf(e)) } finally { setApplying(false) }
  }

  /** Test first, then save with whatever connected. A failed test stops
   *  here and offers "Add anyway" - for a server that is down right now but
   *  should still be watched. */
  async function addNode(force = false) {
    setNodeErr('')
    let settings = node
    if (!force) {
      const tested = await testConnection()
      if (!tested.result.reachable) return
      settings = tested.settings
    }
    try {
      await api.createNode({
        hostname: settings.hostname, credential_id: settings.credential_id,
        cluster_id: settings.cluster_id || null, winrm_port: Number(settings.winrm_port),
        winrm_use_ssl: settings.winrm_use_ssl, winrm_auth: settings.winrm_auth,
        winrm_encryption: settings.winrm_encryption
      })
      setNode({ ...settings, hostname: '' }); closeDrawer(); refresh()
    } catch (e) { setNodeErr(messageOf(e)) }
  }

  async function saveNode() {
    if (!editNode) return
    setNodeErr('')
    try {
      await api.updateNode(editNode.id, {
        display_name: editNode.display_name || null,
        credential_id: editNode.credential_id,
        winrm_port: Number(editNode.winrm_port),
        winrm_use_ssl: editNode.winrm_use_ssl,
        winrm_auth: editNode.winrm_auth,
        winrm_encryption: editNode.winrm_encryption,
        // An empty selection means "no cluster", which needs the explicit flag
        // because a null cluster_id is how the API says "unchanged".
        ...(editNode.cluster_id ? { cluster_id: editNode.cluster_id } : { clear_cluster: true })
      })
      closeDrawer(); refresh()
    } catch (e) { setNodeErr(messageOf(e)) }
  }

  async function toggleNode(n: Node, enabled: boolean) {
    setNodeErr('')
    try { await api.updateNode(n.id, { enabled }); refresh() } catch (e) { setNodeErr(messageOf(e)) }
  }

  async function removeNode(n: Node) {
    if (!confirm(t('setup.confirmDeleteNode', { name: n.hostname }))) return
    setNodeErr('')
    try { await api.deleteNode(n.id); refresh() } catch (e) { setNodeErr(messageOf(e)) }
  }

  /* --------------------------------------------------- maintenance windows */
  async function addMaintenanceWindow() {
    setWinErr('')
    try {
      await api.createMaintenanceWindow({
        cluster_id: win.scopeType === 'cluster' ? win.scopeId : null,
        node_id: win.scopeType === 'node' ? win.scopeId : null,
        reason: win.reason,
        starts_at: new Date(win.startsAt).toISOString(),
        ends_at: new Date(win.endsAt).toISOString()
      })
      setWin({ scopeType: 'cluster', scopeId: '', reason: '', startsAt: '', endsAt: '' })
      closeDrawer(); refresh()
    } catch (e) { setWinErr(messageOf(e)) }
  }

  const credOf = (id: string | null) => creds.find((c) => c.id === id)?.name || '—'

  const stages = useMemo(() => ([
    {
      id: 'credentials' as Stage, icon: KeyRound, n: 1,
      label: t('setup.credentials'), count: creds.length, done: creds.length > 0,
      what: t('setup.primer.credential.what'), optional: false,
      // The connector text is the whole point of the rail: it says how this
      // stage reaches the next one, in the words somebody would use out loud.
      link: t('setup.flow.credentialToServer')
    },
    {
      id: 'servers' as Stage, icon: Server, n: 2,
      label: t('nodes.title'), count: nodes.length, done: nodes.length > 0,
      what: t('setup.primer.node.what'), optional: false,
      link: t('setup.flow.serverToCluster')
    },
    {
      id: 'clusters' as Stage, icon: Boxes, n: 3,
      label: t('setup.clusters'), count: clusters.length, done: clusters.length > 0,
      what: t('setup.primer.cluster.what'), optional: true,
      link: null
    },
    {
      id: 'maintenance' as Stage, icon: CalendarClock, n: 4,
      label: t('setup.maintenanceWindows'), count: windows.length, done: windows.length > 0,
      what: t('setup.flow.maintenanceWhat'), optional: true,
      link: null
    },
    {
      id: 'alerts' as Stage, icon: Bell, n: 5,
      label: t('routes.title'), count: routeCount, done: routeCount > 0,
      what: t('routes.what'), optional: true,
      link: null
    }
  ]), [creds.length, nodes.length, clusters.length, windows.length, routeCount, t])

  const active = stages.find((s) => s.id === stage)!

  return (
    <div className="setup-shell">
      <div className="page-head setup-head">
        <div>
          <h1>{t('setup.title')}</h1>
          <div className="page-sub">{t('setup.subtitle')}</div>
        </div>
      </div>

      {/* --------------------------------------------------------- the chain */}
      <nav className="setup-flow" aria-label={t('setup.flow.aria')}>
        {stages.map((s, i) => (
          <Fragment key={s.id}>
            <button className={`setup-stage${stage === s.id ? ' active' : ''}${s.done ? ' done' : ''}`}
                    onClick={() => setStage(s.id)}
                    aria-current={stage === s.id ? 'step' : undefined}>
              <span className="setup-stage-mark">
                {s.done ? <Check size={13} /> : s.n}
              </span>
              <span className="setup-stage-text">
                <span className="setup-stage-label">
                  {s.label}
                  <span className="setup-stage-count">{s.count}</span>
                </span>
                <span className="setup-stage-what">{s.what}</span>
              </span>
              <s.icon size={15} className="setup-stage-icon" />
            </button>
            {i < stages.length - 1 && (
              <span className="setup-link" aria-hidden="true">
                <ChevronRight size={14} className="setup-link-arrow" />
                {s.link && <span className="setup-link-text">{s.link}</span>}
              </span>
            )}
          </Fragment>
        ))}
      </nav>

      {!isAdmin && (
        <div className="notice notice-info" style={{ marginBlockEnd: 'var(--space-5)' }}>
          <ShieldCheck size={15} />
          <div><strong>{t('auth.readOnlyTitle')}</strong><p>{t('auth.readOnlyBody')}</p></div>
        </div>
      )}

      {/* Native: a disabled fieldset disables every control inside it, so a
          viewer can read the whole page but cannot start a change that the
          API would refuse with 403. */}
      <fieldset disabled={!isAdmin} style={{ border: 0, padding: 0, margin: 0, minInlineSize: 0 }}>

      {/* ------------------------------------------------------ working pane */}
      <section className="panel setup-pane">
        <div className="panel-head setup-pane-head">
          <span className="panel-title">{active.label}</span>
          <span className={`pill pill-${active.done ? 'ok' : active.optional ? 'unknown' : 'warn'}`}>
            {active.done ? t('setup.stepDone')
              : active.optional ? t('setup.stepOptional') : t('setup.stepTodo')}
          </span>
          <span className="setup-pane-blurb">{blurbFor(stage, t)}</span>
          <button className="btn btn-primary btn-sm setup-add"
                  disabled={stage === 'servers' && creds.length === 0}
                  onClick={() => {
                    if (stage === 'credentials') setDrawer({ kind: 'credential', mode: 'create' })
                    if (stage === 'servers') setDrawer({ kind: 'server', mode: 'create' })
                    if (stage === 'clusters') setDrawer({ kind: 'cluster', mode: 'create' })
                    if (stage === 'maintenance') setDrawer({ kind: 'window', mode: 'create' })
                    if (stage === 'alerts') setRouteForm(true)
                  }}>
            <Plus size={14} /> {addLabelFor(stage, t)}
          </button>
        </div>

        <div className="setup-pane-body">
          {stage === 'credentials' && (
            <>
              {credErr && <ErrorNote message={credErr} onDismiss={() => setCredErr('')} />}
              {creds.length === 0 ? <Empty text={t('setup.noCredentialsYet')} /> : (
                <table className="table">
                  <thead>
                    <tr>
                      <th>{t('setup.credentialName')}</th>
                      <th>{t('setup.account')}</th>
                      <th>{t('setup.usedBy')}</th>
                      <th />
                    </tr>
                  </thead>
                  <tbody>
                    {creds.map((c) => {
                      const users = nodes.filter((n) => n.credential_id === c.id)
                      return (
                        <tr key={c.id}>
                          <td>{c.name}</td>
                          <td className="mono">{c.domain ? `${c.domain}\\${c.username}` : c.username}</td>
                          <td className="dim">
                            {users.length === 0 ? t('setup.usedByNone')
                              : t('setup.usedByCount', { count: users.length })}
                          </td>
                          <td className="row-actions">
                            <button className="btn btn-ghost btn-sm" title={t('setup.edit')}
                                    onClick={() => {
                                      setEditCred({
                                        id: c.id, name: c.name, domain: c.domain || '',
                                        username: c.username, password: ''
                                      })
                                      setDrawer({ kind: 'credential', mode: 'edit' })
                                    }}>
                              <Pencil size={13} />
                            </button>
                            <button className="btn btn-ghost btn-sm" title={t('setup.delete')}
                                    onClick={() => removeCredential(c)}>
                              <Trash2 size={13} />
                            </button>
                          </td>
                        </tr>
                      )
                    })}
                  </tbody>
                </table>
              )}
            </>
          )}

          {stage === 'servers' && (
            <>
              {nodeErr && <ErrorNote message={nodeErr} onDismiss={() => setNodeErr('')} />}
              {creds.length === 0 ? <Empty text={t('setup.noCredentials')} /> :
                nodes.length === 0 ? <Empty text={t('setup.noNodesYet')} /> : (
                <table className="table">
                  <thead>
                    <tr>
                      <th>{t('nodes.host')}</th>
                      <th>{t('nodes.cluster')}</th>
                      <th>{t('setup.selectCredential')}</th>
                      <th>{t('setup.connection')}</th>
                      <th />
                    </tr>
                  </thead>
                  <tbody>
                    {nodes.map((n) => (
                      <tr key={n.id} className={n.enabled ? undefined : 'dim'}>
                        <td>
                          <span className="mono">{n.hostname}</span>
                          {n.display_name && <div className="stat-note">{n.display_name}</div>}
                          {!n.enabled && <span className="pill pill-unknown">{t('setup.paused')}</span>}
                        </td>
                        <td className="dim">{n.cluster_slug || t('setup.none')}</td>
                        <td className="dim">{credOf(n.credential_id)}</td>
                        <td className="mono dim">
                          {n.winrm_use_ssl ? 'https' : 'http'}:{n.winrm_port} · {n.winrm_auth}
                          {(n.winrm_encryption || 'auto') !== 'auto' && ` · ${n.winrm_encryption}`}
                        </td>
                        <td className="row-actions">
                          <button className="btn btn-ghost btn-sm"
                                  title={n.enabled ? t('setup.pause') : t('setup.resume')}
                                  onClick={() => toggleNode(n, !n.enabled)}>
                            {n.enabled ? <Pause size={13} /> : <Play size={13} />}
                          </button>
                          <button className="btn btn-ghost btn-sm" title={t('setup.edit')}
                                  onClick={() => {
                                    setEditNode({
                                      id: n.id, hostname: n.hostname,
                                      display_name: n.display_name || '',
                                      cluster_id: n.cluster_id || '',
                                      credential_id: n.credential_id || '',
                                      winrm_port: n.winrm_port, winrm_use_ssl: n.winrm_use_ssl,
                                      winrm_auth: n.winrm_auth,
                                      winrm_encryption: n.winrm_encryption || 'auto'
                                    })
                                    setDrawer({ kind: 'server', mode: 'edit' })
                                  }}>
                            <Pencil size={13} />
                          </button>
                          <button className="btn btn-ghost btn-sm" title={t('setup.delete')}
                                  onClick={() => removeNode(n)}>
                            <Trash2 size={13} />
                          </button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              )}
            </>
          )}

          {stage === 'clusters' && (
            <>
              {clusterErr && <ErrorNote message={clusterErr} onDismiss={() => setClusterErr('')} />}
              {clusters.length === 0 ? <Empty text={t('setup.noClustersYet')} /> : (
                <table className="table">
                  <thead>
                    <tr>
                      <th>{t('setup.clusterSlug')}</th>
                      <th>{t('setup.clusterName')}</th>
                      <th>{t('setup.vipHostname')}</th>
                      <th className="num">{t('cluster.nodes')}</th>
                      <th />
                    </tr>
                  </thead>
                  <tbody>
                    {clusters.map((c) => (
                      <tr key={c.id}>
                        <td className="mono">{c.slug}</td>
                        <td>{c.name}</td>
                        <td className="dim">{c.vip_hostname || '—'}</td>
                        <td className="num">{c.node_count}</td>
                        <td className="row-actions">
                          <button className="btn btn-ghost btn-sm" title={t('setup.edit')}
                                  onClick={() => {
                                    setEditCluster({
                                      id: c.id, slug: c.slug, name: c.name,
                                      vip_hostname: c.vip_hostname || '',
                                      vip_url: c.vip_url || '', lb_type: c.lb_type
                                    })
                                    setDrawer({ kind: 'cluster', mode: 'edit' })
                                  }}>
                            <Pencil size={13} />
                          </button>
                          <button className="btn btn-ghost btn-sm" title={t('setup.delete')}
                                  onClick={() => removeCluster(c)}>
                            <Trash2 size={13} />
                          </button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              )}
            </>
          )}

          {stage === 'maintenance' && (
            <>
              {winErr && <ErrorNote message={winErr} onDismiss={() => setWinErr('')} />}
              {windows.length === 0 ? <Empty text={t('setup.noWindows')} /> : (
                <table className="table">
                  <thead>
                    <tr>
                      <th>{t('setup.scope')}</th>
                      <th>{t('setup.reason')}</th>
                      <th>{t('setup.startsAt')}</th>
                      <th />
                      <th />
                    </tr>
                  </thead>
                  <tbody>
                    {windows.map((w) => (
                      <tr key={w.id}>
                        <td className="mono">{w.scope_label}</td>
                        <td>{w.reason}</td>
                        <td className="dim">
                          {new Date(w.starts_at).toLocaleString()} → {new Date(w.ends_at).toLocaleString()}
                        </td>
                        <td>{w.active && <span className="pill pill-warn">{t('setup.active')}</span>}</td>
                        <td className="row-actions">
                          <button className="btn btn-ghost btn-sm" title={t('setup.delete')}
                                  onClick={() => api.deleteMaintenanceWindow(w.id).then(refresh)
                                    .catch((e) => setWinErr(messageOf(e)))}>
                            <Trash2 size={13} />
                          </button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              )}
            </>
          )}
          {stage === 'alerts' && (
            <AlertRoutes clusters={clusters} formOpen={routeForm}
                         onCloseForm={() => setRouteForm(false)} onCount={setRouteCount} />
          )}
        </div>
      </section>
      </fieldset>

      {/* -------------------------------------------------------- the drawer */}
      {drawer && (
        <div className="drawer-backdrop" {...backdrop}>
          <aside className="drawer setup-drawer"
                 role="dialog" aria-modal="true">
            <header className="drawer-head">
              <div>
                <h2>{drawerTitle(drawer, t)}</h2>
                <div className="page-sub">{drawerBlurb(drawer, t)}</div>
              </div>
              <button className="icon-btn" onClick={closeDrawer} aria-label={t('common.close')}>
                <X size={16} />
              </button>
            </header>

            <div className="drawer-body">
              {/* ----------------------------------------------- credential */}
              {drawer.kind === 'credential' && drawer.mode === 'create' && (
                <>
                  {credErr && <ErrorNote message={credErr} onDismiss={() => setCredErr('')} />}
                  <div className="field">
                    <label>{t('setup.credentialName')}</label>
                    <input value={cred.name} autoFocus
                           onChange={(e) => setCred({ ...cred, name: e.target.value })}
                           placeholder="svc-farmsight" />
                    <span className="field-hint">{t('setup.credentialNameHint')}</span>
                  </div>
                  <div className="field-row">
                    <div className="field">
                      <label>{t('setup.domain')}</label>
                      <input value={cred.domain} placeholder="EXAMPLE"
                             onChange={(e) => setCred({ ...cred, domain: e.target.value })} />
                    </div>
                    <div className="field">
                      <label>{t('setup.username')}</label>
                      <input value={cred.username}
                             onChange={(e) => setCred({ ...cred, username: e.target.value })} />
                    </div>
                  </div>
                  <div className="field">
                    <label>{t('setup.password')}</label>
                    <input type="password" value={cred.password}
                           onChange={(e) => setCred({ ...cred, password: e.target.value })} />
                  </div>

                  {/* Verification. Until this existed a mistyped password was
                      accepted in silence and only showed up later as a node
                      that would not collect - which looks like a firewall
                      problem, not a typo. */}
                  <div className="field">
                    <label>{t('setup.verifyAgainst')}</label>
                    <input className="mono" value={cred.probeHost}
                           onChange={(e) => setCred({ ...cred, probeHost: e.target.value })}
                           placeholder="web-01.example.local" />
                    <span className="field-hint">{t('setup.verifyAgainstHint')}</span>
                  </div>

                  {verdict && (
                    <div className={verdict.valid ? 'narrative' : 'login-error'}>
                      <div className="inline-row">
                        {verdict.valid ? <ShieldCheck size={15} color="var(--ok)" />
                          : <XCircle size={15} />}
                        <span>{verdict.detail}</span>
                      </div>
                      {verdict.error && <div className="stat-note">{verdict.error}</div>}
                    </div>
                  )}
                  {verdict && !verdict.valid && verdict.hint_detail && (
                    <CollectionHint hint={verdict.hint_detail} />
                  )}
                </>
              )}

              {drawer.kind === 'credential' && drawer.mode === 'edit' && editCred && (
                <>
                  {credErr && <ErrorNote message={credErr} onDismiss={() => setCredErr('')} />}
                  <div className="field">
                    <label>{t('setup.credentialName')}</label>
                    <input value={editCred.name} autoFocus
                           onChange={(e) => setEditCred({ ...editCred, name: e.target.value })} />
                  </div>
                  <div className="field-row">
                    <div className="field">
                      <label>{t('setup.domain')}</label>
                      <input value={editCred.domain}
                             onChange={(e) => setEditCred({ ...editCred, domain: e.target.value })} />
                    </div>
                    <div className="field">
                      <label>{t('setup.username')}</label>
                      <input value={editCred.username}
                             onChange={(e) => setEditCred({ ...editCred, username: e.target.value })} />
                    </div>
                  </div>
                  <div className="field">
                    <label>{t('setup.newPassword')}</label>
                    <input type="password" value={editCred.password}
                           placeholder={t('setup.passwordUnchanged')}
                           onChange={(e) => setEditCred({ ...editCred, password: e.target.value })} />
                    <span className="field-hint">{t('setup.passwordUnchangedHint')}</span>
                  </div>
                </>
              )}

              {/* --------------------------------------------------- server */}
              {drawer.kind === 'server' && drawer.mode === 'create' && (
                <>
                  {nodeErr && <ErrorNote message={nodeErr} onDismiss={() => setNodeErr('')} />}
                  <div className="field">
                    <label>{t('setup.hostname')}</label>
                    <input value={node.hostname} className="mono" autoFocus
                           onChange={(e) => setNode({ ...node, hostname: e.target.value })}
                           placeholder="web-01.example.local" />
                    <span className="field-hint">{t('setup.hostnameHint')}</span>
                  </div>
                  <div className="field-row">
                    <div className="field">
                      <label>{t('setup.selectCredential')}</label>
                      <select value={node.credential_id}
                              onChange={(e) => setNode({ ...node, credential_id: e.target.value })}>
                        <option value="">—</option>
                        {creds.map((c) => <option key={c.id} value={c.id}>{c.name}</option>)}
                      </select>
                    </div>
                    <div className="field">
                      <label>{t('setup.selectCluster')}</label>
                      <select value={node.cluster_id}
                              onChange={(e) => setNode({ ...node, cluster_id: e.target.value })}>
                        <option value="">{t('setup.none')}</option>
                        {clusters.map((c) => <option key={c.id} value={c.id}>{c.name}</option>)}
                      </select>
                      <span className="field-hint">{t('setup.clusterOptionalHint')}</span>
                    </div>
                  </div>
                  <div className="field-row">
                    <div className="field">
                      <label>{t('setup.port')}</label>
                      <input type="number" value={node.winrm_port}
                             onChange={(e) => setNode({ ...node, winrm_port: Number(e.target.value) })} />
                      <span className="field-hint">{t('setup.portHint')}</span>
                    </div>
                    <div className="field">
                      <label>{t('setup.auth')}</label>
                      <select value={node.winrm_auth}
                              onChange={(e) => setNode({ ...node, winrm_auth: e.target.value })}>
                        {/* Negotiate first, and it was missing entirely before. It is the only
                            option that lets the server choose - Kerberos where a ticket can be
                            obtained, NTLM where it cannot - so on an estate that has disabled
                            raw NTLM there was previously no setting here that could work. */}
                        {authOption('negotiate', 'Negotiate')}
                        {authOption('ntlm', 'NTLM')}
                        {authOption('kerberos', 'Kerberos')}
                        {authOption('credssp', 'CredSSP')}
                        {authOption('basic', 'Basic')}
                      </select>
                      {authNote(node.winrm_auth) && (
                        <span className="field-hint">{authNote(node.winrm_auth)}</span>
                      )}
                      <label className="setup-check">
                        <input type="checkbox" checked={node.winrm_use_ssl}
                               onChange={(e) => setNode({
                                 ...node, winrm_use_ssl: e.target.checked,
                                 winrm_port: e.target.checked ? 5986 : 5985
                               })} />
                        <span>{t('setup.useSsl')}</span>
                      </label>
                    </div>
                    <div className="field">
                      <label>{t('setup.encryption')}</label>
                      <select value={node.winrm_encryption}
                              onChange={(e) => setNode({ ...node, winrm_encryption: e.target.value })}>
                        <option value="auto">{t('setup.encryptionAuto')}</option>
                        <option value="never">{t('setup.encryptionNever')}</option>
                      </select>
                      <span className="field-hint">{t('setup.encryptionHint')}</span>
                    </div>
                  </div>

                  {test && (
                    <div className={test.reachable ? 'narrative' : 'login-error'}>
                      <div className="inline-row">
                        {test.reachable ? <CheckCircle2 size={15} color="var(--ok)" />
                          : <XCircle size={15} />}
                        <span>
                          {test.reachable
                            ? t('nodes.testOk', { ms: test.duration_ms, sites: test.sites, pools: test.pools })
                            : `${t('nodes.testFailed')}: ${test.error}`}
                        </span>
                      </div>
                      {test.reachable && test.adjusted && (
                        <div className="stat-note">
                          {t('nodes.autoDetected', {
                            auth: test.adjusted.winrm_auth.toUpperCase(),
                            proto: test.adjusted.winrm_use_ssl ? 'HTTPS' : 'HTTP',
                            port: test.adjusted.winrm_port,
                            enc: test.adjusted.winrm_encryption
                          })}
                        </div>
                      )}
                      {/* A reachable node can still be collecting almost
                          nothing - the script records per-stage failures
                          instead of failing outright, so surface them here
                          rather than letting the node be added and quietly
                          return no inventory. */}
                      {test.reachable && (test.collection_errors?.length ?? 0) > 0 && (
                        <div className="stat-note">
                          {t('nodes.testStageErrors')}
                          <ul className="tight-list">
                            {test.collection_errors!.map((e, i) => (
                              <li key={i}><span className="mono">{e.stage}</span>: {e.message}</li>
                            ))}
                          </ul>
                        </div>
                      )}
                      {test.reachable && test.sites === 0 && test.pools === 0 && (
                        <div className="stat-note">{t('nodes.testNoInventory')}</div>
                      )}
                      {/* A connection test is bounded so it cannot outlive the
                          proxy in front of the API. On a large node that means
                          it reads part of the inventory and stops, which is a
                          success - but it must not be shown as a complete
                          read, or the node gets added on a false impression. */}
                      {test.reachable && test.partial && (
                        <div className="stat-note">
                          {t('nodes.testPartial', { seconds: test.budget_seconds ?? 60 })}
                          {(test.skipped?.length ?? 0) > 0 && (
                            <> <span className="mono" dir="ltr">{test.skipped!.join(', ')}</span></>
                          )}
                        </div>
                      )}
                      {!test.reachable && !test.hint_detail && test.hint && (
                        <div className="stat-note">{test.hint}</div>
                      )}
                    </div>
                  )}
                  {test && !test.reachable && test.hint_detail && (
                    <CollectionHint hint={test.hint_detail} />
                  )}
                  {/* The probe's report. It runs automatically behind a failed
                      test, so in the normal case this appears without anyone
                      asking for it - which is the point: the operator should
                      not have to know a diagnostic exists to be given the
                      answer it found. */}
                  {diag && (
                    <TransportDiagnosis report={diag} onApply={applyRecommended} applying={applying} />
                  )}
                  {test && !test.reachable && !diag && test.diagnosis_error && (
                    <div className="stat-note">{t('diag.unavailable')}</div>
                  )}
                </>
              )}

              {drawer.kind === 'server' && drawer.mode === 'edit' && editNode && (
                <>
                  {nodeErr && <ErrorNote message={nodeErr} onDismiss={() => setNodeErr('')} />}
                  <div className="field-row">
                    <div className="field">
                      <label>{t('setup.hostname')}</label>
                      <input className="mono" value={editNode.hostname} disabled />
                      <span className="field-hint">{t('setup.hostnameFixedHint')}</span>
                    </div>
                    <div className="field">
                      <label>{t('setup.displayName')}</label>
                      <input value={editNode.display_name} autoFocus
                             onChange={(e) => setEditNode({ ...editNode, display_name: e.target.value })} />
                    </div>
                  </div>
                  <div className="field-row">
                    <div className="field">
                      <label>{t('setup.selectCluster')}</label>
                      <select value={editNode.cluster_id}
                              onChange={(e) => setEditNode({ ...editNode, cluster_id: e.target.value })}>
                        <option value="">{t('setup.none')}</option>
                        {clusters.map((c) => <option key={c.id} value={c.id}>{c.name}</option>)}
                      </select>
                    </div>
                    <div className="field">
                      <label>{t('setup.selectCredential')}</label>
                      <select value={editNode.credential_id}
                              onChange={(e) => setEditNode({ ...editNode, credential_id: e.target.value })}>
                        {creds.map((c) => <option key={c.id} value={c.id}>{c.name}</option>)}
                      </select>
                    </div>
                  </div>
                  <div className="field-row">
                    <div className="field">
                      <label>{t('setup.port')}</label>
                      <input type="number" value={editNode.winrm_port}
                             onChange={(e) => setEditNode({ ...editNode, winrm_port: Number(e.target.value) })} />
                    </div>
                    <div className="field">
                      <label>{t('setup.auth')}</label>
                      <select value={editNode.winrm_auth}
                              onChange={(e) => setEditNode({ ...editNode, winrm_auth: e.target.value })}>
                        {/* Negotiate first, and it was missing entirely before. It is the only
                            option that lets the server choose - Kerberos where a ticket can be
                            obtained, NTLM where it cannot - so on an estate that has disabled
                            raw NTLM there was previously no setting here that could work. */}
                        {authOption('negotiate', 'Negotiate')}
                        {authOption('ntlm', 'NTLM')}
                        {authOption('kerberos', 'Kerberos')}
                        {authOption('credssp', 'CredSSP')}
                        {authOption('basic', 'Basic')}
                      </select>
                      {authNote(editNode.winrm_auth) && (
                        <span className="field-hint">{authNote(editNode.winrm_auth)}</span>
                      )}
                      <label className="setup-check">
                        <input type="checkbox" checked={editNode.winrm_use_ssl}
                               onChange={(e) => setEditNode({
                                 ...editNode, winrm_use_ssl: e.target.checked,
                                 winrm_port: e.target.checked ? 5986 : 5985
                               })} />
                        <span>{t('setup.useSslShort')}</span>
                      </label>
                    </div>
                    <div className="field">
                      <label>{t('setup.encryption')}</label>
                      <select value={editNode.winrm_encryption}
                              onChange={(e) => setEditNode({ ...editNode, winrm_encryption: e.target.value })}>
                        <option value="auto">{t('setup.encryptionAuto')}</option>
                        <option value="never">{t('setup.encryptionNever')}</option>
                      </select>
                      <span className="field-hint">{t('setup.encryptionHint')}</span>
                    </div>
                  </div>
                  {/* A node that was added months ago and has been failing ever
                      since never goes through the create flow again, so the
                      probe has to be reachable from here too. */}
                  {diag && (
                    <TransportDiagnosis report={diag} onApply={applyRecommended} applying={applying} />
                  )}
                </>
              )}

              {/* -------------------------------------------------- cluster */}
              {drawer.kind === 'cluster' && drawer.mode === 'create' && (
                <>
                  {clusterErr && <ErrorNote message={clusterErr} onDismiss={() => setClusterErr('')} />}
                  <div className="field-row">
                    <div className="field">
                      <label>{t('setup.clusterName')}</label>
                      <input value={cluster.name} autoFocus placeholder="Web farm 1"
                             onChange={(e) => {
                               const name = e.target.value
                               setCluster((prev) => ({
                                 ...prev, name,
                                 slug: prev.slug === '' || prev.slug === autoSlugFrom(prev.name)
                                   ? autoSlugFrom(name) : prev.slug
                               }))
                             }} />
                    </div>
                    <div className="field">
                      <label>{t('setup.clusterSlug')}</label>
                      <input className="mono" value={cluster.slug} placeholder="web-farm-1"
                             onChange={(e) => setCluster({ ...cluster, slug: e.target.value })} />
                      <span className="field-hint">{t('setup.clusterSlugHint')}</span>
                    </div>
                  </div>
                  <div className="field-row">
                    <div className="field">
                      <label>{t('setup.vipHostname')}</label>
                      <input value={cluster.vip_hostname} placeholder="farm1.example.local"
                             onChange={(e) => setCluster({ ...cluster, vip_hostname: e.target.value })} />
                    </div>
                    <div className="field">
                      <label>{t('setup.vipUrl')}</label>
                      <input value={cluster.vip_url} placeholder="https://farm1.example.local"
                             onChange={(e) => setCluster({ ...cluster, vip_url: e.target.value })} />
                    </div>
                  </div>
                  <div className="field">
                    <label>{t('setup.lbType')}</label>
                    <select value={cluster.lb_type}
                            onChange={(e) => setCluster({ ...cluster, lb_type: e.target.value })}>
                      <option value="none">{t('setup.none')}</option>
                      <option value="f5">F5</option>
                      <option value="netscaler">NetScaler</option>
                      <option value="haproxy">HAProxy</option>
                      <option value="arr">ARR</option>
                    </select>
                  </div>
                </>
              )}

              {drawer.kind === 'cluster' && drawer.mode === 'edit' && editCluster && (
                <>
                  {clusterErr && <ErrorNote message={clusterErr} onDismiss={() => setClusterErr('')} />}
                  <div className="field-row">
                    <div className="field">
                      <label>{t('setup.clusterSlug')}</label>
                      <input className="mono" value={editCluster.slug} disabled />
                      <span className="field-hint">{t('setup.slugFixedHint')}</span>
                    </div>
                    <div className="field">
                      <label>{t('setup.clusterName')}</label>
                      <input value={editCluster.name} autoFocus
                             onChange={(e) => setEditCluster({ ...editCluster, name: e.target.value })} />
                    </div>
                  </div>
                  <div className="field-row">
                    <div className="field">
                      <label>{t('setup.vipHostname')}</label>
                      <input value={editCluster.vip_hostname}
                             onChange={(e) => setEditCluster({ ...editCluster, vip_hostname: e.target.value })} />
                    </div>
                    <div className="field">
                      <label>{t('setup.vipUrl')}</label>
                      <input value={editCluster.vip_url}
                             onChange={(e) => setEditCluster({ ...editCluster, vip_url: e.target.value })} />
                    </div>
                  </div>
                  <div className="field">
                    <label>{t('setup.lbType')}</label>
                    <select value={editCluster.lb_type}
                            onChange={(e) => setEditCluster({ ...editCluster, lb_type: e.target.value })}>
                      <option value="none">{t('setup.none')}</option>
                      <option value="f5">F5</option>
                      <option value="netscaler">NetScaler</option>
                      <option value="haproxy">HAProxy</option>
                      <option value="arr">ARR</option>
                    </select>
                  </div>
                </>
              )}

              {/* --------------------------------------------------- window */}
              {drawer.kind === 'window' && (
                <>
                  {winErr && <ErrorNote message={winErr} onDismiss={() => setWinErr('')} />}
                  <p className="stat-note">{t('setup.maintenanceWindowsNote')}</p>
                  <div className="field-row">
                    <div className="field">
                      <label>{t('setup.scope')}</label>
                      <select value={win.scopeType}
                              onChange={(e) => setWin({ ...win, scopeType: e.target.value, scopeId: '' })}>
                        <option value="cluster">{t('setup.scopeCluster')}</option>
                        <option value="node">{t('setup.scopeNode')}</option>
                      </select>
                    </div>
                    <div className="field">
                      <label>
                        {win.scopeType === 'cluster' ? t('setup.scopeCluster') : t('setup.scopeNode')}
                      </label>
                      <select value={win.scopeId}
                              onChange={(e) => setWin({ ...win, scopeId: e.target.value })}>
                        <option value="">—</option>
                        {(win.scopeType === 'cluster' ? clusters : nodes).map((item) => (
                          <option key={item.id} value={item.id}>
                            {'name' in item ? item.name : item.hostname}
                          </option>
                        ))}
                      </select>
                    </div>
                  </div>
                  <div className="field">
                    <label>{t('setup.reason')}</label>
                    <input value={win.reason} placeholder={t('setup.reasonPlaceholder')}
                           onChange={(e) => setWin({ ...win, reason: e.target.value })} />
                  </div>
                  <div className="field-row">
                    <div className="field">
                      <label>{t('setup.startsAt')}</label>
                      <input type="datetime-local" value={win.startsAt}
                             onChange={(e) => setWin({ ...win, startsAt: e.target.value })} />
                    </div>
                    <div className="field">
                      <label>{t('setup.endsAt')}</label>
                      <input type="datetime-local" value={win.endsAt}
                             onChange={(e) => setWin({ ...win, endsAt: e.target.value })} />
                    </div>
                  </div>
                </>
              )}
            </div>

            <footer className="drawer-foot setup-drawer-foot">
              {drawer.kind === 'credential' && drawer.mode === 'create' && (
                <>
                  <button className="btn btn-primary" onClick={addCredential}
                          disabled={!cred.name || !cred.username || !cred.password}>
                    <Plus size={14} /> {t('setup.addCredential')}
                  </button>
                  <button className="btn" onClick={verifyCredential}
                          disabled={!cred.username || !cred.password || verifying}>
                    {verifying ? <span className="spinner" /> : <ShieldCheck size={14} />}
                    {verifying ? t('setup.verifying') : t('setup.verify')}
                  </button>
                  {!verdict && cred.username && cred.password && (
                    <span className="stat-note">{t('setup.unverifiedNote')}</span>
                  )}
                </>
              )}
              {drawer.kind === 'credential' && drawer.mode === 'edit' && (
                <button className="btn btn-primary" onClick={saveCredential}>
                  <Check size={14} /> {t('setup.save')}
                </button>
              )}
              {drawer.kind === 'server' && drawer.mode === 'create' && (
                <>
                  <button className="btn btn-primary" onClick={() => addNode()}
                          disabled={!node.hostname || !node.credential_id || testing}>
                    {testing ? <span className="spinner" /> : <Plus size={14} />}
                    {testing ? t('nodes.testing') : t('nodes.testAndAdd')}
                  </button>
                  {test && !test.reachable && !testing && (
                    <button className="btn" onClick={() => addNode(true)}
                            title={t('nodes.addAnywayHint')}>
                      {t('nodes.addAnyway')}
                    </button>
                  )}
                  <button className="btn" onClick={() => testConnection()}
                          disabled={!node.hostname || !node.credential_id || testing}>
                    {testing ? <span className="spinner" /> : null}
                    {testing ? t('nodes.testing') : t('nodes.test')}
                  </button>
                  <button className="btn btn-ghost" onClick={() => runDiagnose()}
                          disabled={!node.hostname || !node.credential_id || diagnosing || testing}
                          title={t('diag.buttonHint')}>
                    {diagnosing ? <span className="spinner" /> : <Stethoscope size={14} />}
                    {diagnosing ? t('diag.running') : t('diag.button')}
                  </button>
                </>
              )}
              {drawer.kind === 'server' && drawer.mode === 'edit' && editNode && (
                <>
                  <button className="btn btn-primary" onClick={saveNode}>
                    <Check size={14} /> {t('setup.save')}
                  </button>
                  <button className="btn btn-ghost" onClick={() => runDiagnose(editNode.id)}
                          disabled={diagnosing} title={t('diag.buttonHint')}>
                    {diagnosing ? <span className="spinner" /> : <Stethoscope size={14} />}
                    {diagnosing ? t('diag.running') : t('diag.button')}
                  </button>
                </>
              )}
              {drawer.kind === 'cluster' && drawer.mode === 'create' && (
                <button className="btn btn-primary" onClick={addCluster}
                        disabled={!cluster.name || !/^[a-z0-9][a-z0-9-]{1,62}$/.test(cluster.slug)}>
                  <Plus size={14} /> {t('setup.addCluster')}
                </button>
              )}
              {drawer.kind === 'cluster' && drawer.mode === 'edit' && (
                <button className="btn btn-primary" onClick={saveCluster}>
                  <Check size={14} /> {t('setup.save')}
                </button>
              )}
              {drawer.kind === 'window' && (
                <button className="btn btn-primary" onClick={addMaintenanceWindow}
                        disabled={!win.scopeId || !win.reason || !win.startsAt || !win.endsAt}>
                  <Plus size={14} /> {t('setup.addWindow')}
                </button>
              )}
              <button className="btn btn-ghost" onClick={closeDrawer}>{t('setup.cancel')}</button>
            </footer>
          </aside>
        </div>
      )}
    </div>
  )
}

function Empty({ text }: { text: string }) {
  return <div className="empty">{text}</div>
}

function blurbFor(stage: Stage, t: (k: string) => string): string {
  return {
    credentials: t('setup.credentialsNote'),
    servers: t('setup.nodesNote'),
    clusters: t('setup.clustersNote'),
    maintenance: t('setup.maintenanceWindowsNote'),
    alerts: t('routes.note')
  }[stage]
}

function addLabelFor(stage: Stage, t: (k: string) => string): string {
  return {
    credentials: t('setup.addCredential'),
    servers: t('nodes.add'),
    clusters: t('setup.addCluster'),
    maintenance: t('setup.addWindow'),
    alerts: t('routes.add')
  }[stage]
}

function drawerTitle(d: NonNullable<DrawerState>, t: (k: string) => string): string {
  const create = d.mode === 'create'
  if (d.kind === 'credential') return create ? t('setup.addCredential') : t('setup.editCredential')
  if (d.kind === 'server') return create ? t('nodes.add') : t('setup.editServer')
  if (d.kind === 'cluster') return create ? t('setup.addCluster') : t('setup.editCluster')
  return t('setup.addWindow')
}

function drawerBlurb(d: NonNullable<DrawerState>, t: (k: string) => string): string {
  if (d.kind === 'credential') return t('setup.primer.credential.why')
  if (d.kind === 'server') return t('setup.primer.node.why')
  if (d.kind === 'cluster') return t('setup.primer.cluster.why')
  return t('setup.maintenanceWindowsNote')
}
