/**
 * API client. Single origin in production (nginx proxies /api to the backend),
 * so the session cookie is first-party and no CORS negotiation happens.
 */

export interface ApiError extends Error { status?: number }

async function request<T>(path: string, init: RequestInit = {}): Promise<T> {
  let res: Response
  try {
    res = await fetch(`/api/v1${path}`, {
      credentials: 'include',
      headers: { 'Content-Type': 'application/json', ...(init.headers || {}) },
      ...init
    })
  } catch {
    // fetch only throws when no HTTP answer came back at all.
    throw Object.assign(new Error(
      'Cannot reach the monitoring server. Check your network connection, or that the api container is running.'
    ), { status: 0 }) as ApiError
  }

  if (res.status === 401 && !path.startsWith('/auth/')) {
    window.dispatchEvent(new CustomEvent('farmsight:unauthorized'))
  }

  if (!res.ok) {
    const err: ApiError = new Error(await errorText(res))
    err.status = res.status
    throw err
  }

  return res.status === 204 ? (undefined as T) : res.json()
}

/** One readable sentence for any failed response. FastAPI validation errors
 *  arrive as a list of objects (which used to print "[object Object]"), and a
 *  proxy timeout arrives as an HTML page with no detail at all. */
async function errorText(res: Response): Promise<string> {
  let detail: unknown
  try { detail = (await res.json()).detail } catch { /* not JSON - usually the proxy */ }
  if (Array.isArray(detail)) {
    return detail.map((d) => {
      const where = Array.isArray(d?.loc) ? d.loc.filter((x: unknown) => x !== 'body').join('.') : ''
      return where ? `${where}: ${d?.msg}` : String(d?.msg ?? d)
    }).join('; ')
  }
  if (typeof detail === 'string' && detail) return detail
  if (detail && typeof detail === 'object') return JSON.stringify(detail)
  switch (res.status) {
    case 403: return 'This action needs the administrator account.'
    case 404: return 'Not found - it may have been deleted. Refresh the page.'
    case 502: case 503: return 'The monitoring server is not answering (it may be restarting). Try again in a minute.'
    case 504: return 'The server took too long to answer. The operation may still finish - refresh in a minute.'
    default: return `Request failed (${res.status} ${res.statusText}).`
  }
}

/** Appends ?cluster=<slug> when a scope is set, and nothing when it is not. */
function scoped(path: string, cluster?: string): string {
  if (!cluster) return path
  return `${path}${path.includes('?') ? '&' : '?'}cluster=${encodeURIComponent(cluster)}`
}

export const api = {
  login: (username: string, password: string) =>
    request<LoginResponse>('/auth/login', { method: 'POST', body: JSON.stringify({ username, password }) }),
  logout: () => request<void>('/auth/logout', { method: 'POST' }),
  me: () => request<SessionUser>('/auth/me'),

  publicSettings: () => request<PublicSettings>('/settings/public'),
  health: () => request<HealthReport>('/health'),

  overview: (cluster?: string) => request<Overview>(scoped('/overview', cluster)),
  fleetHealth: (cluster?: string) =>
    request<FleetHealth>(scoped('/overview/health', cluster)),
  incidentTrend: (hours = 24, cluster?: string) =>
    request<IncidentTrend>(scoped(`/incidents/trend?hours=${hours}`, cluster)),

  timeline: (opts: { node?: string; hours?: number; kinds?: string; limit?: number } = {}) => {
    const q = new URLSearchParams()
    if (opts.node) q.set('node', opts.node)
    q.set('hours', String(opts.hours ?? 24))
    if (opts.kinds) q.set('kinds', opts.kinds)
    if (opts.limit) q.set('limit', String(opts.limit))
    return request<TimelineEvent[]>(`/timeline?${q}`)
  },
  incidentTimeline: (id: string, beforeMinutes = 60) =>
    request<TimelineEvent[]>(`/incidents/${id}/timeline?before_minutes=${beforeMinutes}`),
  nodeDrift: (id: string, limit = 20) => request<ConfigChange[]>(`/nodes/${id}/drift?limit=${limit}`),
  certificates: (node?: string, cluster?: string) =>
    request<CertificateReport>(scoped(
      `/certificates${node ? `?node=${encodeURIComponent(node)}` : ''}`, cluster)),
  topology: (cluster?: string) =>
    request<Topology>(`/topology${cluster ? `?cluster=${encodeURIComponent(cluster)}` : ''}`),
  poolDeepDive: (nodeId: string, pool: string, hours = 24) =>
    request<PoolDeepDive>(`/nodes/${nodeId}/pools/${encodeURIComponent(pool)}?hours=${hours}`),
  applications: (opts: { cluster?: string; nodeId?: string; slowOnly?: boolean; hours?: number } = {}) => {
    const q = new URLSearchParams()
    if (opts.cluster) q.set('cluster', opts.cluster)
    if (opts.nodeId) q.set('node_id', opts.nodeId)
    if (opts.slowOnly) q.set('slow_only', 'true')
    q.set('hours', String(opts.hours ?? 6))
    return request<Application[]>(`/applications?${q.toString()}`)
  },
  application: (id: string, hours = 6) =>
    request<ApplicationDetail>(`/applications/${id}?hours=${hours}`),
  deploymentImpact: (id: string, windowMinutes = 60) =>
    request<DeploymentImpact>(`/applications/${id}/deployment-impact?window_minutes=${windowMinutes}`),
  systemHealth: (probe = true, cluster?: string) =>
    request<SystemHealth>(scoped(`/system/health?probe=${probe}`, cluster)),
  systemLogs: (service: string, lines: number, level: string, q?: string) =>
    request<LogTail>(`/system/logs?service=${service}&lines=${lines}&level=${level}`
      + (q ? `&q=${encodeURIComponent(q)}` : '')),
  logDownloadUrl: (service: string) => `/api/v1/system/logs/download?service=${service}`,
  slowRequests: (nodeId: string, hours = 6) =>
    request<SlowRequest[]>(`/nodes/${nodeId}/slow-requests?hours=${hours}`),
  clusters: () => request<Cluster[]>('/clusters'),
  createCluster: (body: Partial<Cluster>) =>
    request<Cluster>('/clusters', { method: 'POST', body: JSON.stringify(body) }),
  updateCluster: (id: string, body: ClusterUpdate) =>
    request<Cluster>(`/clusters/${id}`, { method: 'PATCH', body: JSON.stringify(body) }),
  deleteCluster: (id: string) => request<void>(`/clusters/${id}`, { method: 'DELETE' }),
  comparison: (clusterId: string, metric: string, minutes = 30) =>
    request<Comparison>(`/clusters/${clusterId}/comparison?metric=${metric}&minutes=${minutes}`),

  nodes: (cluster?: string) => request<Node[]>(scoped('/nodes', cluster)),
  nodeDetail: (id: string) => request<NodeDetail>(`/nodes/${id}/detail`),
  nodeActivity: (id: string, limit = 8) => request<ActivityItem[]>(`/nodes/${id}/activity?limit=${limit}`),
  nodeHealth: (hostname: string) =>
    request<FleetHealth>(`/overview/health?node=${encodeURIComponent(hostname)}`),
  createNode: (body: NodeCreate) => request<Node>('/nodes', { method: 'POST', body: JSON.stringify(body) }),
  updateNode: (id: string, body: NodeUpdate) =>
    request<Node>(`/nodes/${id}`, { method: 'PATCH', body: JSON.stringify(body) }),
  deleteNode: (id: string) => request<void>(`/nodes/${id}`, { method: 'DELETE' }),
  testNode: (body: NodeCreate) => request<TestResult>('/nodes/test', { method: 'POST', body: JSON.stringify(body) }),
  /** Ask the node why WinRM will not connect. Read-only against the target -
   *  the only command it runs there is $env:COMPUTERNAME - so it is safe to
   *  point at production, which is where the interesting failures live. */
  /** Which auth methods this deployment can actually perform. Kerberos and
   *  CredSSP need libraries the image may not carry, and offering a choice
   *  whose only possible outcome is a library error is a defect in the form. */
  authMethods: () => request<{ methods: AuthMethod[] }>('/nodes/auth-methods'),
  diagnoseNode: (body: DiagnoseRequest) =>
    request<Diagnosis>('/nodes/diagnose', { method: 'POST', body: JSON.stringify(body) }),

  credentials: () => request<Credential[]>('/credentials'),
  createCredential: (body: CredentialCreate) =>
    request<Credential>('/credentials', { method: 'POST', body: JSON.stringify(body) }),
  updateCredential: (id: string, body: CredentialUpdate) =>
    request<Credential>(`/credentials/${id}`, { method: 'PATCH', body: JSON.stringify(body) }),
  deleteCredential: (id: string) => request<void>(`/credentials/${id}`, { method: 'DELETE' }),
  testCredential: (body: CredentialTestRequest) =>
    request<CredentialTestResult>('/credentials/test', { method: 'POST', body: JSON.stringify(body) }),

  incidents: (status = 'open', cluster?: string) =>
    request<Incident[]>(scoped(`/incidents?status_filter=${status}`, cluster)),
  acknowledge: (id: string) => request<unknown>(`/incidents/${id}/acknowledge`, { method: 'POST' }),
  resolve: (id: string, notes?: { resolution_notes?: string; resolution_notes_ar?: string }) =>
    request<unknown>(`/incidents/${id}/resolve`, { method: 'POST', body: JSON.stringify(notes || {}) }),
  similarIncidents: (id: string) => request<SimilarIncident[]>(`/incidents/${id}/similar`),

  collectNow: () => request<CycleResult>('/collect/now?full=true', { method: 'POST' }),

  metricsTimeseries: (node: string, metric: string, minutes = 60) =>
    request<MetricsSeries>(`/metrics/timeseries?node=${encodeURIComponent(node)}&metric=${metric}&minutes=${minutes}`),
  clusterUptime: (clusterId: string, days = 30) =>
    request<ClusterUptime>(`/clusters/${clusterId}/uptime?days=${days}`),

  askAssistant: (body: AssistantAskRequest) =>
    request<AssistantAskResponse>('/assistant/ask', { method: 'POST', body: JSON.stringify(body) }),

  reports: (limit = 20) => request<Report[]>(`/reports?limit=${limit}`),
  report: (id: string) => request<Report>(`/reports/${id}`),
  generateReport: (windowHours = 24) =>
    request<Report>(`/reports/generate?window_hours=${windowHours}`, { method: 'POST' }),

  maintenanceWindows: () => request<MaintenanceWindow[]>('/maintenance-windows'),
  createMaintenanceWindow: (body: MaintenanceWindowCreate) =>
    request<MaintenanceWindow>('/maintenance-windows', { method: 'POST', body: JSON.stringify(body) }),
  deleteMaintenanceWindow: (id: string) => request<void>(`/maintenance-windows/${id}`, { method: 'DELETE' }),

  // Synthetic checks, availability, SLOs, exceptions, security, printable reports
  checks: (cluster?: string) => request<SyntheticCheck[]>(scoped('/checks', cluster)),
  createCheck: (body: SyntheticCheckIn) =>
    request<SyntheticCheck>('/checks', { method: 'POST', body: JSON.stringify(body) }),
  updateCheck: (id: string, body: Partial<SyntheticCheckIn>) =>
    request<SyntheticCheck>(`/checks/${id}`, { method: 'PATCH', body: JSON.stringify(body) }),
  deleteCheck: (id: string) => request<void>(`/checks/${id}`, { method: 'DELETE' }),
  testCheck: (body: SyntheticCheckIn) =>
    request<CheckTestResult>('/checks/test', { method: 'POST', body: JSON.stringify(body) }),
  runCheck: (id: string) => request<SyntheticCheck>(`/checks/${id}/run`, { method: 'POST' }),
  checkResults: (id: string, hours = 24) =>
    request<CheckResult[]>(`/checks/${id}/results?hours=${hours}`),
  availability: (days = 30, cluster?: string) =>
    request<AvailabilityReport>(scoped(`/availability?days=${days}`, cluster)),
  slos: (cluster?: string) => request<Slo[]>(scoped('/slos', cluster)),
  sloSites: () => request<string[]>('/slos/sites'),
  createSlo: (body: SloIn) => request<{ id: string }>('/slos', { method: 'POST', body: JSON.stringify(body) }),
  deleteSlo: (id: string) => request<void>(`/slos/${id}`, { method: 'DELETE' }),
  exceptions: (hours = 24, cluster?: string, node?: string) =>
    request<ExceptionReport>(scoped(
      `/exceptions?hours=${hours}${node ? `&node=${encodeURIComponent(node)}` : ''}`, cluster)),
  securityPosture: (cluster?: string) => request<SecurityPosture>(scoped('/security/posture', cluster)),
  lifecycle: (cluster?: string) => request<LifecycleReport>(scoped('/lifecycle', cluster)),
  nodeAction: (nodeId: string, action: NodeAction, target: string) =>
    request<{ ok: boolean; state: string | null }>(`/nodes/${nodeId}/actions`,
      { method: 'POST', body: JSON.stringify({ action, target }) }),
  alertRoutes: () => request<AlertRoute[]>('/alert-routes'),
  createAlertRoute: (body: AlertRouteIn) =>
    request<AlertRoute>('/alert-routes', { method: 'POST', body: JSON.stringify(body) }),
  deleteAlertRoute: (id: string) => request<void>(`/alert-routes/${id}`, { method: 'DELETE' }),
  testAlertRoute: (body: AlertRouteIn) =>
    request<{ ok: boolean; error: string | null }>('/alert-routes/test', { method: 'POST', body: JSON.stringify(body) }),
  exportUrl: (kind: 'executive' | 'availability' | 'security' | 'lifecycle', opts: { days: number; lang: string; cluster?: string }) =>
    `/api/v1${scoped(`/exports/${kind}?days=${opts.days}&lang=${opts.lang}&autoprint=true`, opts.cluster)}`
}

/* ---------------------------------------------------------------- types --- */
export interface LoginResponse {
  access_token: string; username: string; display_name: string; role: string; source: string
}
export interface SessionUser { sub: string; name: string; role: string }
export interface PublicSettings {
  app_name: string; environment: string; default_locale: string
  grafana: { enabled: boolean; embed_base: string; default_dashboard_uid: string }
  llm_enabled: boolean
  reports_enabled: boolean
  remediation_enabled?: boolean
  /** Demo mode (app/demo.py): fictional data, demo / demo sign-in. */
  demo?: boolean
}
export interface DepHealth { enabled: boolean; reachable: boolean; error?: string; model?: string }
export interface HealthReport {
  status: string; environment: string
  dependencies: { influxdb: DepHealth; llm: DepHealth }
}
export interface Overview {
  clusters: number; nodes: number; nodes_by_state: Record<string, number>
  open_incidents: number; critical_incidents: number
  /** The scope this response was built for, or null for the whole estate. */
  scope: string | null
  /** Always every cluster, even when scoped - this is the strip somebody uses
   *  to decide which cluster to look at next. */
  by_cluster: Array<{
    slug: string | null; name: string
    nodes: number; healthy: number; open_incidents: number
  }>
  predicted_issues: PredictedIssue[]
}
/** Every figure here is optional because every one of them can be genuinely
 *  unmeasured - no metrics backend, or no samples yet. null is drawn as an
 *  empty ring; it is never coerced to 0, which would be a reading. */
export interface FleetHealth {
  availability_percent: number | null
  availability_days: number
  cpu_percent: number | null
  memory_percent: number | null
  disk_percent: number | null
  window_minutes: number
  metrics_available: boolean
  nodes: number
}
/** One thing that happened, from the single stream every screen reads. */
export interface TimelineEvent {
  id: string
  node_id: string | null
  hostname: string | null
  occurred_at: string
  kind: 'windows_event' | 'state_change' | 'config_change' | 'pool_recycle'
      | 'incident' | 'maintenance' | 'collection'
  severity: 'info' | 'warning' | 'critical'
  source: string
  title_en: string
  title_ar: string | null
  detail: string | null
  evidence: Record<string, unknown>
  entity_name: string | null
}
export interface ConfigChangeDetail {
  path: string; setting: string; entity: string | null
  before: string | null; after: string | null
  severity: string; label: string | null; summary: string
}
export interface ConfigChange {
  captured_at: string
  sha256: string
  previous_sha256: string | null
  severity: string
  summary: string
  changes: ConfigChangeDetail[]
  parse_error: string | null
}
export interface CertIssue {
  code: string; severity: 'info' | 'warning' | 'critical'
  title: string; detail: string
  thumbprint: string | null; sites: string[]
}
export interface CertificateRow {
  node_id: string; hostname: string
  /* False when a site binds this thumbprint and it is not in the machine
     store: there is no certificate, only a reference to one. */
  installed: boolean
  thumbprint: string
  subject: string | null; common_name: string | null; issuer: string | null
  not_after: string | null; days_left: number | null
  dns_names: string[]; self_signed: boolean
  signature: string | null; key_size: number | null; chain_ok: boolean | null
  sites: string[]; issues: CertIssue[]
  severity: 'ok' | 'info' | 'warning' | 'critical'
}
export interface CertificateReport {
  certificates: CertificateRow[]
  expiring_30: number; expired: number; critical_issues: number
  note: string | null
}
export interface TopologyNode {
  id: string
  kind: 'cluster' | 'node' | 'pool' | 'site' | 'application' | 'backend'
  name: string | null
  state: string | null
  detail: string | null
  incidents: number
  /* Application nodes only: current latency and the named cause of it. */
  latency_ms: number | null
  cause: string | null
  cause_title: string | null
  /* Backend nodes only: sql_server, ldap, smtp... */
  kind_detail: string | null
}
export interface TopologyEdge {
  from: string; to: string; kind: string
  label: string | null
  connections: number | null
  declared: boolean | null
}
export interface Topology {
  nodes: TopologyNode[]
  edges: TopologyEdge[]
  available: boolean
  note: string | null
}
export interface PoolDeepDive {
  node_id: string
  hostname: string
  name: string
  state: string
  runtime_version: string | null
  pipeline_mode: string | null
  identity_type: string | null
  enable32bit: boolean
  worker_pids: number[]
  config: Record<string, unknown>
  sites: Site[]
  recycles: TimelineEvent[]
  recycle_summary: Record<string, number>
  metrics: MetricsSeries[]
}
export interface ActivityItem {
  kind: 'state' | 'incident'
  at: string
  tone: 'ok' | 'warn' | 'crit' | 'info' | 'unknown'
  text_en: string
  text_ar: string | null
}
export interface IncidentTrendPoint { hour: string; opened: number; resolved: number }
export interface IncidentTrend {
  hours: number
  points: IncidentTrendPoint[]
  total: number
  open: number
  resolved: number
  /* Of the resolved ones, how many a person closed. The rest were closed by
     the collector when the condition stopped firing. */
  resolved_by_person: number
}
export interface PredictedIssue {
  id: string; title_en: string; title_ar: string | null; severity: string
  predicted_breach_at: string | null; confidence: number | null
}
export interface Cluster {
  id: string; slug: string; name: string; name_ar: string | null
  vip_hostname: string | null; vip_url: string | null; lb_type: string
  node_count: number; healthy_nodes: number
}
export interface ComparisonNode { host: string; value: number; deviation: number }
export interface Comparison {
  cluster: string; metric: string; window_minutes: number
  peer_median: number; nodes: ComparisonNode[]
}
export interface Node {
  id: string; hostname: string; display_name: string | null
  cluster_id: string | null; cluster_slug: string | null
  /** Connection settings, so the Setup page can pre-fill an edit form instead
   *  of guessing and silently resetting them on save. */
  credential_id: string | null
  winrm_port: number; winrm_use_ssl: boolean; winrm_auth: string
  /** How the SOAP body is protected on the wire, independently of TLS.
   *  'auto' is right everywhere except on a node whose FIPS policy blocks the
   *  RC4 sealing NTLM uses, where only 'never' connects. */
  winrm_encryption: string
  enabled: boolean
  state: string; collection_mode: string
  os_version: string | null; iis_version: string | null
  last_seen: string | null; last_error: string | null
  last_collection: LastCollection | null
  site_count: number; pool_count: number
}
/** How the node's most recent collection went - written every cycle. */
export interface LastCollection {
  at: string; ok: boolean; heavy: boolean
  duration_ms: number; budget_s: number
  error: string | null; failure_streak: number; last_ok_at: string | null
  /** Every failed collection in the last 24h. */
  failures?: Array<{ at: string; heavy: boolean; error: string }>
  slowest_stage: string | null; slowest_ms: number | null
  timings: Record<string, number>
  skipped: string[]; truncated: Record<string, string>
  script_errors: Array<{ stage: string; message: string }>
  script_error_count: number; counters: number
}
export interface Pool {
  name: string; state: string; runtime_version: string | null
  pipeline_mode: string | null; identity_type: string | null
  worker_pids: number[]; config_snapshot: Record<string, unknown>
}
export interface Site {
  name: string; state: string; physical_path: string | null
  bindings: Array<Record<string, unknown>>
  cert_subject: string | null; cert_expiry: string | null
}
/** Structured remediation for a failing node - see backend app/core/winrm_hints.py. */
export interface HintDetail {
  cause: string
  fix: string
  commands: string[]
  run_on: 'node' | 'monitor'
  causes: Array<{ cause: string; commands: string[] }>
  at_scale: {
    summary: string
    options: Array<{ method: string; detail: string; commands: string[] }>
  } | null
}
export interface NodeDetail {
  node: Node; pools: Pool[]; sites: Site[]
  blast_radius: Array<{ relation: string; kind: string; name: string; state: string }>
  hint_detail: HintDetail | null
}
export interface NodeCreate {
  hostname: string; display_name?: string | null
  cluster_id?: string | null; credential_id: string
  winrm_port: number; winrm_use_ssl: boolean; winrm_auth: string
  winrm_encryption?: string
}
export interface TestResult {
  reachable: boolean; error?: string; hint?: string; duration_ms?: number
  iis_version?: string; os?: string; sites?: number; pools?: number
  collection_errors?: Array<{ stage: string; message: string }>
  /** True when the node answered but the read was cut short by the test's own
   *  time budget - a large node, not a broken one. Reported so that adding a
   *  node on a partial read is a decision rather than an accident. */
  partial?: boolean
  skipped?: string[]
  truncated?: Record<string, string>
  budget_seconds?: number
  hint_detail?: HintDetail | null
  /** Present when a failed test was followed by a transport probe. The hint
   *  says what might be wrong; this says what is. */
  diagnosis?: Diagnosis | null
  diagnosis_error?: string
  /** The form's settings did not connect but these did; save these. */
  adjusted?: { winrm_port: number; winrm_use_ssl: boolean; winrm_auth: string; winrm_encryption: string }
  original_error?: string
}

/** The transport probe's report - see backend app/core/winrm_probe.py. */
export interface Diagnosis {
  hostname: string
  duration_ms: number
  configured: { winrm_auth: string; winrm_port: number; winrm_use_ssl: boolean; winrm_encryption: string }
  ports: Array<{ port: number; ssl: boolean; open: boolean; latency_ms: number | null; error: string | null }>
  http: Array<{
    port: number; ssl: boolean; reached: boolean; status: number | null
    server: string | null; auth_schemes: string[]; is_winrm: boolean | null
    error: string | null; tls: Record<string, unknown> | null
  }>
  attempts: Array<{
    auth: string; port: number; ssl: boolean; encryption: string
    ok: boolean; duration_ms: number; error: string | null
    error_class: string | null; result: string | null
  }>
  attempts_planned: number
  payload: { tested_bytes: number; ok: boolean; error: string | null; error_class: string | null } | null
  verdict: {
    code: string
    cause: string
    fix: string
    commands: string[]
    run_on: 'node' | 'monitor'
    /** Settings that were proved to work. Null when nothing worked - the UI
     *  must not offer to apply a guess. */
    recommend: { winrm_auth: string; winrm_port: number; winrm_use_ssl: boolean; encryption: string } | null
    /** What the listener itself said it accepts, read from its unauthenticated
     *  challenge. */
    offered_auth: string[]
  }
}
export interface AuthMethod {
  value: string
  available: boolean
  note: string
}
export interface DiagnoseRequest {
  node_id?: string
  hostname?: string
  credential_id?: string
  winrm_port?: number; winrm_use_ssl?: boolean; winrm_auth?: string; winrm_encryption?: string
  test_payload?: boolean
}
export interface Credential {
  id: string; name: string; domain: string | null; username: string; created_at: string
}
export interface CredentialCreate {
  name: string; domain?: string | null; username: string; password: string
}
/** PATCH payloads. Every field is optional; an omitted field is left alone,
 *  which is what lets the forms send only what the operator actually changed
 *  (and lets a credential be renamed without retyping its password). */
export interface CredentialUpdate {
  name?: string; domain?: string | null; username?: string; password?: string
}
export interface ClusterUpdate {
  name?: string; name_ar?: string | null; vip_hostname?: string | null
  vip_url?: string | null; lb_type?: string; enabled?: boolean
}
export interface NodeUpdate {
  display_name?: string | null; cluster_id?: string | null; credential_id?: string
  winrm_port?: number; winrm_use_ssl?: boolean; winrm_auth?: string
  winrm_encryption?: string; enabled?: boolean
  /** cluster_id: null means "unchanged", so removing a node from its cluster
   *  needs its own flag. */
  clear_cluster?: boolean
}
export interface CredentialTestRequest {
  credential_id?: string
  domain?: string | null; username?: string; password?: string
  hostname?: string | null
  winrm_port?: number; winrm_use_ssl?: boolean; winrm_auth?: string
  winrm_encryption?: string
}
export interface CredentialTestResult {
  valid: boolean
  /** 'winrm' proves the account can read IIS on a real host; 'ldap' proves
   *  only that Active Directory accepts the password; 'none' means nothing
   *  could be checked. */
  method: 'winrm' | 'ldap' | 'none'
  detail: string
  error?: string | null
  hint_detail?: HintDetail | null
}
export interface Recommendation {
  action_en: string; action_ar: string; rationale_en: string; rationale_ar: string
  disruptive: boolean; priority: number
}
export interface Finding {
  id: string; rule_id: string; detector: string; severity: string
  entity_type: string; entity_name: string | null
  title_en: string; title_ar: string | null
  evidence: Record<string, unknown>
  metric_value: number | null; threshold_value: number | null; detected_at: string
}
export interface Incident {
  id: string; correlation_key: string; severity: string; status: string
  title_en: string; title_ar: string | null
  narrative_en: string | null; narrative_ar: string | null
  recommendations: Recommendation[]
  affected_entities: Array<{ type: string; name: string }>
  predicted_breach_at: string | null; confidence: number | null
  opened_at: string; resolved_at: string | null
  findings: Finding[]
}
export interface CycleResult {
  cycle?: number; nodes?: number; reachable?: number
  incidents?: number; duration_seconds?: number; skipped?: boolean; note?: string
}

/* ------------------------------------------------------- AI intelligence --- */
export interface SimilarIncident {
  score: number; correlation_key: string | null; title: string | null
  severity: string | null; rules: string[]; opened_at: string | null
  resolution_notes: string | null; outcome: string | null
}
export interface MetricSamplePoint { timestamp: string; value: number }
export interface MetricsSeries {
  node: string; metric: string; unit: string | null; points: MetricSamplePoint[]
}
export interface ClusterUptime {
  cluster: string; days: number; overall_percent: number
  nodes: Array<{ hostname: string; uptime_percent: number }>
}
export interface AssistantAskRequest {
  question: string; history: Array<{ role: string; content: string }>
  incident_id?: string | null; node_id?: string | null; cluster_id?: string | null
}
export interface AssistantAskResponse {
  answer_en: string; answer_ar: string | null
  grounded_in: Array<{ type: string; name: string }>
  generated_by: string; caveats: string[]
}
export interface Report {
  id: string; window_hours: number; period_start: string; period_end: string
  summary_en: string; summary_ar: string
  risk_outlook_en: string | null; risk_outlook_ar: string | null
  highlights: string[]; stats: Record<string, unknown>
  generated_by: string; generated_at: string
}
export interface MaintenanceWindow {
  id: string; cluster_id: string | null; node_id: string | null; scope_label: string
  reason: string; starts_at: string; ends_at: string
  created_by: string; created_at: string; active: boolean
}
export interface MaintenanceWindowCreate {
  cluster_id?: string | null; node_id?: string | null
  reason: string; starts_at: string; ends_at: string
}

/* ---------------------------------------------------------- Applications --- */
export interface SlownessCause {
  code: string; score: number
  title_en: string; title_ar: string
  evidence: string[]
  remedy_en: string; remedy_ar: string
}
export interface Slowness {
  slow: boolean; latency_ms: number
  primary_cause: SlownessCause | null
  contributing: SlownessCause[]
  all_causes: SlownessCause[]
}
export interface PracticeIssue {
  code: string; severity: string
  title_en: string; title_ar: string; detail_en: string
}
export interface Dependency {
  app_pool: string; address: string; port: number; target: string | null
  kind: string; database: string | null; connections: number
  declared: boolean; first_seen: string | null; last_seen: string | null
}
export interface UrlStat {
  url: string; hits: number; errors: number; server_errors: number
  avg_ms: number; p95_ms: number; max_ms: number; total_ms: number
}
export interface SlowRequest {
  observed_at: string; app_pool: string | null; site: string | null
  url: string | null; verb: string | null; client_ip: string | null
  elapsed_ms: number; pipeline_state: string | null; module: string | null
}
export interface Assembly {
  name: string | null; version: string | null; written: string | null; size: number | null
}
export interface Application {
  id: string; node_id: string; hostname: string; cluster: string | null
  site_name: string; path: string; name: string
  app_pool: string | null; physical_path: string | null
  path_exists: boolean | null; runtime: string | null
  last_deploy_at: string | null; assembly_count: number | null
  metrics_at: string | null
  /* True when this site holds more than one application: IIS logs the URL,
     not the application, so the access-log figures below are the site's. */
  site_traffic_shared: boolean
  requests: number; errors: number; error_rate: number
  p95_ms: number; avg_ms: number; total_ms: number
  cpu_percent: number; memory_mb: number
  cpu_share: number; memory_share: number; request_share: number
  time_share: number; cost_score: number
  exceptions_per_sec: number
  sql_hard_connects_per_sec: number; sql_active_connections: number
  slowness: Slowness | null
  practice_issues: PracticeIssue[]
  unattributable: string[]
}
export interface ApplicationDetail extends Application {
  config_facts: Record<string, unknown>
  connection_strings: Array<Record<string, unknown>>
  assemblies: Assembly[]
  metrics: Record<string, number | string[]>
  dependencies: Dependency[]
  slow_urls: UrlStat[]
  top_urls: UrlStat[]
  error_urls: UrlStat[]
  slow_requests: SlowRequest[]
  deployments: TimelineEvent[]
}
export interface ImpactChange {
  key: string; label: string; before: number; after: number
  delta: number; percent: number; significant: boolean; direction: string
}
export interface DeploymentImpact {
  available: boolean; note: string | null
  deployed_at: string | null; window_minutes: number
  verdict: string; regressions: number; improvements: number
  summary_en: string; summary_ar: string
  changes: ImpactChange[]
}

/* --------------------------------------------------------- System health --- */
export interface ServiceHealth {
  key: string; label: string; role: string; enabled: boolean
  endpoint: string | null; host: string | null; port: number | null
  address: string | null; addresses: string[]
  resolved: boolean | null; reachable: boolean | null
  latency_ms: number | null; version: string | null
  detail: Record<string, unknown>
  error: string | null
}
export interface Collector {
  key: string; label: string; describes: string
  interval_seconds: number; tick: 'metrics' | 'inventory'
  last_count: number | null; last_collected_at: string | null
}
export interface CollectionRun {
  cycle: number; started_at: string; finished_at: string | null
  duration_seconds: number; heavy: boolean
  nodes: number; reachable: number; incidents: number; metric_points: number
  collected: Record<string, number>
  error: string | null
}
export interface CollectionHealth {
  running: boolean
  metrics_interval_seconds: number; inventory_interval_seconds: number
  max_parallel_nodes: number; node_cycle_budget_seconds: number
  last_run: CollectionRun | null
  last_inventory_run: CollectionRun | null
  recent: CollectionRun[]
  collectors: Collector[]
  note: string | null
}
export interface NodeReachability {
  id: string; hostname: string; cluster: string | null
  enabled: boolean; state: string
  address: string | null; addresses: string[]
  resolved: boolean | null; dns_error: string | null
  port: number; transport: string
  reachable: boolean | null; latency_ms: number | null; probe_error: string | null
  last_seen: string | null; last_error: string | null
  os_version: string | null; iis_version: string | null
}
export interface SystemHealth {
  environment: string; app_name: string; version: string | null
  generated_at: string; probed: boolean
  services: ServiceHealth[]
  collection: CollectionHealth
  nodes: NodeReachability[]
  problems: Problem[]
  collector_alive: boolean | null
  retention_days: number
}
export interface Problem {
  severity: 'critical' | 'warning' | 'info'
  area: 'collector' | 'service' | 'node' | 'config' | 'logging'
  where: string; title: string
  detail: string | null; fix: string | null; link: string | null
  hint: HintDetail | null
}
export interface LogEntry { timestamp: string | null; level: string; event: string | null; text: string }
export interface LogTail {
  service: string; path: string; exists: boolean; size_bytes: number; writable: boolean
  entries: LogEntry[]
}


// --------------------------------------------------------------------------- //
// Synthetic checks, availability, SLOs
// --------------------------------------------------------------------------- //
export type CheckStatus = 'up' | 'degraded' | 'down' | 'pending'

export interface SyntheticCheckIn {
  name: string
  url: string
  method?: string
  expected_status?: number
  contains?: string | null
  timeout_seconds?: number
  interval_seconds?: number
  latency_warn_ms?: number | null
  verify_tls?: boolean
  cluster_id?: string | null
  enabled?: boolean
}

export interface SyntheticCheck extends Required<Omit<SyntheticCheckIn, 'contains' | 'latency_warn_ms' | 'cluster_id'>> {
  id: string
  contains: string | null
  latency_warn_ms: number | null
  cluster_id: string | null
  cluster: string | null
  last_status: CheckStatus
  last_checked_at: string | null
  last_latency_ms: number | null
  last_http_status: number | null
  last_error: string | null
  fail_streak: number
  cert_expires_at: string | null
  cert_days_left: number | null
}

export interface CheckDay { date: string; uptime: number | null; avg_ms: number | null }

export interface AvailabilityCheck extends SyntheticCheck {
  runs: number
  uptime: number | null
  avg_ms: number | null
  p95_ms: number | null
  downtime_minutes: number
  incidents: number
  daily: CheckDay[]
}

export interface AvailabilityReport {
  days: number
  checks: AvailabilityCheck[]
  overall_uptime: number | null
  up: number
  degraded: number
  down: number
}

export interface CheckResult {
  checked_at: string
  status: CheckStatus
  http_status: number | null
  latency_ms: number | null
  error: string | null
}

export interface CheckTestResult {
  status: CheckStatus
  http_status: number | null
  latency_ms: number | null
  error: string | null
  cert_expires_at: string | null
  header_checks: PostureCheck[]
}

export type SloStatus = 'met' | 'at_risk' | 'breached' | 'no_data'

export interface SloBudget {
  sli: number | null
  good: number
  total: number
  budget_remaining_percent: number | null
  budget_consumed_percent: number | null
  status: SloStatus
}

export interface Slo extends SloBudget {
  id: string
  name: string
  kind: 'check' | 'site'
  check_id: string | null
  check: string | null
  site: string | null
  cluster_id: string | null
  cluster: string | null
  objective_percent: number
  latency_ms: number | null
  window_days: number
  burn_rate_1h: number | null
  fast_burn: boolean
  latency: SloBudget | null
  daily: { date: string; sli: number | null }[]
}

export interface SloIn {
  name: string
  kind: 'check' | 'site'
  check_id?: string | null
  site?: string | null
  cluster_id?: string | null
  objective_percent: number
  latency_ms?: number | null
  window_days: number
}

// --------------------------------------------------------------------------- //
// Exceptions
// --------------------------------------------------------------------------- //
export interface ExceptionGroup {
  id: string
  hostname: string
  source: 'aspnet' | 'clr_crash' | 'aspnetcore'
  exception_type: string
  message: string | null
  app_path: string | null
  app_pool: string | null
  request_url: string | null
  top_frame: string | null
  stack: string | null
  count: number
  in_window: number
  sparkline: number[]
  first_seen: string
  last_seen: string
  is_new: boolean
}

export interface ExceptionReport {
  hours: number
  groups: ExceptionGroup[]
  total_groups: number
  new_groups: number
  occurrences: number
}

// --------------------------------------------------------------------------- //
// Security posture
// --------------------------------------------------------------------------- //
export interface PostureCheck {
  id: string
  category: string
  severity: 'critical' | 'warning' | 'info'
  status: 'pass' | 'fail' | 'unknown'
  title_en: string
  title_ar: string
  detail: string
  remediation: string | null
  entity: string | null
}

export interface PostureScore {
  score: number | null
  grade: string
  passed: number
  failed: number
  critical: number
  unknown: number
}

export interface PostureFinding {
  id: string
  category: string
  severity: 'critical' | 'warning' | 'info'
  title_en: string
  title_ar: string
  failing: string[]
  passing: number
  remediation: string | null
}

export interface SecurityPosture extends PostureScore {
  nodes: (PostureScore & { node_id: string; hostname: string; os_version: string | null;
    iis_version: string | null; checks: PostureCheck[] })[]
  urls: (PostureScore & { name: string; url: string; checks: PostureCheck[] })[]
  findings: PostureFinding[]
}

export type NodeAction = 'recycle_pool' | 'start_pool' | 'stop_pool' | 'start_site' | 'stop_site'
export type LifecycleStatus = 'eol' | 'ending' | 'extended' | 'supported' | 'unknown'
export interface LifecycleItem {
  kind: 'os' | 'netfx' | 'dotnet' | 'app_target' | 'pool_clr'
  host: string; app?: string; product: string; version: string
  end: string | null; status: LifecycleStatus; days_left: number | null; advice: string
}
export interface LifecycleReport { counts: Record<LifecycleStatus, number>; items: LifecycleItem[] }
export interface AlertRouteIn {
  name: string; enabled?: boolean; cluster?: string | null; match?: string | null
  min_severity: 'info' | 'warning' | 'critical'; channel: 'teams' | 'webhook' | 'email'; target: string
}
export interface AlertRoute extends AlertRouteIn { id: string; enabled: boolean; created_at: string | null }
