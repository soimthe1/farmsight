"""Request/response contracts."""
from __future__ import annotations

from datetime import datetime
from typing import Any
from uuid import UUID

from pydantic import BaseModel, Field


class LoginRequest(BaseModel):
    username: str
    password: str


class LoginResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    username: str
    display_name: str
    role: str
    source: str


class CredentialCreate(BaseModel):
    name: str
    domain: str | None = None
    username: str
    password: str


class CredentialOut(BaseModel):
    id: UUID
    name: str
    domain: str | None
    username: str
    created_at: datetime


# --------------------------------------------------------------------------- #
# Update payloads.
#
# Every field is optional and None means "leave it alone", which is what makes
# these PATCH rather than PUT: the UI sends only what the operator actually
# changed, and a field absent from the request can never blank a stored value
# by accident. Until these existed the only way to correct a typo was to
# delete the row and recreate it - which for a node also discarded its
# history, and for a credential meant retyping the password.
# --------------------------------------------------------------------------- #
class CredentialUpdate(BaseModel):
    name: str | None = None
    domain: str | None = None
    username: str | None = None
    # Omit to keep the stored password. It is never returned by the API, so
    # the UI cannot round-trip it and must be able to leave it untouched.
    password: str | None = None


class CredentialTestRequest(BaseModel):
    """Verify an account before it is saved, or re-verify a stored one.

    Either supply the credential inline (before saving) or reference a stored
    one by id (to re-check it later). A hostname turns this into a real WinRM
    collection attempt against that node; without one it falls back to an LDAP
    bind, which proves the password is valid in Active Directory but not that
    the account can actually read IIS.
    """
    credential_id: UUID | None = None
    domain: str | None = None
    username: str | None = None
    password: str | None = None
    hostname: str | None = None
    winrm_port: int = 5985
    winrm_use_ssl: bool = False
    winrm_auth: str = "ntlm"
    winrm_encryption: str = "auto"


class CredentialTestResult(BaseModel):
    valid: bool
    method: str                      # "winrm" | "ldap" | "none"
    detail: str
    error: str | None = None
    hint_detail: dict | None = None


class ClusterCreate(BaseModel):
    slug: str = Field(pattern=r"^[a-z0-9][a-z0-9-]{1,62}$")
    name: str
    name_ar: str | None = None
    vip_hostname: str | None = None
    vip_url: str | None = None
    lb_type: str = "none"


class ClusterUpdate(BaseModel):
    # slug is deliberately absent: it is the stable identifier the metrics
    # written to InfluxDB are tagged with, so renaming it would orphan every
    # historical series for this cluster. Change the display name instead.
    name: str | None = None
    name_ar: str | None = None
    vip_hostname: str | None = None
    vip_url: str | None = None
    lb_type: str | None = None
    enabled: bool | None = None


class NodeUpdate(BaseModel):
    # hostname is absent for the same reason as cluster.slug - it is the tag
    # every metric for this node is stored under. A host that genuinely
    # changed name is a new node.
    display_name: str | None = None
    cluster_id: UUID | None = None
    credential_id: UUID | None = None
    winrm_port: int | None = None
    winrm_use_ssl: bool | None = None
    winrm_auth: str | None = None
    winrm_encryption: str | None = None
    enabled: bool | None = None
    # Explicit flag, because None on cluster_id already means "unchanged" and
    # there would otherwise be no way to express "remove this node from its
    # cluster".
    clear_cluster: bool = False


class ClusterOut(BaseModel):
    id: UUID
    slug: str
    name: str
    name_ar: str | None
    vip_hostname: str | None
    vip_url: str | None
    lb_type: str
    node_count: int = 0
    healthy_nodes: int = 0


class NodeCreate(BaseModel):
    hostname: str
    display_name: str | None = None
    cluster_id: UUID | None = None
    credential_id: UUID
    winrm_port: int = 5985
    winrm_use_ssl: bool = False
    winrm_auth: str = "ntlm"
    winrm_encryption: str = "auto"


class NodeOut(BaseModel):
    id: UUID
    hostname: str
    display_name: str | None
    cluster_id: UUID | None
    cluster_slug: str | None = None
    # The connection settings are returned so the Setup page can show which
    # credential a node authenticates with and pre-fill its edit form. Without
    # them the form had to guess, and saving an edit silently reset a node's
    # port, TLS and auth method back to the defaults.
    credential_id: UUID | None = None
    winrm_port: int = 5985
    winrm_use_ssl: bool = False
    winrm_auth: str = "ntlm"
    winrm_encryption: str = "auto"
    enabled: bool = True
    state: str
    collection_mode: str
    os_version: str | None
    iis_version: str | None
    last_seen: datetime | None
    last_error: str | None
    # How the last collection went - see Node.last_collection.
    last_collection: dict[str, Any] | None = None
    site_count: int = 0
    pool_count: int = 0


class NodeDiagnoseRequest(BaseModel):
    """Ask the node itself why WinRM will not connect.

    Everything except the hostname and credential is optional: the probe tests
    the configured combination first and then the alternatives, so a caller who
    only knows the hostname still gets a complete answer. `node_id` and
    `credential_id` are alternatives - a saved node carries its own credential,
    an unsaved one has to be told which to use.
    """
    node_id: UUID | None = None
    hostname: str | None = None
    credential_id: UUID | None = None
    winrm_port: int = 5985
    winrm_use_ssl: bool = False
    winrm_auth: str = "ntlm"
    winrm_encryption: str = "auto"
    # Whether to also push a payload the size of the real collection script
    # through whichever transport works. It is the only way to distinguish a
    # node with too small a MaxEnvelopeSizekb from a healthy one, because both
    # pass every short test command.
    test_payload: bool = True


class PoolOut(BaseModel):
    name: str
    state: str
    runtime_version: str | None
    pipeline_mode: str | None
    identity_type: str | None
    worker_pids: list = []
    config_snapshot: dict = {}


class SiteOut(BaseModel):
    name: str
    state: str
    physical_path: str | None
    bindings: list = []
    cert_subject: str | None
    cert_expiry: datetime | None


class FindingOut(BaseModel):
    id: UUID
    rule_id: str
    detector: str
    severity: str
    entity_type: str
    entity_name: str | None
    title_en: str
    title_ar: str | None
    evidence: dict
    metric_value: float | None
    threshold_value: float | None
    detected_at: datetime


class IncidentOut(BaseModel):
    id: UUID
    correlation_key: str
    severity: str
    status: str
    title_en: str
    title_ar: str | None
    narrative_en: str | None
    narrative_ar: str | None
    recommendations: list = []
    affected_entities: list = []
    predicted_breach_at: datetime | None
    confidence: float | None
    opened_at: datetime
    resolved_at: datetime | None
    findings: list[FindingOut] = []


class IncidentResolveRequest(BaseModel):
    """Optional. Notes captured here close the incident-memory loop: they are
    stored on the incident itself and read back by the similarity search, so the next
    similar incident's narrative can cite how this one was actually fixed."""
    resolution_notes: str | None = Field(default=None, max_length=4000)
    resolution_notes_ar: str | None = Field(default=None, max_length=4000)


class SimilarIncidentOut(BaseModel):
    score: float
    correlation_key: str | None = None
    title: str | None = None
    severity: str | None = None
    rules: list[str] = []
    opened_at: str | None = None
    resolution_notes: str | None = None
    outcome: str | None = None


class AssistantAskRequest(BaseModel):
    """A question for the read-only 'Ask FarmSight' assistant. It never triggers
    an action - see app/llm/assistant.py for the hard boundary this enforces."""
    question: str = Field(min_length=1, max_length=2000)
    history: list[dict[str, str]] = Field(default_factory=list, max_length=12)
    incident_id: UUID | None = None
    node_id: UUID | None = None
    cluster_id: UUID | None = None


class AssistantAskResponse(BaseModel):
    answer_en: str
    answer_ar: str | None = None
    grounded_in: list[dict[str, str]] = []
    generated_by: str
    caveats: list[str] = []


class ReportOut(BaseModel):
    id: UUID
    window_hours: int
    period_start: datetime
    period_end: datetime
    summary_en: str
    summary_ar: str
    risk_outlook_en: str | None
    risk_outlook_ar: str | None
    highlights: list = []
    stats: dict = {}
    generated_by: str
    generated_at: datetime


class MaintenanceWindowCreate(BaseModel):
    cluster_id: UUID | None = None
    node_id: UUID | None = None
    reason: str = Field(min_length=1, max_length=400)
    starts_at: datetime
    ends_at: datetime


class MaintenanceWindowOut(BaseModel):
    id: UUID
    cluster_id: UUID | None
    node_id: UUID | None
    scope_label: str
    reason: str
    starts_at: datetime
    ends_at: datetime
    created_by: str
    created_at: datetime
    active: bool = False


class MetricSamplePoint(BaseModel):
    timestamp: str
    value: float


class MetricsSeriesOut(BaseModel):
    node: str
    metric: str
    unit: str | None = None
    points: list[MetricSamplePoint] = []


class ActivityItemOut(BaseModel):
    """One thing that happened on a node. `kind` says which record it came
    from, so the UI never has to guess whether a line is a state change or an
    incident."""
    kind: str                 # "state" | "incident"
    at: datetime
    tone: str                 # ok | warn | crit | info | unknown
    text_en: str
    text_ar: str | None = None


class TimelineEventOut(BaseModel):
    id: UUID
    node_id: UUID | None
    hostname: str | None = None
    occurred_at: datetime
    kind: str
    severity: str
    source: str
    title_en: str
    title_ar: str | None = None
    detail: str | None = None
    evidence: dict = {}
    entity_name: str | None = None


class ConfigChangeOut(BaseModel):
    """One applicationHost.config revision, and what it altered."""
    captured_at: datetime
    sha256: str
    previous_sha256: str | None = None
    severity: str = "info"
    summary: str = ""
    changes: list[dict[str, Any]] = []
    parse_error: str | None = None


class TopologyNodeOut(BaseModel):
    id: str
    # cluster | node | pool | site | application | backend
    kind: str
    name: str | None = None
    state: str | None = None
    detail: str | None = None
    incidents: int = 0
    # Application nodes carry their current latency and the named cause of it,
    # so the map can be coloured by how slow each application is rather than
    # only by whether something raised an incident.
    latency_ms: float | None = None
    cause: str | None = None
    cause_title: str | None = None
    # Backend nodes: sql_server, ldap, smtp, redis...
    kind_detail: str | None = None


class TopologyEdgeOut(BaseModel):
    source: str = Field(alias="from")
    target: str = Field(alias="to")
    kind: str
    label: str | None = None
    connections: int | None = None
    # True when the dependency came from a connection string rather than from
    # a live socket - it is real, the pool just happens to be idle.
    declared: bool | None = None

    model_config = {"populate_by_name": True}


class TopologyOut(BaseModel):
    nodes: list[TopologyNodeOut] = []
    edges: list[TopologyEdgeOut] = []
    available: bool = True
    note: str | None = None


class PoolDeepDiveOut(BaseModel):
    """Everything about one application pool, on one page."""
    node_id: UUID
    hostname: str
    name: str
    state: str
    runtime_version: str | None = None
    pipeline_mode: str | None = None
    identity_type: str | None = None
    enable32bit: bool = False
    worker_pids: list[int] = []
    config: dict[str, Any] = {}
    sites: list[SiteOut] = []
    recycles: list[TimelineEventOut] = []
    recycle_summary: dict[str, int] = {}
    metrics: list[MetricsSeriesOut] = []


class CertIssueOut(BaseModel):
    code: str
    severity: str
    title: str
    detail: str
    thumbprint: str | None = None
    sites: list[str] = []


class CertificateOut(BaseModel):
    node_id: UUID
    hostname: str
    # False when a site binds this thumbprint and it is not in the machine
    # store - there is no certificate, only the reference to one.
    installed: bool = True
    thumbprint: str
    subject: str | None = None
    common_name: str | None = None
    issuer: str | None = None
    not_after: datetime | None = None
    days_left: int | None = None
    dns_names: list[str] = []
    self_signed: bool = False
    signature: str | None = None
    key_size: int | None = None
    chain_ok: bool | None = None
    sites: list[str] = []
    issues: list[CertIssueOut] = []
    severity: str = "ok"


class CertificateReportOut(BaseModel):
    certificates: list[CertificateOut] = []
    expiring_30: int = 0
    expired: int = 0
    critical_issues: int = 0
    note: str | None = None


class FleetHealthOut(BaseModel):
    """The health rings on Overview.

    Each metric is optional on purpose: null means "not measured" (no metrics
    backend, or no samples in the window) and is drawn as an empty ring, which
    is an honest thing to show. Zero would be a reading.
    """
    availability_percent: float | None = None
    availability_days: int = 30
    cpu_percent: float | None = None
    memory_percent: float | None = None
    disk_percent: float | None = None
    window_minutes: int = 60
    metrics_available: bool = True
    # How many servers these figures average over. Without it a ring reading
    # 40% says nothing about whether that is one server or forty, and a scoped
    # view gives no sign it is scoped.
    nodes: int = 0


class IncidentTrendPoint(BaseModel):
    hour: str
    opened: int
    resolved: int


class IncidentTrendOut(BaseModel):
    hours: int
    points: list[IncidentTrendPoint] = []
    total: int = 0
    open: int = 0
    resolved: int = 0
    # Of the resolved ones, how many a person closed. The rest were closed by
    # the collector when the condition stopped firing - which is worth saying
    # out loud, because "847 resolved" on a dashboard reads as work somebody
    # did, and nobody did it.
    resolved_by_person: int = 0


class ClusterUptimeOut(BaseModel):
    cluster: str
    days: int
    overall_percent: float
    nodes: list[dict[str, Any]] = []


# --------------------------------------------------------------------------- #
# Applications
# --------------------------------------------------------------------------- #
class SlownessCauseOut(BaseModel):
    code: str
    score: float
    title_en: str
    title_ar: str
    evidence: list[str] = []
    remedy_en: str = ""
    remedy_ar: str = ""


class SlownessOut(BaseModel):
    slow: bool = False
    latency_ms: float = 0.0
    primary_cause: SlownessCauseOut | None = None
    contributing: list[SlownessCauseOut] = []
    all_causes: list[SlownessCauseOut] = []


class PracticeIssueOut(BaseModel):
    code: str
    severity: str
    title_en: str
    title_ar: str
    detail_en: str


class DependencyOut(BaseModel):
    app_pool: str
    address: str
    port: int
    target: str | None = None
    kind: str
    database: str | None = None
    connections: int = 0
    declared: bool = False
    first_seen: datetime | None = None
    last_seen: datetime | None = None


class UrlStatOut(BaseModel):
    url: str
    hits: int = 0
    errors: int = 0
    server_errors: int = 0
    avg_ms: float = 0.0
    p95_ms: float = 0.0
    max_ms: float = 0.0
    total_ms: float = 0.0


class SlowRequestOut(BaseModel):
    observed_at: datetime
    app_pool: str | None = None
    site: str | None = None
    url: str | None = None
    verb: str | None = None
    client_ip: str | None = None
    elapsed_ms: int = 0
    pipeline_state: str | None = None
    module: str | None = None


class AssemblyOut(BaseModel):
    name: str | None = None
    version: str | None = None
    written: str | None = None
    size: int | None = None


class ApplicationOut(BaseModel):
    """One deployable application, with what it costs and why it is slow."""
    id: UUID
    node_id: UUID
    hostname: str
    cluster: str | None = None
    site_name: str
    path: str
    name: str
    app_pool: str | None = None
    physical_path: str | None = None
    path_exists: bool | None = None
    runtime: str | None = None
    last_deploy_at: datetime | None = None
    assembly_count: int | None = None
    metrics_at: datetime | None = None

    # From the access log, over the most recent window. When the site holds
    # more than one application these figures are the SITE's - IIS does not
    # record which application served a request - and site_traffic_shared says
    # so, rather than letting the UI imply otherwise.
    site_traffic_shared: bool = False
    requests: int = 0
    errors: int = 0
    error_rate: float = 0.0
    p95_ms: float = 0.0
    avg_ms: float = 0.0
    total_ms: float = 0.0

    # Share of the servers it runs on. A percentage, not a currency - see
    # analysis/applications.rank for why no money figure is invented.
    cpu_percent: float = 0.0
    memory_mb: float = 0.0
    cpu_share: float = 0.0
    memory_share: float = 0.0
    request_share: float = 0.0
    time_share: float = 0.0
    cost_score: float = 0.0

    exceptions_per_sec: float = 0.0
    sql_hard_connects_per_sec: float = 0.0
    sql_active_connections: float = 0.0

    slowness: SlownessOut | None = None
    practice_issues: list[PracticeIssueOut] = []
    # Counter instances that could not be tied to a pool because the server is
    # at the default ProcessNameFormat. Surfaced so the UI explains the gap
    # rather than showing zeros.
    unattributable: list[str] = []


class ApplicationDetailOut(ApplicationOut):
    config_facts: dict = {}
    connection_strings: list[dict] = []
    assemblies: list[AssemblyOut] = []
    metrics: dict = {}
    dependencies: list[DependencyOut] = []
    slow_urls: list[UrlStatOut] = []
    top_urls: list[UrlStatOut] = []
    error_urls: list[UrlStatOut] = []
    slow_requests: list[SlowRequestOut] = []
    deployments: list[TimelineEventOut] = []


class ImpactChangeOut(BaseModel):
    key: str
    label: str
    before: float
    after: float
    delta: float
    percent: float
    significant: bool
    direction: str


class DeploymentImpactOut(BaseModel):
    available: bool = True
    note: str | None = None
    deployed_at: datetime | None = None
    window_minutes: int = 0
    verdict: str = "unchanged"
    regressions: int = 0
    improvements: int = 0
    summary_en: str = ""
    summary_ar: str = ""
    changes: list[ImpactChangeOut] = []


# --------------------------------------------------------------------------- #
# System health
# --------------------------------------------------------------------------- #
class ServiceHealthOut(BaseModel):
    """One piece of infrastructure this platform depends on."""
    key: str
    label: str
    role: str                      # database | metrics | ai | dashboards | alerting
    enabled: bool = True
    endpoint: str | None = None    # never carries credentials - see redact_url
    host: str | None = None
    port: int | None = None
    address: str | None = None     # what the hostname resolved to
    addresses: list[str] = []
    resolved: bool | None = None
    reachable: bool | None = None
    latency_ms: float | None = None
    version: str | None = None
    # Free-form, per service: the database name, the model, the bucket.
    detail: dict[str, Any] = {}
    error: str | None = None


class CollectorOut(BaseModel):
    """One block of the collection script, and what it brings back."""
    key: str
    label: str
    describes: str
    interval_seconds: int
    # A light tick collects counters and live requests; a heavy one adds
    # inventory, configuration, the event log and the access logs.
    tick: str                      # metrics | inventory
    last_count: int | None = None
    last_collected_at: datetime | None = None


class CollectionRunOut(BaseModel):
    cycle: int
    started_at: datetime
    finished_at: datetime | None = None
    duration_seconds: float = 0.0
    heavy: bool = False
    nodes: int = 0
    reachable: int = 0
    incidents: int = 0
    metric_points: int = 0
    collected: dict[str, int] = {}
    error: str | None = None


class CollectionHealthOut(BaseModel):
    running: bool = False
    metrics_interval_seconds: int = 0
    inventory_interval_seconds: int = 0
    max_parallel_nodes: int = 0
    node_cycle_budget_seconds: int = 0
    last_run: CollectionRunOut | None = None
    last_inventory_run: CollectionRunOut | None = None
    # Enough recent cycles to see a cadence and a stumble, not an audit log.
    recent: list[CollectionRunOut] = []
    collectors: list[CollectorOut] = []
    note: str | None = None


class NodeReachabilityOut(BaseModel):
    id: UUID
    hostname: str
    cluster: str | None = None
    enabled: bool = True
    state: str
    address: str | None = None
    addresses: list[str] = []
    resolved: bool | None = None
    dns_error: str | None = None
    port: int
    transport: str                 # "HTTPS 5986 / Kerberos"
    reachable: bool | None = None
    latency_ms: float | None = None
    probe_error: str | None = None
    last_seen: datetime | None = None
    last_error: str | None = None
    os_version: str | None = None
    iis_version: str | None = None


class ProblemOut(BaseModel):
    """One thing wrong with the monitoring, where it is, and what to change."""
    severity: str                  # critical | warning | info
    area: str                      # collector | service | node | config | logging
    where: str
    title: str
    detail: str | None = None
    fix: str | None = None
    link: str | None = None
    hint: dict[str, Any] | None = None   # winrm_hints shape, for node problems


class LogEntryOut(BaseModel):
    timestamp: str | None = None
    level: str
    event: str | None = None
    text: str


class LogTailOut(BaseModel):
    service: str
    path: str
    exists: bool
    size_bytes: int = 0
    writable: bool
    entries: list[LogEntryOut] = []


class SystemHealthOut(BaseModel):
    environment: str
    app_name: str
    version: str | None = None
    generated_at: datetime
    probed: bool = True
    services: list[ServiceHealthOut] = []
    collection: CollectionHealthOut
    nodes: list[NodeReachabilityOut] = []
    problems: list[ProblemOut] = []
    retention_days: int = 0
    collector_alive: bool | None = None


# --------------------------------------------------------------------------- #
# Synthetic checks, SLOs (app/api/reliability.py)
# --------------------------------------------------------------------------- #
class SyntheticCheckIn(BaseModel):
    name: str = Field(min_length=1, max_length=200)
    url: str = Field(min_length=8, max_length=2000, pattern=r"^https?://")
    method: str = Field(default="GET", pattern=r"^(GET|HEAD|POST)$")
    expected_status: int = Field(default=200, ge=100, le=599)
    contains: str | None = Field(default=None, max_length=500)
    timeout_seconds: int = Field(default=10, ge=1, le=60)
    interval_seconds: int = Field(default=60, ge=10, le=3600)
    latency_warn_ms: int | None = Field(default=None, ge=1, le=120000)
    verify_tls: bool = True
    cluster_id: UUID | None = None
    enabled: bool = True


class SyntheticCheckUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=200)
    url: str | None = Field(default=None, min_length=8, max_length=2000, pattern=r"^https?://")
    method: str | None = Field(default=None, pattern=r"^(GET|HEAD|POST)$")
    expected_status: int | None = Field(default=None, ge=100, le=599)
    contains: str | None = Field(default=None, max_length=500)
    timeout_seconds: int | None = Field(default=None, ge=1, le=60)
    interval_seconds: int | None = Field(default=None, ge=10, le=3600)
    latency_warn_ms: int | None = Field(default=None, ge=1, le=120000)
    verify_tls: bool | None = None
    cluster_id: UUID | None = None
    enabled: bool | None = None


class SloIn(BaseModel):
    name: str = Field(min_length=1, max_length=200)
    kind: str = Field(pattern=r"^(check|site)$")
    check_id: UUID | None = None
    site: str | None = Field(default=None, max_length=255)
    cluster_id: UUID | None = None
    objective_percent: float = Field(default=99.9, gt=50, lt=100)
    latency_ms: float | None = Field(default=None, gt=0)
    window_days: int = Field(default=30, ge=1, le=90)


# --------------------------------------------------------------------------- #
# Remediation and alert routing (app/api/reliability.py)
# --------------------------------------------------------------------------- #
class NodeActionIn(BaseModel):
    action: str = Field(pattern=r"^(recycle_pool|start_pool|stop_pool|start_site|stop_site)$")
    target: str = Field(min_length=1, max_length=255)


class AlertRouteIn(BaseModel):
    name: str = Field(min_length=1, max_length=200)
    enabled: bool = True
    cluster: str | None = Field(default=None, max_length=120)
    match: str | None = Field(default=None, max_length=200)
    min_severity: str = Field(default="warning", pattern=r"^(info|warning|critical)$")
    channel: str = Field(default="teams", pattern=r"^(teams|webhook|email)$")
    target: str = Field(min_length=3, max_length=2000)
