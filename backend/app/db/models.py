"""
Relational model. Postgres holds topology, configuration, incidents and audit.
Time-series lives in InfluxDB. Everything else lives here.

Entity IDs follow a shared format so a future cross-product link
(e.g. into a SQL Server monitor) can resolve without a schema change:
    iis:{cluster_slug}:{node}:{site}/{pool}
"""
from __future__ import annotations

import enum
import uuid
from datetime import datetime, timezone

from sqlalchemy import (
    JSON,
    BigInteger,
    Boolean,
    DateTime,
    Enum,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.dialects.postgresql import UUID as PGUUID
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def new_uuid() -> uuid.UUID:
    return uuid.uuid4()


class Base(DeclarativeBase):
    pass


# --------------------------------------------------------------------------- #
# Enums
# --------------------------------------------------------------------------- #
class Severity(str, enum.Enum):
    info = "info"
    warning = "warning"
    critical = "critical"


class TimelineKind(str, enum.Enum):
    """The closed vocabulary of things the timeline records."""
    windows_event = "windows_event"     # WAS / W3SVC / application log
    state_change = "state_change"       # node became healthy / unreachable
    config_change = "config_change"     # applicationHost.config drift
    pool_recycle = "pool_recycle"       # an application pool restarted
    incident = "incident"               # raised or resolved
    maintenance = "maintenance"         # a window opened or closed
    collection = "collection"           # the monitor itself had trouble
    deployment = "deployment"           # an application's files changed on disk


class NodeState(str, enum.Enum):
    unknown = "unknown"
    healthy = "healthy"
    degraded = "degraded"
    unreachable = "unreachable"
    critical = "critical"


class CollectionMode(str, enum.Enum):
    agentless = "agentless"   # WinRM / WMI / remote PDH - the only path
    # 'agent' and 'hybrid' are retained because they are values in a Postgres
    # enum type that existing databases already carry, and removing a value
    # from a live enum needs a type rewrite for no benefit. Nothing sets them.
    agent = "agent"
    hybrid = "hybrid"


class IncidentStatus(str, enum.Enum):
    open = "open"
    acknowledged = "acknowledged"
    resolved = "resolved"
    suppressed = "suppressed"


# --------------------------------------------------------------------------- #
# Topology
# --------------------------------------------------------------------------- #
class Cluster(Base):
    """A load-balanced set of IIS nodes fronted by one VIP."""
    __tablename__ = "clusters"

    id: Mapped[uuid.UUID] = mapped_column(PGUUID(as_uuid=True), primary_key=True, default=new_uuid)
    slug: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    name: Mapped[str] = mapped_column(String(200))
    name_ar: Mapped[str | None] = mapped_column(String(200), nullable=True)
    vip_hostname: Mapped[str | None] = mapped_column(String(255), nullable=True)
    vip_url: Mapped[str | None] = mapped_column(String(500), nullable=True)
    # Optional LB integration: f5 | netscaler | haproxy | arr | none
    lb_type: Mapped[str] = mapped_column(String(32), default="none")
    lb_config: Mapped[dict] = mapped_column(JSON, default=dict)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    # NOT delete-orphan. A cluster does not own its nodes - Node.cluster_id is
    # nullable, so a node without a cluster is a perfectly valid node that
    # simply has no peers to be compared against. With the default ORM cascade
    # SQLAlchemy would delete every node in a cluster when the cluster was
    # deleted, overriding the FK's ON DELETE SET NULL and destroying each
    # node's state history, inventory and config snapshots along with it -
    # which would make correcting a mistyped cluster unreasonably expensive.
    # passive_deletes hands the decision to the database, which nulls the
    # column and leaves the nodes standing.
    nodes: Mapped[list["Node"]] = relationship(
        back_populates="cluster", cascade="save-update, merge", passive_deletes=True
    )


class Node(Base):
    """A single Windows VM running IIS."""
    __tablename__ = "nodes"
    __table_args__ = (UniqueConstraint("hostname", name="uq_node_hostname"),)

    id: Mapped[uuid.UUID] = mapped_column(PGUUID(as_uuid=True), primary_key=True, default=new_uuid)
    cluster_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("clusters.id", ondelete="SET NULL"), nullable=True, index=True
    )
    hostname: Mapped[str] = mapped_column(String(255), index=True)
    display_name: Mapped[str | None] = mapped_column(String(200), nullable=True)
    ip_address: Mapped[str | None] = mapped_column(String(64), nullable=True)

    # --- connection -------------------------------------------------------- #
    winrm_port: Mapped[int] = mapped_column(Integer, default=5985)
    winrm_use_ssl: Mapped[bool] = mapped_column(Boolean, default=False)
    winrm_auth: Mapped[str] = mapped_column(String(32), default="ntlm")
    # negotiate|kerberos|ntlm|credssp|basic. `negotiate` is the one a correctly
    # configured domain node wants - it lets the server pick Kerberos when a
    # ticket can be obtained and fall back to NTLM when it cannot - but the
    # default stays `ntlm` because changing it would silently alter how every
    # existing node authenticates on the next collection cycle.
    #
    # How the SOAP body is protected on the wire, independently of TLS:
    #   auto   encrypt whenever the mechanism supports it (the right default)
    #   never  send it in the clear; requires AllowUnencrypted=true on the node
    # This is a column rather than a constant because there are hardened nodes
    # where `auto` cannot work: a FIPS policy blocks the RC4 sealing NTLM uses,
    # and the node answers an empty HTTP 400 that looks like nothing at all.
    # See core/winrm_probe.py, which is what finds that out.
    winrm_encryption: Mapped[str] = mapped_column(String(16), default="auto")
    credential_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("credentials.id", ondelete="SET NULL"), nullable=True
    )

    collection_mode: Mapped[CollectionMode] = mapped_column(
        Enum(CollectionMode, name="collection_mode"), default=CollectionMode.agentless
    )
    # The optional push agent was removed: everything it was scoped to add
    # turned out to be reachable over WinRM, and shipping a binary to every web
    # server to gain nothing is a cost with no return. These two columns stay
    # mapped but unused so existing databases need no migration to drop them.
    agent_version: Mapped[str | None] = mapped_column(String(32), nullable=True)
    agent_last_seen: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    state: Mapped[NodeState] = mapped_column(Enum(NodeState, name="node_state"), default=NodeState.unknown)
    last_seen: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_error: Mapped[str | None] = mapped_column(Text, nullable=True)
    # How the most recent collection went, written every cycle: duration,
    # slowest stage, skipped/truncated stages, script errors, failure streak.
    # The node itself reports all of it; this is what puts it on a screen.
    last_collection: Mapped[dict | None] = mapped_column(JSON, nullable=True)

    os_version: Mapped[str | None] = mapped_column(String(120), nullable=True)
    # TLS protocols, ciphers, .NET strong-crypto and header-removal settings
    # read from the registry on the inventory tick (collect_node.ps1 block
    # 4c). Input to the security posture score. Nullable for column healing.
    security_facts: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    iis_version: Mapped[str | None] = mapped_column(String(32), nullable=True)
    dotnet_versions: Mapped[dict] = mapped_column(JSON, default=dict)
    tags: Mapped[dict] = mapped_column(JSON, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    cluster: Mapped[Cluster | None] = relationship(back_populates="nodes")
    sites: Mapped[list["Site"]] = relationship(back_populates="node", cascade="all, delete-orphan")
    pools: Mapped[list["AppPool"]] = relationship(back_populates="node", cascade="all, delete-orphan")

    @property
    def entity_id(self) -> str:
        return f"iis:{self.cluster.slug if self.cluster else 'standalone'}:{self.hostname}"


class Site(Base):
    __tablename__ = "sites"
    __table_args__ = (UniqueConstraint("node_id", "name", name="uq_site_node_name"),)

    id: Mapped[uuid.UUID] = mapped_column(PGUUID(as_uuid=True), primary_key=True, default=new_uuid)
    node_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("nodes.id", ondelete="CASCADE"), index=True)
    site_id_iis: Mapped[int | None] = mapped_column(Integer, nullable=True)
    name: Mapped[str] = mapped_column(String(255))
    state: Mapped[str] = mapped_column(String(32), default="Unknown")
    physical_path: Mapped[str | None] = mapped_column(String(1000), nullable=True)
    # Which application pool this site's root application runs in. The
    # collector has always read it; it only ever reached the graph. Storing it
    # here is what lets "which sites does this pool serve" be answered without
    # walking the bindings of every site on the node.
    # Nullable, so init_db's column healing adds it to existing databases.
    app_pool: Mapped[str | None] = mapped_column(String(255), nullable=True)
    bindings: Mapped[list] = mapped_column(JSON, default=list)
    # Populated from the binding's certificate hash when HTTPS is bound.
    cert_subject: Mapped[str | None] = mapped_column(String(500), nullable=True)
    cert_expiry: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)

    node: Mapped[Node] = relationship(back_populates="sites")


class AppPool(Base):
    __tablename__ = "app_pools"
    __table_args__ = (UniqueConstraint("node_id", "name", name="uq_pool_node_name"),)

    id: Mapped[uuid.UUID] = mapped_column(PGUUID(as_uuid=True), primary_key=True, default=new_uuid)
    node_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("nodes.id", ondelete="CASCADE"), index=True)
    name: Mapped[str] = mapped_column(String(255))
    state: Mapped[str] = mapped_column(String(32), default="Unknown")
    runtime_version: Mapped[str | None] = mapped_column(String(32), nullable=True)
    pipeline_mode: Mapped[str | None] = mapped_column(String(32), nullable=True)
    identity_type: Mapped[str | None] = mapped_column(String(64), nullable=True)
    enable32bit: Mapped[bool] = mapped_column(Boolean, default=False)
    # Recycling / rapid-fail settings lifted straight from applicationHost.config
    # so the config linter can reason about them.
    config_snapshot: Mapped[dict] = mapped_column(JSON, default=dict)
    worker_pids: Mapped[list] = mapped_column(JSON, default=list)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)

    node: Mapped[Node] = relationship(back_populates="pools")


class Certificate(Base):
    """A certificate as one node currently sees it in its own store.

    Per node rather than global: the same certificate deployed to four servers
    is four rows, because the interesting failures are per-server. A chain that
    builds on web-01 and not on web-02 means the intermediate is missing on
    web-02, and a single shared row would average that away into nothing.
    """
    __tablename__ = "certificates"
    __table_args__ = (UniqueConstraint("node_id", "thumbprint", name="uq_cert_node_thumb"),)

    id: Mapped[uuid.UUID] = mapped_column(PGUUID(as_uuid=True), primary_key=True, default=new_uuid)
    node_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("nodes.id", ondelete="CASCADE"), index=True)
    thumbprint: Mapped[str] = mapped_column(String(80), index=True)
    subject: Mapped[str | None] = mapped_column(String(500), nullable=True)
    issuer: Mapped[str | None] = mapped_column(String(500), nullable=True)
    not_before: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    not_after: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True, index=True)
    self_signed: Mapped[bool] = mapped_column(Boolean, default=False)
    signature: Mapped[str | None] = mapped_column(String(80), nullable=True)
    key_size: Mapped[int | None] = mapped_column(Integer, nullable=True)
    chain_ok: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    has_private_key: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    dns_names: Mapped[list] = mapped_column(JSON, default=list)
    chain_status: Mapped[list] = mapped_column(JSON, default=list)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)


class WebApplication(Base):
    """One deployable application: a path under a site, in a pool, on a disk.

    The estate has always been modelled down to the site, and a site is not
    what anyone deploys or complains about. "The portal is slow" means one
    application, under one site, in one pool - and without this row the
    monitor can only answer at the site level, which is too coarse to act on.

    last_deploy_at is evidence rather than record: the newest write under the
    application's bin folder. Nobody publishes without touching an assembly,
    so it lines up with reality, and it is the only deployment signal
    available without an agent or a build-server integration.
    """
    __tablename__ = "web_applications"
    __table_args__ = (UniqueConstraint("node_id", "site_name", "path", name="uq_app_node_site_path"),)

    id: Mapped[uuid.UUID] = mapped_column(PGUUID(as_uuid=True), primary_key=True, default=new_uuid)
    node_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("nodes.id", ondelete="CASCADE"), index=True)
    site_name: Mapped[str] = mapped_column(String(255), index=True)
    site_id_iis: Mapped[int | None] = mapped_column(Integer, nullable=True)
    path: Mapped[str] = mapped_column(String(500), default="/")
    app_pool: Mapped[str | None] = mapped_column(String(255), nullable=True, index=True)
    physical_path: Mapped[str | None] = mapped_column(String(1000), nullable=True)
    path_exists: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    runtime: Mapped[str | None] = mapped_column(String(64), nullable=True)
    last_deploy_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True, index=True)
    web_config_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    assembly_count: Mapped[int | None] = mapped_column(Integer, nullable=True)
    assemblies: Mapped[list] = mapped_column(JSON, default=list)
    # web.config facts that are deployment practice rather than taste:
    # debug compilation, customErrors, tracing, session mode, timeouts.
    config_facts: Mapped[dict] = mapped_column(JSON, default=dict)
    connection_strings: Mapped[list] = mapped_column(JSON, default=list)
    # The counters that bear on this application, joined across the four ways
    # Windows indexes them, and the slowness verdict derived from them. Written
    # on every cycle rather than computed on read: the join needs the whole raw
    # payload, which only the collector has, and "why is it slow" has to answer
    # for right now, not for the last inventory tick.
    metrics: Mapped[dict] = mapped_column(JSON, default=dict)
    slowness: Mapped[dict] = mapped_column(JSON, default=dict)
    metrics_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)


class AppDependency(Base):
    """An outbound TCP edge from an application pool to something else.

    Discovered from the established connections owned by each w3wp, which the
    operating system already tracks and will report over WinRM. No agent, no
    instrumentation, no code change - and it is what turns a list of servers
    into a map.

    first_seen is kept as well as last_seen because a dependency that appeared
    an hour ago is itself the answer to a question: somebody deployed
    something that now talks to a database it never talked to before.
    """
    __tablename__ = "app_dependencies"
    __table_args__ = (
        UniqueConstraint("node_id", "app_pool", "address", "port", name="uq_dep_node_pool_target"),
    )

    id: Mapped[uuid.UUID] = mapped_column(PGUUID(as_uuid=True), primary_key=True, default=new_uuid)
    node_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("nodes.id", ondelete="CASCADE"), index=True)
    app_pool: Mapped[str] = mapped_column(String(255), index=True)
    address: Mapped[str] = mapped_column(String(64))
    port: Mapped[int] = mapped_column(Integer)
    target: Mapped[str | None] = mapped_column(String(500), nullable=True)
    kind: Mapped[str] = mapped_column(String(32), default="other", index=True)
    loopback: Mapped[bool] = mapped_column(Boolean, default=False)
    connections: Mapped[int] = mapped_column(Integer, default=0)
    # Populated from web.config connection strings rather than TCP, so a SQL
    # dependency is still named even when the pool happens to be idle.
    declared: Mapped[bool] = mapped_column(Boolean, default=False)
    database: Mapped[str | None] = mapped_column(String(255), nullable=True)
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)


class SlowRequest(Base):
    """One in-flight request that was over threshold when we looked.

    The collector has always read these out of RSCA - url, verb, pipeline
    stage, elapsed time - and the orchestrator reduced them to a count before
    writing anything down. A count cannot tell anybody which URL to open, so
    the sample is kept: this is the single most actionable row in the schema,
    because it names the request that is slow *right now* and the pipeline
    stage it is stuck in.
    """
    __tablename__ = "slow_requests"

    id: Mapped[uuid.UUID] = mapped_column(PGUUID(as_uuid=True), primary_key=True, default=new_uuid)
    node_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("nodes.id", ondelete="CASCADE"), index=True)
    observed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)
    app_pool: Mapped[str | None] = mapped_column(String(255), nullable=True, index=True)
    site: Mapped[str | None] = mapped_column(String(255), nullable=True)
    url: Mapped[str | None] = mapped_column(String(2000), nullable=True)
    verb: Mapped[str | None] = mapped_column(String(16), nullable=True)
    client_ip: Mapped[str | None] = mapped_column(String(64), nullable=True)
    elapsed_ms: Mapped[int] = mapped_column(Integer, default=0, index=True)
    # ExecuteRequestHandler with a long elapsed time and no CPU means waiting
    # on something downstream; AuthenticateRequest means the directory.
    pipeline_state: Mapped[str | None] = mapped_column(String(64), nullable=True)
    module: Mapped[str | None] = mapped_column(String(128), nullable=True)


class UrlStat(Base):
    """A per-endpoint rollup of one access-log window.

    Performance counters report an average request execution time for a whole
    application, which is meaningless the moment one endpoint is slow and
    forty are fast - the normal case. The access log carries time-taken per
    request, so this is where "what is slow" stops being a guess.
    """
    __tablename__ = "url_stats"
    __table_args__ = (
        UniqueConstraint("node_id", "site", "url", "window_start", name="uq_urlstat_window"),
    )

    id: Mapped[uuid.UUID] = mapped_column(PGUUID(as_uuid=True), primary_key=True, default=new_uuid)
    node_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("nodes.id", ondelete="CASCADE"), index=True)
    site: Mapped[str] = mapped_column(String(255), index=True)
    url: Mapped[str] = mapped_column(String(1000))
    window_start: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)
    hits: Mapped[int] = mapped_column(Integer, default=0)
    errors: Mapped[int] = mapped_column(Integer, default=0)
    server_errors: Mapped[int] = mapped_column(Integer, default=0)
    avg_ms: Mapped[float] = mapped_column(Float, default=0.0)
    p95_ms: Mapped[float] = mapped_column(Float, default=0.0)
    max_ms: Mapped[float] = mapped_column(Float, default=0.0)
    # Hits x latency. A 300 ms endpoint hit ten thousand times costs the
    # server more than a nine-second one hit twice, and this is the only
    # column that says so.
    total_ms: Mapped[float] = mapped_column(Float, default=0.0, index=True)


class SiteLogWindow(Base):
    """Per-site access-log summary for one window: volume, latency, status mix."""
    __tablename__ = "site_log_windows"
    __table_args__ = (
        UniqueConstraint("node_id", "site", "window_start", name="uq_sitelog_window"),
    )

    id: Mapped[uuid.UUID] = mapped_column(PGUUID(as_uuid=True), primary_key=True, default=new_uuid)
    node_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("nodes.id", ondelete="CASCADE"), index=True)
    site: Mapped[str] = mapped_column(String(255), index=True)
    window_start: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)
    requests: Mapped[int] = mapped_column(Integer, default=0)
    bytes_sent: Mapped[int] = mapped_column(BigInteger, default=0)
    avg_ms: Mapped[float] = mapped_column(Float, default=0.0)
    p50_ms: Mapped[float] = mapped_column(Float, default=0.0)
    p95_ms: Mapped[float] = mapped_column(Float, default=0.0)
    p99_ms: Mapped[float] = mapped_column(Float, default=0.0)
    max_ms: Mapped[float] = mapped_column(Float, default=0.0)
    status_2xx: Mapped[int] = mapped_column(Integer, default=0)
    status_3xx: Mapped[int] = mapped_column(Integer, default=0)
    status_4xx: Mapped[int] = mapped_column(Integer, default=0)
    status_5xx: Mapped[int] = mapped_column(Integer, default=0)
    substatus: Mapped[list] = mapped_column(JSON, default=list)
    # 'logging_disabled', 'no_traffic_in_window', 'no_fields_header'... a site
    # whose logs cannot be read is worth saying out loud rather than showing
    # as a site with no traffic.
    note: Mapped[str | None] = mapped_column(String(64), nullable=True)


class AppException(Base):
    """One kind of unhandled exception in one application on one node.

    Grouped by signature - exception type plus the top frames of the stack,
    with line numbers and generated names stripped - so ten thousand
    occurrences of the same bug are one row with a count, and a genuinely new
    bug is a new row with a first_seen of a few minutes ago. Read from the
    Application event log (ASP.NET event 1309, .NET Runtime 1026, ASP.NET Core
    Module errors), which IIS already writes: no agent, no SDK, no code change.
    """
    __tablename__ = "app_exceptions"
    __table_args__ = (
        UniqueConstraint("node_id", "signature", name="uq_appexc_node_sig"),
        Index("ix_appexc_last_seen", "last_seen"),
    )

    id: Mapped[uuid.UUID] = mapped_column(PGUUID(as_uuid=True), primary_key=True, default=new_uuid)
    node_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("nodes.id", ondelete="CASCADE"), index=True)
    signature: Mapped[str] = mapped_column(String(64))
    source: Mapped[str] = mapped_column(String(32), default="aspnet")   # aspnet | clr_crash | aspnetcore
    exception_type: Mapped[str] = mapped_column(String(300))
    message: Mapped[str | None] = mapped_column(Text, nullable=True)
    app_path: Mapped[str | None] = mapped_column(String(500), nullable=True)
    site_id_iis: Mapped[int | None] = mapped_column(Integer, nullable=True)
    app_pool: Mapped[str | None] = mapped_column(String(255), nullable=True)
    request_url: Mapped[str | None] = mapped_column(String(2000), nullable=True)
    top_frame: Mapped[str | None] = mapped_column(String(500), nullable=True)
    stack: Mapped[str | None] = mapped_column(Text, nullable=True)
    count: Mapped[int] = mapped_column(Integer, default=0)
    # {"2026-12-10T08": 14, ...} - hourly occurrences, trimmed to 7 days.
    hourly: Mapped[dict] = mapped_column(JSON, default=dict)
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class SyntheticCheck(Base):
    """An HTTP check the collector runs against a URL people actually use.

    The other half of "is it up": counters say the server is healthy, this
    says a user can load the page. The latest outcome is kept on the row so
    the availability page is one query; history lives in SyntheticResult.
    """
    __tablename__ = "synthetic_checks"
    __table_args__ = (UniqueConstraint("name", name="uq_synthetic_name"),)

    id: Mapped[uuid.UUID] = mapped_column(PGUUID(as_uuid=True), primary_key=True, default=new_uuid)
    name: Mapped[str] = mapped_column(String(200))
    url: Mapped[str] = mapped_column(String(2000))
    method: Mapped[str] = mapped_column(String(8), default="GET")
    expected_status: Mapped[int] = mapped_column(Integer, default=200)
    # Text the body must contain - catches the "200 OK with an error page" case.
    contains: Mapped[str | None] = mapped_column(String(500), nullable=True)
    timeout_seconds: Mapped[int] = mapped_column(Integer, default=10)
    interval_seconds: Mapped[int] = mapped_column(Integer, default=60)
    # Over this, a successful run counts as degraded rather than up.
    latency_warn_ms: Mapped[int | None] = mapped_column(Integer, nullable=True)
    # Internal CAs are the norm in an air-gapped estate; verification is a
    # per-check choice, and certificate expiry is still read either way.
    verify_tls: Mapped[bool] = mapped_column(Boolean, default=True)
    cluster_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("clusters.id", ondelete="SET NULL"), nullable=True, index=True
    )
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    # --- latest outcome ---------------------------------------------------- #
    last_status: Mapped[str] = mapped_column(String(16), default="pending")  # up|degraded|down|pending
    last_checked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_latency_ms: Mapped[float | None] = mapped_column(Float, nullable=True)
    last_http_status: Mapped[int | None] = mapped_column(Integer, nullable=True)
    last_error: Mapped[str | None] = mapped_column(Text, nullable=True)
    fail_streak: Mapped[int] = mapped_column(Integer, default=0)
    cert_expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    # Security-relevant response headers from the last successful run - the
    # header half of the security posture is read from what users receive.
    response_headers: Mapped[dict] = mapped_column(JSON, default=dict)


class SyntheticResult(Base):
    __tablename__ = "synthetic_results"
    __table_args__ = (Index("ix_synthetic_results_check_time", "check_id", "checked_at"),)

    id: Mapped[uuid.UUID] = mapped_column(PGUUID(as_uuid=True), primary_key=True, default=new_uuid)
    check_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("synthetic_checks.id", ondelete="CASCADE"))
    checked_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)
    status: Mapped[str] = mapped_column(String(16))     # up | degraded | down
    http_status: Mapped[int | None] = mapped_column(Integer, nullable=True)
    latency_ms: Mapped[float | None] = mapped_column(Float, nullable=True)
    error: Mapped[str | None] = mapped_column(String(1000), nullable=True)


class SloTarget(Base):
    """A service level objective and the error budget that comes with it.

    Two kinds of SLI, both measured from data the monitor already has:
      check          share of synthetic runs that succeeded
      site           share of requests in the W3C logs that were not 5xx,
                     and optionally answered under latency_ms at the p95
    """
    __tablename__ = "slo_targets"

    id: Mapped[uuid.UUID] = mapped_column(PGUUID(as_uuid=True), primary_key=True, default=new_uuid)
    name: Mapped[str] = mapped_column(String(200))
    kind: Mapped[str] = mapped_column(String(16), default="check")     # check | site
    check_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("synthetic_checks.id", ondelete="CASCADE"), nullable=True
    )
    site: Mapped[str | None] = mapped_column(String(255), nullable=True)
    cluster_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("clusters.id", ondelete="SET NULL"), nullable=True
    )
    objective_percent: Mapped[float] = mapped_column(Float, default=99.9)
    latency_ms: Mapped[float | None] = mapped_column(Float, nullable=True)
    window_days: Mapped[int] = mapped_column(Integer, default=30)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class AlertRoute(Base):
    """Who hears about which incidents. Every route whose filters match a new
    incident sends it, in addition to the global notifications settings
    (which keep receiving everything). `target` is a webhook URL or comma-separated
    e-mail addresses, stored encrypted (a Teams webhook URL is a credential)."""
    __tablename__ = "alert_routes"

    id: Mapped[uuid.UUID] = mapped_column(PGUUID(as_uuid=True), primary_key=True, default=new_uuid)
    name: Mapped[str] = mapped_column(String(200), unique=True)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    cluster: Mapped[str | None] = mapped_column(String(120), nullable=True)   # cluster slug; null = any
    match: Mapped[str | None] = mapped_column(String(200), nullable=True)     # text in title/key, e.g. an app
    min_severity: Mapped[str] = mapped_column(String(16), default="warning")
    channel: Mapped[str] = mapped_column(String(16), default="teams")         # teams | webhook | email
    target_encrypted: Mapped[str] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class ConfigSnapshot(Base):
    """Hash + body of applicationHost.config, so drift is detectable."""
    __tablename__ = "config_snapshots"

    id: Mapped[uuid.UUID] = mapped_column(PGUUID(as_uuid=True), primary_key=True, default=new_uuid)
    node_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("nodes.id", ondelete="CASCADE"), index=True)
    sha256: Mapped[str] = mapped_column(String(64), index=True)
    body: Mapped[str] = mapped_column(Text)
    captured_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


# --------------------------------------------------------------------------- #
# Findings & incidents
# --------------------------------------------------------------------------- #
class Finding(Base):
    """One deterministic or statistical detection. Findings are cheap and
    numerous; incidents are the correlated, human-facing rollup."""
    __tablename__ = "findings"
    __table_args__ = (
        Index("ix_findings_node_time", "node_id", "detected_at"),
        Index("ix_findings_rule_open", "rule_id", "resolved_at"),
    )

    id: Mapped[uuid.UUID] = mapped_column(PGUUID(as_uuid=True), primary_key=True, default=new_uuid)
    incident_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("incidents.id", ondelete="SET NULL"), nullable=True, index=True
    )
    node_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("nodes.id", ondelete="CASCADE"), nullable=True)
    rule_id: Mapped[str] = mapped_column(String(80), index=True)
    # rule | statistical | forecast | asymmetry | config
    detector: Mapped[str] = mapped_column(String(32), default="rule")
    severity: Mapped[Severity] = mapped_column(Enum(Severity, name="severity"), default=Severity.warning)
    entity_type: Mapped[str] = mapped_column(String(32), default="node")   # node|site|pool|cluster
    entity_name: Mapped[str | None] = mapped_column(String(255), nullable=True)
    title_en: Mapped[str] = mapped_column(String(400))
    title_ar: Mapped[str | None] = mapped_column(String(400), nullable=True)
    # Structured evidence handed to the LLM. Never free text at detection time.
    evidence: Mapped[dict] = mapped_column(JSON, default=dict)
    metric_value: Mapped[float | None] = mapped_column(Float, nullable=True)
    threshold_value: Mapped[float | None] = mapped_column(Float, nullable=True)
    detected_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class Incident(Base):
    __tablename__ = "incidents"

    id: Mapped[uuid.UUID] = mapped_column(PGUUID(as_uuid=True), primary_key=True, default=new_uuid)
    # Stable cross-product key: iis:{cluster}:{node}:{entity}:{rule}
    correlation_key: Mapped[str] = mapped_column(String(400), index=True)
    cluster_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("clusters.id", ondelete="SET NULL"), nullable=True)
    severity: Mapped[Severity] = mapped_column(Enum(Severity, name="severity"), default=Severity.warning)
    status: Mapped[IncidentStatus] = mapped_column(
        Enum(IncidentStatus, name="incident_status"), default=IncidentStatus.open
    )
    title_en: Mapped[str] = mapped_column(String(400))
    title_ar: Mapped[str | None] = mapped_column(String(400), nullable=True)
    # Bilingual LLM narrative. Written after detection, never before.
    narrative_en: Mapped[str | None] = mapped_column(Text, nullable=True)
    narrative_ar: Mapped[str | None] = mapped_column(Text, nullable=True)
    recommendations: Mapped[list] = mapped_column(JSON, default=list)
    affected_entities: Mapped[list] = mapped_column(JSON, default=list)
    # Set when a forecast rule predicts the breach rather than observing it.
    predicted_breach_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    confidence: Mapped[float | None] = mapped_column(Float, nullable=True)
    opened_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)
    # The last cycle on which the underlying rule actually fired.
    #
    # Without this an incident resolved the instant a rule missed a single
    # cycle and re-opened as a NEW row the moment it fired again, so a metric
    # oscillating either side of its threshold produced hundreds of
    # open-and-resolved incidents a day - each with its own LLM narrative and
    # its own notification. Resolution now requires the condition to have been
    # absent for a sustained period, measured from here.
    # Nullable, so init_db's column healing adds it to existing databases.
    last_firing_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    acknowledged_by: Mapped[str | None] = mapped_column(String(200), nullable=True)
    resolved_by: Mapped[str | None] = mapped_column(String(200), nullable=True)
    # What an operator actually did to fix it. This is the other half of the
    # Incident memory: on resolve, this text is
    # re-embedded and stored, so the *next* similar incident's narrative can
    # say "this looks like the 14 March event, which was fixed by X" instead
    # of just "this looks like the 14 March event".
    resolution_notes: Mapped[str | None] = mapped_column(Text, nullable=True)
    resolution_notes_ar: Mapped[str | None] = mapped_column(Text, nullable=True)


class Credential(Base):
    """Service-account credentials for WinRM. Stored encrypted at rest with the
    JWT secret-derived key; see app/core/crypto.py."""
    __tablename__ = "credentials"

    id: Mapped[uuid.UUID] = mapped_column(PGUUID(as_uuid=True), primary_key=True, default=new_uuid)
    name: Mapped[str] = mapped_column(String(120), unique=True)
    domain: Mapped[str | None] = mapped_column(String(120), nullable=True)
    username: Mapped[str] = mapped_column(String(200))
    password_encrypted: Mapped[str] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class AuditLog(Base):
    __tablename__ = "audit_log"
    __table_args__ = (Index("ix_audit_time", "created_at"),)

    id: Mapped[uuid.UUID] = mapped_column(PGUUID(as_uuid=True), primary_key=True, default=new_uuid)
    actor: Mapped[str] = mapped_column(String(200))
    action: Mapped[str] = mapped_column(String(120))
    target: Mapped[str | None] = mapped_column(String(400), nullable=True)
    detail: Mapped[dict] = mapped_column(JSON, default=dict)
    source_ip: Mapped[str | None] = mapped_column(String(64), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


# --------------------------------------------------------------------------- #
# AI intelligence layer
#
# Everything below is still tier 4/5 in the sense docs/ARCHITECTURE.md defines
# it: retrieval and narration over facts the deterministic tiers already
# established. None of these tables are read by app/analysis/* - the model
# never gets a vote in detection.
# --------------------------------------------------------------------------- #
class Report(Base):
    """A generated fleet-intelligence report: an LLM-narrated rollup of a time
    window's incidents, forecasts and resolution activity, with a deterministic
    fallback (see app/llm/reports.py) so a report is always producible even if
    inference is unavailable."""
    __tablename__ = "reports"
    __table_args__ = (Index("ix_reports_generated_at", "generated_at"),)

    id: Mapped[uuid.UUID] = mapped_column(PGUUID(as_uuid=True), primary_key=True, default=new_uuid)
    window_hours: Mapped[int] = mapped_column(Integer, default=24)
    period_start: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    period_end: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    summary_en: Mapped[str] = mapped_column(Text)
    summary_ar: Mapped[str] = mapped_column(Text)
    risk_outlook_en: Mapped[str | None] = mapped_column(Text, nullable=True)
    risk_outlook_ar: Mapped[str | None] = mapped_column(Text, nullable=True)
    highlights: Mapped[list] = mapped_column(JSON, default=list)
    # The numbers the narrative was built from - kept alongside it so the
    # narrative can always be checked against its own source data.
    stats: Mapped[dict] = mapped_column(JSON, default=dict)
    generated_by: Mapped[str] = mapped_column(String(16), default="fallback")  # llm | fallback
    generated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class MaintenanceWindow(Base):
    """Planned work on a cluster or node. While active, new incidents for the
    covered scope are recorded as `suppressed` rather than `open`, so planned
    reboots and deployments do not page anyone or pollute the incident feed -
    a standard monitoring-platform feature this project was missing entirely."""
    __tablename__ = "maintenance_windows"
    __table_args__ = (Index("ix_maintenance_window", "starts_at", "ends_at"),)

    id: Mapped[uuid.UUID] = mapped_column(PGUUID(as_uuid=True), primary_key=True, default=new_uuid)
    cluster_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("clusters.id", ondelete="CASCADE"), nullable=True, index=True
    )
    node_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("nodes.id", ondelete="CASCADE"), nullable=True, index=True
    )
    reason: Mapped[str] = mapped_column(String(400))
    starts_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    ends_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    created_by: Mapped[str] = mapped_column(String(200))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class TimelineEvent(Base):
    """One durable, deduplicated stream of things that happened on a node.

    This exists because the single question an administrator asks during an
    incident - "what changed just before this?" - could not be answered. The
    raw material was already being collected: Windows events were fetched on
    every cycle, handed to one rule and thrown away; configuration snapshots
    were stored but never compared; state transitions lived in their own table
    for the uptime sum. Four separate features all needed the same thing, which
    is one table rather than four.

    `fingerprint` is what makes it safe to write on every cycle. The collector
    asks each node for a ten-minute lookback every twenty seconds, so the same
    Windows event arrives around thirty times. The fingerprint is a stable hash
    of what makes an occurrence unique - node, kind, source, identifier and the
    moment it happened - and carries a UNIQUE index, so re-reporting is a
    no-op rather than thirty rows.
    """
    __tablename__ = "timeline_events"
    __table_args__ = (
        UniqueConstraint("fingerprint", name="uq_timeline_fingerprint"),
        Index("ix_timeline_node_time", "node_id", "occurred_at"),
        Index("ix_timeline_kind_time", "kind", "occurred_at"),
    )

    id: Mapped[uuid.UUID] = mapped_column(PGUUID(as_uuid=True), primary_key=True, default=new_uuid)
    node_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("nodes.id", ondelete="CASCADE"), nullable=True, index=True
    )
    occurred_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)

    # What sort of thing this was. Deliberately a small, closed vocabulary -
    # the UI groups and filters by it, and a free-for-all string would make
    # "show me only configuration changes" unimplementable.
    kind: Mapped[TimelineKind] = mapped_column(Enum(TimelineKind, name="timeline_kind"))
    severity: Mapped[str] = mapped_column(String(16), default="info")   # info|warning|critical
    source: Mapped[str] = mapped_column(String(80), default="")         # WAS, W3SVC, farmsight, ...
    title_en: Mapped[str] = mapped_column(String(400))
    title_ar: Mapped[str | None] = mapped_column(String(400), nullable=True)
    detail: Mapped[str | None] = mapped_column(Text, nullable=True)

    # Whatever the reader needs to judge it without opening another screen:
    # the event id, the pool name, the before/after of a setting.
    evidence: Mapped[dict] = mapped_column(JSON, default=dict)
    entity_name: Mapped[str | None] = mapped_column(String(255), nullable=True)

    fingerprint: Mapped[str] = mapped_column(String(64), index=True)
    recorded_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class CollectionRun(Base):
    """One collection cycle, recorded so somebody can ask what the collector
    is actually doing.

    This has to be a table rather than an attribute on the orchestrator: in
    production the collector runs in its own container, so anything it keeps
    in memory is invisible to the API that serves the health page. The cycle
    counter on a freshly restarted API process would read zero while the
    collector had been working perfectly for a week.

    Every count is what that cycle genuinely persisted, not what it intended
    to. "Sites: 0" on a heavy cycle is then a real answer to a real question
    rather than an absence somebody has to interpret.
    """
    __tablename__ = "collection_runs"
    __table_args__ = (Index("ix_collection_runs_started", "started_at"),)

    id: Mapped[uuid.UUID] = mapped_column(PGUUID(as_uuid=True), primary_key=True, default=new_uuid)
    cycle: Mapped[int] = mapped_column(Integer, default=0)
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    duration_seconds: Mapped[float] = mapped_column(Float, default=0.0)
    # A heavy cycle also collects inventory, configuration, the event log and
    # the access logs; a light one is counters and live requests only.
    heavy: Mapped[bool] = mapped_column(Boolean, default=False)
    nodes: Mapped[int] = mapped_column(Integer, default=0)
    reachable: Mapped[int] = mapped_column(Integer, default=0)
    incidents: Mapped[int] = mapped_column(Integer, default=0)
    metric_points: Mapped[int] = mapped_column(Integer, default=0)
    # Per-block counts: {"sites": 12, "pools": 30, "applications": 41, ...}
    collected: Mapped[dict] = mapped_column(JSON, default=dict)
    error: Mapped[str | None] = mapped_column(Text, nullable=True)


class NodeStateEvent(Base):
    """One row per node state transition. This is the whole SLA/uptime
    mechanism: healthy-time between consecutive events, summed over a window,
    is the uptime percentage - no separate metrics pipeline required."""
    __tablename__ = "node_state_events"
    __table_args__ = (Index("ix_node_state_events_node_time", "node_id", "occurred_at"),)

    id: Mapped[uuid.UUID] = mapped_column(PGUUID(as_uuid=True), primary_key=True, default=new_uuid)
    node_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("nodes.id", ondelete="CASCADE"), index=True)
    state: Mapped[NodeState] = mapped_column(Enum(NodeState, name="node_state"))
    occurred_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class AssistantExchange(Base):
    """Audit trail for the "Ask FarmSight" assistant. Kept for the same reason the
    audit log exists: in a regulated estate, "what did the AI tell someone and
    based on what data" must be answerable after the fact. Not used as
    conversation memory - the frontend replays recent turns per request."""
    __tablename__ = "assistant_exchanges"
    __table_args__ = (Index("ix_assistant_exchanges_time", "created_at"),)

    id: Mapped[uuid.UUID] = mapped_column(PGUUID(as_uuid=True), primary_key=True, default=new_uuid)
    actor: Mapped[str] = mapped_column(String(200))
    question: Mapped[str] = mapped_column(Text)
    answer_en: Mapped[str] = mapped_column(Text)
    answer_ar: Mapped[str | None] = mapped_column(Text, nullable=True)
    grounded_in: Mapped[list] = mapped_column(JSON, default=list)
    generated_by: Mapped[str] = mapped_column(String(16), default="fallback")
    scope: Mapped[dict] = mapped_column(JSON, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
