"""HTTP API. All routes are prefixed /api/v1 by main.py."""
from __future__ import annotations

import asyncio
import time
from datetime import datetime, timedelta, timezone
from typing import Any
from uuid import UUID

import structlog
from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from fastapi.responses import FileResponse
from sqlalchemy import func, select, text
from sqlalchemy.ext.asyncio import AsyncSession

from app.analysis import applications as app_analysis
from app.analysis import certs, drift, memory, timeline, topology
from app.analysis.metrics_catalog import METRIC_FIELD_MAP
from app.api import diagnostics as problem_builder
from app.api.schemas import (
    LogEntryOut,
    LogTailOut,
    ProblemOut,
    ActivityItemOut,
    ApplicationDetailOut,
    ApplicationOut,
    AssemblyOut,
    AssistantAskRequest,
    AssistantAskResponse,
    ClusterCreate,
    ClusterOut,
    ClusterUpdate,
    CertIssueOut,
    CertificateOut,
    CertificateReportOut,
    ClusterUptimeOut,
    CollectionHealthOut,
    CollectionRunOut,
    CollectorOut,
    ConfigChangeOut,
    CredentialCreate,
    CredentialOut,
    CredentialTestRequest,
    CredentialTestResult,
    CredentialUpdate,
    DependencyOut,
    DeploymentImpactOut,
    FindingOut,
    FleetHealthOut,
    IncidentOut,
    IncidentResolveRequest,
    IncidentTrendOut,
    IncidentTrendPoint,
    LoginRequest,
    LoginResponse,
    MaintenanceWindowCreate,
    MaintenanceWindowOut,
    MetricsSeriesOut,
    MetricSamplePoint,
    NodeCreate,
    NodeDiagnoseRequest,
    NodeOut,
    NodeReachabilityOut,
    NodeUpdate,
    PoolDeepDiveOut,
    PoolOut,
    PracticeIssueOut,
    ReportOut,
    ServiceHealthOut,
    SimilarIncidentOut,
    SiteOut,
    SlowRequestOut,
    SlownessOut,
    TimelineEventOut,
    TopologyEdgeOut,
    TopologyNodeOut,
    SystemHealthOut,
    TopologyOut,
    UrlStatOut,
)
from app.collectors.orchestrator import orchestrator
from app.collectors.winrm_collector import collector
from app.core import brand, diagnostics, notify, winrm_hints, winrm_probe
from app.core.config import settings
from app.core.crypto import encrypt
from app.core.security import (
    LdapUnavailable, _ldap_bind, authenticate, bare_username, create_token, current_user,
    require_admin,
)
from app.db.models import (
    AppDependency,
    AppPool,
    Certificate,
    AssistantExchange,
    AuditLog,
    Cluster,
    CollectionRun,
    ConfigSnapshot,
    Credential,
    Finding,
    Incident,
    IncidentStatus,
    MaintenanceWindow,
    Node,
    NodeState,
    NodeStateEvent,
    Report,
    Site,
    SiteLogWindow,
    SlowRequest,
    UrlStat,
    WebApplication,
    TimelineEvent,
    TimelineKind,
)
from app.db.session import COLLECTOR_LOCK_KEY, SessionLocal, get_session
from app.llm.assistant import assistant_service
from app.llm.narrative import narrative_service
from app.llm import ai_providers
from app.llm import reports as report_generator
from app.storage import grafana as grafana_annotations
from app.storage.influx import influx

log = structlog.get_logger(__name__)
router = APIRouter()


async def _audit(session: AsyncSession, actor: str, action: str, target: str | None = None,
                 detail: dict | None = None, ip: str | None = None) -> None:
    session.add(AuditLog(actor=actor, action=action, target=target, detail=detail or {}, source_ip=ip))


# --------------------------------------------------------------------------- #
# Auth
# --------------------------------------------------------------------------- #
@router.post("/auth/login", response_model=LoginResponse, tags=["auth"])
async def login(body: LoginRequest, request: Request, response: Response,
                session: AsyncSession = Depends(get_session)):
    try:
        user = await asyncio.to_thread(authenticate, body.username, body.password)
    except LdapUnavailable as exc:
        log.warning("ldap_unavailable", username=body.username, error=str(exc))
        raise HTTPException(
            status.HTTP_503_SERVICE_UNAVAILABLE,
            f"Cannot reach Active Directory ({settings.ldap.server}), so nobody can sign in "
            "right now. Check the domain controller and the ldap section of the config.")
    if not user:
        await _audit(session, body.username, "login.failed", ip=request.client.host if request.client else None)
        await session.commit()
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Username or password is not correct.")

    token = create_token(user["username"], user["role"], user["display_name"])
    # Secure must track how this request actually arrived, not the
    # environment name: environment=="dev" was a proxy for "no TLS yet" that
    # breaks the moment a non-dev deployment (airgap/staging) runs without
    # TLS in front of it, which FIRST_DEPLOYMENT.md explicitly documents as
    # the shipped default until someone terminates it - a Secure cookie sent
    # over plain HTTP is silently dropped by the browser, so login succeeds
    # but every following request (including /auth/me) looks unauthenticated.
    # request.url.scheme reflects X-Forwarded-Proto once TLS is terminated in
    # front (uvicorn runs with --proxy-headers), so this is correct in both
    # states without needing a config flag for it.
    response.set_cookie(
        "farmsight_token", token, httponly=True, samesite="lax",
        secure=request.url.scheme == "https",
        max_age=settings.security.jwt_ttl_minutes * 60,
    )
    await _audit(session, user["username"], "login.success", detail={"source": user["source"]},
                 ip=request.client.host if request.client else None)
    await session.commit()
    return LoginResponse(access_token=token, username=user["username"],
                         display_name=user["display_name"], role=user["role"], source=user["source"])


@router.post("/auth/logout", tags=["auth"])
async def logout(response: Response):
    response.delete_cookie("farmsight_token")
    return {"signed_out": True}


@router.get("/auth/me", tags=["auth"])
async def me(user: dict = Depends(current_user)):
    return user


# --------------------------------------------------------------------------- #
# Credentials
# --------------------------------------------------------------------------- #
@router.get("/credentials", response_model=list[CredentialOut], tags=["setup"])
async def list_credentials(session: AsyncSession = Depends(get_session), _: dict = Depends(require_admin)):
    rows = (await session.execute(select(Credential).order_by(Credential.name))).scalars().all()
    return [CredentialOut(id=c.id, name=c.name, domain=c.domain, username=c.username,
                          created_at=c.created_at) for c in rows]


@router.post("/credentials", response_model=CredentialOut, status_code=201, tags=["setup"])
async def create_credential(body: CredentialCreate, session: AsyncSession = Depends(get_session),
                            user: dict = Depends(require_admin)):
    # credentials.name is UNIQUE, so without this check a repeated name comes
    # back as a bare 500 from the driver and the Setup page can only say
    # "something went wrong".
    await _reject_duplicate_credential_name(session, body.name)
    cred = Credential(name=body.name, domain=body.domain, username=body.username,
                      password_encrypted=encrypt(body.password))
    session.add(cred)
    await _audit(session, user["sub"], "credential.create", target=body.name)
    await session.commit()
    return CredentialOut(id=cred.id, name=cred.name, domain=cred.domain,
                         username=cred.username, created_at=cred.created_at)


@router.patch("/credentials/{credential_id}", response_model=CredentialOut, tags=["setup"])
async def update_credential(credential_id: UUID, body: CredentialUpdate,
                            session: AsyncSession = Depends(get_session),
                            user: dict = Depends(require_admin)):
    cred = await session.get(Credential, credential_id)
    if cred is None:
        raise HTTPException(404, "Credential not found.")

    if body.name is not None and body.name != cred.name:
        await _reject_duplicate_credential_name(session, body.name)

    for field in ("name", "domain", "username"):
        value = getattr(body, field)
        if value is not None:
            setattr(cred, field, value)
    # An omitted password keeps the stored one - the API never returns it, so
    # the UI has no way to send it back and must be able to edit the other
    # fields without it.
    if body.password:
        cred.password_encrypted = encrypt(body.password)

    await _audit(session, user["sub"], "credential.update", target=cred.name)
    await session.commit()
    return CredentialOut(id=cred.id, name=cred.name, domain=cred.domain,
                         username=cred.username, created_at=cred.created_at)


async def _reject_duplicate_credential_name(session: AsyncSession, name: str) -> None:
    """409 instead of a driver-level 500 on the UNIQUE index over name."""
    clash = (await session.execute(
        select(Credential.id).where(Credential.name == name)
    )).scalar_one_or_none()
    if clash is not None:
        raise HTTPException(409, f"A credential named '{name}' already exists.")


@router.post("/credentials/test", response_model=CredentialTestResult, tags=["setup"])
async def test_credential(body: CredentialTestRequest, session: AsyncSession = Depends(get_session),
                          _: dict = Depends(require_admin)):
    """Prove an account works BEFORE it is saved.

    Without this a mistyped password is accepted silently and only surfaces
    later as a node that will not collect - at which point the failure looks
    like a WinRM or firewall problem rather than a typo.

    Two levels of proof, and the response says which one ran, because they are
    not equivalent: naming a host performs a real WinRM collection, which
    proves the account can actually read IIS on that machine; without one this
    falls back to an LDAP bind, which proves only that the password is correct
    in Active Directory - the account may still lack local rights on the node.
    """
    from app.core.crypto import decrypt

    domain, username, password = body.domain, body.username, body.password
    if body.credential_id is not None:
        stored = await session.get(Credential, body.credential_id)
        if stored is None:
            raise HTTPException(404, "Credential not found.")
        domain = domain if domain is not None else stored.domain
        username = username or stored.username
        password = password or decrypt(stored.password_encrypted)

    if not username or not password:
        raise HTTPException(400, "A username and password are required to test a credential.")

    qualified = qualify_username(domain, username)

    # --- strongest available check: a real collection over WinRM ---------- #
    if body.hostname:
        result = await collector.collect({
            "hostname": body.hostname, "username": qualified, "password": password,
            "winrm_port": body.winrm_port, "winrm_use_ssl": body.winrm_use_ssl,
            "winrm_auth": body.winrm_auth, "winrm_encryption": body.winrm_encryption,
            "cluster_slug": "test",
            # Somebody is watching a spinner and nginx gives up at 120s.
            "_budget_seconds": settings.collection.test_budget_seconds,
        }, include_inventory=True, quick=True)
        collector.invalidate(body.hostname)
        if result.ok:
            sites = len(result.raw.get("sites") or [])
            pools = len(result.raw.get("pools") or [])
            return CredentialTestResult(
                valid=True, method="winrm",
                detail=f"Signed in to {body.hostname} and read {sites} site(s) and {pools} "
                       f"application pool(s) in {result.duration_ms} ms.",
            )
        return CredentialTestResult(
            valid=False, method="winrm",
            detail=f"The account could not collect from {body.hostname}.",
            error=result.error, hint_detail=winrm_hints.hint_for(result.error),
        )

    # --- weaker fallback: does Active Directory accept the password? ------ #
    ok, error = await asyncio.to_thread(_ldap_can_bind, username, password)
    if ok:
        return CredentialTestResult(
            valid=True, method="ldap",
            detail="Active Directory accepted this password. Note this does NOT prove the account "
                   "can read IIS on a node - give a hostname to test that.",
        )
    return CredentialTestResult(
        valid=False, method="ldap",
        detail="Active Directory rejected this account.", error=error,
    )


def _ldap_can_bind(username: str, password: str) -> tuple[bool, str | None]:
    """Simple-bind as the user. Blocking, so callers run it in a thread."""
    if not password:
        return False, "No password given."
    try:
        if _ldap_bind(bare_username(username), password) is None:
            return False, "The domain controller rejected these credentials."
        return True, None
    except LdapUnavailable as exc:
        return False, f"Could not reach the domain controller: {exc}"


@router.delete("/credentials/{credential_id}", status_code=204, tags=["setup"])
async def delete_credential(credential_id: UUID, session: AsyncSession = Depends(get_session),
                            user: dict = Depends(require_admin)):
    cred = await session.get(Credential, credential_id)
    if cred is None:
        raise HTTPException(404, "Credential not found.")

    # Node.credential_id is ON DELETE SET NULL, so removing a credential that
    # nodes still use does not fail - it quietly leaves them with no way to
    # authenticate, and they simply stop collecting with a
    # "node_missing_credential" line buried in the collector log. Refusing is
    # far kinder than that silence.
    users = (await session.execute(
        select(Node.hostname).where(Node.credential_id == cred.id).order_by(Node.hostname)
    )).scalars().all()
    if users:
        listed = ", ".join(users[:5]) + (f" and {len(users) - 5} more" if len(users) > 5 else "")
        raise HTTPException(
            409,
            f"'{cred.name}' is still used by {len(users)} node(s): {listed}. "
            f"Point them at another credential first - they would otherwise stop collecting.",
        )

    await session.delete(cred)
    await _audit(session, user["sub"], "credential.delete", target=cred.name)
    await session.commit()


# --------------------------------------------------------------------------- #
# Clusters & nodes
# --------------------------------------------------------------------------- #
@router.get("/clusters", response_model=list[ClusterOut], tags=["topology"])
async def list_clusters(session: AsyncSession = Depends(get_session), _: dict = Depends(current_user)):
    clusters = (await session.execute(select(Cluster).order_by(Cluster.name))).scalars().all()
    counts = dict((await session.execute(
        select(Node.cluster_id, func.count(Node.id)).group_by(Node.cluster_id)
    )).all())
    healthy = dict((await session.execute(
        select(Node.cluster_id, func.count(Node.id))
        .where(Node.state == NodeState.healthy).group_by(Node.cluster_id)
    )).all())
    return [
        ClusterOut(
            id=c.id, slug=c.slug, name=c.name, name_ar=c.name_ar,
            vip_hostname=c.vip_hostname, vip_url=c.vip_url, lb_type=c.lb_type,
            node_count=counts.get(c.id, 0), healthy_nodes=healthy.get(c.id, 0),
        ) for c in clusters
    ]


@router.post("/clusters", response_model=ClusterOut, status_code=201, tags=["topology"])
async def create_cluster(body: ClusterCreate, session: AsyncSession = Depends(get_session),
                         user: dict = Depends(require_admin)):
    existing = (await session.execute(select(Cluster).where(Cluster.slug == body.slug))).scalar_one_or_none()
    if existing:
        raise HTTPException(409, f"A cluster with the identifier '{body.slug}' already exists.")
    cluster = Cluster(**body.model_dump())
    session.add(cluster)
    await _audit(session, user["sub"], "cluster.create", target=body.slug)
    await session.commit()
    return ClusterOut(id=cluster.id, slug=cluster.slug, name=cluster.name, name_ar=cluster.name_ar,
                      vip_hostname=cluster.vip_hostname, vip_url=cluster.vip_url, lb_type=cluster.lb_type)


@router.patch("/clusters/{cluster_id}", response_model=ClusterOut, tags=["topology"])
async def update_cluster(cluster_id: UUID, body: ClusterUpdate,
                         session: AsyncSession = Depends(get_session),
                         user: dict = Depends(require_admin)):
    cluster = await session.get(Cluster, cluster_id)
    if cluster is None:
        raise HTTPException(404, "Cluster not found.")

    for field, value in body.model_dump(exclude_none=True).items():
        setattr(cluster, field, value)

    await _audit(session, user["sub"], "cluster.update", target=cluster.slug)
    await session.commit()
    count = (await session.execute(
        select(func.count(Node.id)).where(Node.cluster_id == cluster.id)
    )).scalar() or 0
    return ClusterOut(id=cluster.id, slug=cluster.slug, name=cluster.name, name_ar=cluster.name_ar,
                      vip_hostname=cluster.vip_hostname, vip_url=cluster.vip_url,
                      lb_type=cluster.lb_type, node_count=count)


@router.delete("/clusters/{cluster_id}", status_code=204, tags=["topology"])
async def delete_cluster(cluster_id: UUID, session: AsyncSession = Depends(get_session),
                         user: dict = Depends(require_admin)):
    """Delete a cluster. Its nodes survive, unassigned.

    Node.cluster_id is ON DELETE SET NULL, so the nodes are not removed with
    it - they simply stop being compared against peers until they are put in
    another cluster. That is the right behaviour: a mistyped cluster should be
    correctable without destroying the hosts inside it, which until now was
    impossible - there was no delete endpoint for clusters at all.
    """
    cluster = await session.get(Cluster, cluster_id)
    if cluster is None:
        raise HTTPException(404, "Cluster not found.")

    orphaned = (await session.execute(
        select(func.count(Node.id)).where(Node.cluster_id == cluster.id)
    )).scalar() or 0

    await session.delete(cluster)
    await _audit(session, user["sub"], "cluster.delete",
                 target=cluster.slug, detail={"nodes_left_unassigned": orphaned})
    await session.commit()


def _node_out(node: Node, *, cluster_slug: str | None = None,
              site_count: int = 0, pool_count: int = 0) -> NodeOut:
    """One place that turns a Node row into its API shape.

    Every field was previously listed by hand at each of the four call sites,
    which is how the connection settings came to be missing from some of them:
    adding a column meant remembering four edits and nothing failed when you
    forgot one.
    """
    return NodeOut(
        id=node.id, hostname=node.hostname, display_name=node.display_name,
        cluster_id=node.cluster_id, cluster_slug=cluster_slug,
        credential_id=node.credential_id, winrm_port=node.winrm_port,
        winrm_use_ssl=node.winrm_use_ssl, winrm_auth=node.winrm_auth,
        winrm_encryption=node.winrm_encryption or "auto", enabled=node.enabled,
        state=node.state.value, collection_mode=node.collection_mode.value,
        os_version=node.os_version, iis_version=node.iis_version, last_seen=node.last_seen,
        last_error=node.last_error, last_collection=node.last_collection,
        site_count=site_count, pool_count=pool_count,
    )


@router.get("/nodes", response_model=list[NodeOut], tags=["topology"])
async def list_nodes(cluster_id: UUID | None = None, cluster: str | None = None,
                     session: AsyncSession = Depends(get_session),
                     _: dict = Depends(current_user)):
    # `cluster` is the slug, and is what the app-wide scope selector sends;
    # cluster_id stays for callers that already hold one.
    if cluster and cluster_id is None:
        row = (await session.execute(
            select(Cluster).where(Cluster.slug == cluster)
        )).scalar_one_or_none()
        if row is None:
            raise HTTPException(404, f"'{cluster}' is not a known cluster.")
        cluster_id = row.id
    stmt = select(Node).order_by(Node.hostname)
    if cluster_id:
        stmt = stmt.where(Node.cluster_id == cluster_id)
    nodes = (await session.execute(stmt)).scalars().all()

    slugs = dict((await session.execute(select(Cluster.id, Cluster.slug))).all())
    site_counts = dict((await session.execute(
        select(Site.node_id, func.count(Site.id)).group_by(Site.node_id)
    )).all())
    pool_counts = dict((await session.execute(
        select(AppPool.node_id, func.count(AppPool.id)).group_by(AppPool.node_id)
    )).all())

    return [
        _node_out(n, cluster_slug=slugs.get(n.cluster_id),
                  site_count=site_counts.get(n.id, 0), pool_count=pool_counts.get(n.id, 0))
        for n in nodes
    ]


@router.post("/nodes", response_model=NodeOut, status_code=201, tags=["topology"])
async def create_node(body: NodeCreate, session: AsyncSession = Depends(get_session),
                      user: dict = Depends(require_admin)):
    # Compare on the normalised form, or "WEB1 " and "web1" both get added and
    # then write to the same metric series under two different node rows.
    wanted = _normalise_hostname(body.hostname)
    existing = (await session.execute(
        select(Node).where(func.lower(Node.hostname) == wanted)
    )).scalar_one_or_none()
    if existing:
        raise HTTPException(409, f"{body.hostname} is already being monitored.")
    payload = body.model_dump()
    # A hostname pasted out of a spreadsheet or an email arrives with
    # whitespace, occasionally a trailing dot, and in whatever case the sender
    # used. None of that is visible in the form, all of it breaks either
    # resolution or the uniqueness check, and the resulting failure looks like
    # the node is unreachable.
    payload["hostname"] = _normalise_hostname(payload["hostname"])
    node = Node(**payload)
    session.add(node)
    await _audit(session, user["sub"], "node.create", target=body.hostname)
    await session.commit()
    return _node_out(node)


@router.patch("/nodes/{node_id}", response_model=NodeOut, tags=["topology"])
async def update_node(node_id: UUID, body: NodeUpdate, session: AsyncSession = Depends(get_session),
                      user: dict = Depends(require_admin)):
    """Change a node in place, keeping its history.

    Before this existed, moving a node into a cluster or correcting its WinRM
    port meant deleting it and adding it again - which also destroyed its
    state-event trail (and with it the uptime figures), its stored inventory
    and its config-snapshot history. Editing is not a convenience here, it is
    the difference between keeping and discarding that record.
    """
    node = await session.get(Node, node_id)
    if node is None:
        raise HTTPException(404, "Node not found.")

    if body.credential_id is not None:
        if await session.get(Credential, body.credential_id) is None:
            raise HTTPException(404, "Credential not found.")
    if body.cluster_id is not None:
        if await session.get(Cluster, body.cluster_id) is None:
            raise HTTPException(404, "Cluster not found.")

    changes = body.model_dump(exclude_none=True, exclude={"clear_cluster"})
    for field, value in changes.items():
        setattr(node, field, value)
    if body.clear_cluster:
        node.cluster_id = None

    # Any transport setting change invalidates the cached WinRM session, which
    # is keyed by hostname and would otherwise keep using the old port, auth
    # or account until the process restarts.
    if {"winrm_port", "winrm_use_ssl", "winrm_auth", "winrm_encryption",
            "credential_id"} & set(changes):
        collector.invalidate(node.hostname)

    await _audit(session, user["sub"], "node.update", target=node.hostname,
                 detail={"fields": sorted(changes) + (["cluster_id"] if body.clear_cluster else [])})
    await session.commit()

    cluster = await session.get(Cluster, node.cluster_id) if node.cluster_id else None
    return _node_out(node, cluster_slug=cluster.slug if cluster else None)


@router.get("/nodes/{node_id}/activity", response_model=list[ActivityItemOut], tags=["topology"])
async def node_activity(node_id: UUID, limit: int = 8,
                        session: AsyncSession = Depends(get_session),
                        _: dict = Depends(current_user)):
    """What has actually happened on this node, newest first.

    Two real sources, merged: the state transitions already recorded for the
    uptime calculation, and the incidents raised against this host. Nothing is
    invented to fill the list - a node that has been quiet shows an empty feed,
    which is the correct answer for a node that has been quiet.
    """
    node = await session.get(Node, node_id)
    if node is None:
        raise HTTPException(404, "Node not found.")

    cap = min(max(int(limit), 1), 50)
    events = (await session.execute(
        select(NodeStateEvent).where(NodeStateEvent.node_id == node.id)
        .order_by(NodeStateEvent.occurred_at.desc()).limit(cap)
    )).scalars().all()

    # affected_entities is a JSON column, and matching inside it in SQL means
    # a dialect-specific cast that quietly matches nothing if it is ever wrong.
    # A short recent window filtered in Python is both correct and cheap here.
    recent = (await session.execute(
        select(Incident).order_by(Incident.opened_at.desc()).limit(60)
    )).scalars().all()
    incidents = [
        i for i in recent
        if any(str(e.get("name")) == node.hostname for e in (i.affected_entities or [])
               if isinstance(e, dict))
    ][:cap]

    items = [
        ActivityItemOut(
            kind="state", at=e.occurred_at, tone=_state_tone(e.state.value),
            text_en=f"Node reported {e.state.value}",
            text_ar=None,
        ) for e in events
    ]
    items += [
        ActivityItemOut(
            kind="incident", at=i.opened_at,
            tone="crit" if i.severity.value == "critical" else
                 "warn" if i.severity.value == "warning" else "info",
            text_en=i.title_en, text_ar=i.title_ar,
        ) for i in incidents
    ]
    items.sort(key=lambda a: a.at, reverse=True)
    return items[:cap]


def _state_tone(state: str) -> str:
    return {"healthy": "ok", "degraded": "warn", "critical": "crit",
            "unreachable": "crit"}.get(state, "unknown")


@router.delete("/nodes/{node_id}", status_code=204, tags=["topology"])
async def delete_node(node_id: UUID, session: AsyncSession = Depends(get_session),
                      user: dict = Depends(require_admin)):
    node = await session.get(Node, node_id)
    if node is None:
        raise HTTPException(404, "Node not found.")
    collector.invalidate(node.hostname)
    await session.delete(node)
    await _audit(session, user["sub"], "node.delete", target=node.hostname)
    await session.commit()


def qualify_username(domain: str | None, username: str) -> str:
    """Build the logon name WinRM expects, without double-qualifying it.

    Operators routinely type the domain into the username field as well as the
    domain field - `EXAMPLE\\jsmith` with domain `EXAMPLE` - because that is how
    they type it everywhere else. Blindly prefixing produced `EXAMPLE\\EXAMPLE\\jsmith`,
    which fails authentication and reports a rejected credential, sending
    somebody to reset a password that was never wrong.

    A username that already carries its domain, in either the DOMAIN\\user or
    the user@domain form, is left exactly as it is.
    """
    name = (username or "").strip()
    realm = (domain or "").strip().rstrip("\\")
    if not realm or "\\" in name or "@" in name:
        return name
    return f"{realm}\\{name}"


def _normalise_hostname(value: str) -> str:
    """Make a pasted hostname mean what the person meant.

    Lower-cased because DNS is case-insensitive but a UNIQUE index is not, so
    WEB1 and web1 would otherwise become two nodes writing to the same metric
    series. Stripped of surrounding whitespace and of the trailing dot that a
    fully-qualified name may legitimately carry but WinRM will not accept.
    """
    cleaned = (value or "").strip().strip("\u200b").rstrip(".")
    return cleaned.lower()


@router.post("/nodes/test", tags=["topology"])
async def test_connection(body: NodeCreate, session: AsyncSession = Depends(get_session),
                          _: dict = Depends(require_admin)):
    """Verify WinRM reachability before saving a node, so setup failures are
    caught at the point of entry rather than on the next collection cycle.

    If the settings in the form do not connect, the probe tries the other
    port/auth/encryption combinations and, when one works, the test is re-run
    with it and returned as `adjusted` - the form takes those and saves them.
    "WinRM is enabled" is then enough; nobody has to know which of NTLM,
    Kerberos, HTTP, HTTPS or message encryption this node happens to want.
    """
    from app.core.crypto import decrypt
    started = time.monotonic()
    # Everything below must answer before the reverse proxy gives up.
    deadline = settings.collection.gateway_timeout_seconds - 10
    cred = await session.get(Credential, body.credential_id)
    if cred is None:
        raise HTTPException(404, "Credential not found.")

    spec = {
        "hostname": _normalise_hostname(body.hostname),
        "username": qualify_username(cred.domain, cred.username),
        "password": decrypt(cred.password_encrypted),
        "winrm_port": body.winrm_port,
        "winrm_use_ssl": body.winrm_use_ssl,
        "winrm_auth": body.winrm_auth,
        "winrm_encryption": body.winrm_encryption,
        "cluster_slug": "test",
        # A connection test does not need a complete inventory, and on a node
        # with a hundred pools a complete one cannot finish before the proxy
        # times out. Read what fits, say what was missed.
        "_budget_seconds": settings.collection.test_budget_seconds,
    }
    # quick=True: prove reachability, authentication and IIS visibility, and
    # leave the twelve hundred performance counters to the collection cycle.
    # Adding a node must not depend on the slowest thing the script can do.
    result = await collector.collect(spec, include_inventory=True, quick=True)
    collector.invalidate(body.hostname)

    if not result.ok:
        detail = winrm_hints.hint_for(result.error)
        payload = {
            "reachable": False,
            "error": result.error,
            # Kept as a plain sentence for anything reading the old shape;
            # `hint_detail` is what the UI renders (cause, fix, exact commands,
            # and the fleet-wide options for enabling WinRM without signing in
            # to every node).
            "hint": f"{detail['cause']} {detail['fix']}",
            "hint_detail": detail,
        }
        # A failed test used to end here, handing the operator a ranked list of
        # four possible causes and leaving them to work out which one applied.
        # On a hardened estate that is a morning of trial and error, so the
        # probe runs now, unasked: it costs seconds on a path that has already
        # failed, and it replaces the list of possibilities with the answer.
        if _worth_probing(result.error):
            try:
                left = deadline - (time.monotonic() - started)
                payload["diagnosis"] = await winrm_probe.diagnose(
                    hostname=spec["hostname"], username=spec["username"], password=spec["password"],
                    winrm_port=spec["winrm_port"], winrm_use_ssl=spec["winrm_use_ssl"],
                    winrm_auth=spec["winrm_auth"],
                    winrm_encryption=spec["winrm_encryption"],
                    payload_text=collector.script_text,
                    # Leave room to re-run the test with whatever it finds.
                    deadline_seconds=max(10, min(settings.collection.test_budget_seconds, left - 30)),
                )
            except Exception as exc:  # noqa: BLE001 - diagnosis must never mask the original failure
                log.warning("winrm_probe_failed", host=spec["hostname"], error=str(exc))
                payload["diagnosis_error"] = str(exc)
            rec = ((payload.get("diagnosis") or {}).get("verdict") or {}).get("recommend")
            left = deadline - (time.monotonic() - started)
            if rec and left > 15:
                adjusted = {"winrm_port": rec["winrm_port"], "winrm_use_ssl": rec["winrm_use_ssl"],
                            "winrm_auth": rec["winrm_auth"], "winrm_encryption": rec["encryption"]}
                retry = await collector.collect(
                    {**spec, **adjusted,
                     "_budget_seconds": int(min(settings.collection.test_budget_seconds, left - 5))},
                    include_inventory=True, quick=True)
                collector.invalidate(spec["hostname"])
                if retry.ok:
                    log.info("winrm_settings_autodetected", host=spec["hostname"], **adjusted)
                    out = _test_ok(retry)
                    out["adjusted"] = adjusted
                    out["original_error"] = result.error
                    return out
        return payload
    return _test_ok(result)


def _test_ok(result: Any) -> dict[str, Any]:
    # A test that read half the inventory because the node is large must not
    # look like one that read all of it - otherwise the node is added on a
    # false impression and the gap surfaces days later as missing data.
    skipped = result.raw.get("skipped") or []
    truncated = result.raw.get("truncated") or {}
    return {
        "reachable": True,
        "duration_ms": result.duration_ms,
        "iis_version": (result.raw.get("system") or {}).get("iis_version"),
        "os": (result.raw.get("system") or {}).get("os_caption"),
        "sites": len(result.raw.get("sites") or []),
        "pools": len(result.raw.get("pools") or []),
        "collection_errors": result.raw.get("errors") or [],
        "partial": bool(skipped or truncated),
        "skipped": skipped,
        "truncated": truncated,
        "budget_seconds": settings.collection.test_budget_seconds,
    }


# Error signatures that a transport probe can say something useful about. A
# script that ran and threw, or a node that timed out mid-collection, has
# already proved the transport works - probing it again would spend twenty
# seconds confirming what the error said.
# "s budget" / "still running", not "exceeded": requests' own refusal text
# says "Max retries exceeded", which used to skip the probe for exactly the
# wrong-port case it fixes.
_PROBE_SKIP = ("remote script error", "returned no output", "s budget", "still running")


def _worth_probing(error: str | None) -> bool:
    if not error:
        return False
    text = error.lower()
    return not any(marker in text for marker in _PROBE_SKIP)


@router.get("/nodes/auth-methods", tags=["topology"])
async def list_auth_methods(_: dict = Depends(current_user)):
    """What this monitor can authenticate with, so the form cannot offer a
    method whose only possible outcome is a library error."""
    return {"methods": winrm_probe.auth_methods()}


@router.post("/nodes/diagnose", tags=["topology"])
async def diagnose_connection(body: NodeDiagnoseRequest,
                              session: AsyncSession = Depends(get_session),
                              _: dict = Depends(require_admin)):
    """Ask the node why WinRM will not connect, instead of guessing.

    Read-only against the target: the only command it ever runs there is
    `$env:COMPUTERNAME`. Safe to point at production, which is the only place
    the interesting failures happen.
    """
    from app.core.crypto import decrypt

    hostname = body.hostname
    credential_id = body.credential_id
    port, use_ssl, auth = body.winrm_port, body.winrm_use_ssl, body.winrm_auth
    encryption = body.winrm_encryption

    # A saved node knows its own settings; an unsaved one is described by the
    # form the operator is still filling in.
    if body.node_id is not None:
        node = await session.get(Node, body.node_id)
        if node is None:
            raise HTTPException(404, "Node not found.")
        hostname = node.hostname
        credential_id = credential_id or node.credential_id
        port, use_ssl, auth = node.winrm_port, node.winrm_use_ssl, node.winrm_auth
        encryption = node.winrm_encryption or "auto"

    if not hostname:
        raise HTTPException(400, "A hostname or a node id is required.")
    if credential_id is None:
        raise HTTPException(400, "A credential is required to test authentication.")

    cred = await session.get(Credential, credential_id)
    if cred is None:
        raise HTTPException(404, "Credential not found.")

    report = await winrm_probe.diagnose(
        hostname=hostname,
        username=qualify_username(cred.domain, cred.username),
        password=decrypt(cred.password_encrypted),
        winrm_port=port, winrm_use_ssl=use_ssl, winrm_auth=auth, winrm_encryption=encryption,
        payload_text=collector.script_text if body.test_payload else "",
        deadline_seconds=settings.collection.test_budget_seconds,
    )
    collector.invalidate(hostname)
    return report


@router.get("/nodes/{node_id}/detail", tags=["topology"])
async def node_detail(node_id: UUID, session: AsyncSession = Depends(get_session),
                      _: dict = Depends(current_user)):
    node = await session.get(Node, node_id)
    if node is None:
        raise HTTPException(404, "Node not found.")

    pools = (await session.execute(select(AppPool).where(AppPool.node_id == node.id))).scalars().all()
    sites = (await session.execute(select(Site).where(Site.node_id == node.id))).scalars().all()
    blast = await topology.blast_radius(session, node.hostname)

    return {
        "node": _node_out(node, site_count=len(sites), pool_count=len(pools)),
        "pools": [PoolOut(name=p.name, state=p.state, runtime_version=p.runtime_version,
                          pipeline_mode=p.pipeline_mode, identity_type=p.identity_type,
                          worker_pids=p.worker_pids, config_snapshot=p.config_snapshot) for p in pools],
        "sites": [SiteOut(name=s.name, state=s.state, physical_path=s.physical_path,
                          bindings=s.bindings, cert_subject=s.cert_subject,
                          cert_expiry=s.cert_expiry) for s in sites],
        "blast_radius": blast,
        # A node that is failing collection should explain itself where the
        # operator is already looking, rather than making them correlate a
        # transport error against documentation. Only present when there's
        # something wrong to explain.
        "hint_detail": winrm_hints.hint_for(node.last_error) if node.last_error else None,
    }


# --------------------------------------------------------------------------- #
# Incidents
# --------------------------------------------------------------------------- #
@router.get("/incidents", response_model=list[IncidentOut], tags=["incidents"])
async def list_incidents(status_filter: str = "open", limit: int = 100,
                         cluster: str | None = None,
                         session: AsyncSession = Depends(get_session), _: dict = Depends(current_user)):
    stmt = select(Incident).order_by(Incident.opened_at.desc())
    if status_filter != "all":
        try:
            stmt = stmt.where(Incident.status == IncidentStatus(status_filter))
        except ValueError:
            raise HTTPException(400, f"Unknown status '{status_filter}'.")
    # The limit is applied AFTER scoping, not before: taking the newest 100
    # across the estate and then filtering would return three incidents for a
    # quiet farm while a noisy one filled the page.
    stmt = stmt.limit(limit if not cluster else max(limit, 1000))

    incidents = [i for i in (await session.execute(stmt)).scalars().all()
                 if _in_cluster(i.correlation_key, cluster)][:limit]
    ids = [i.id for i in incidents]
    findings_by_incident: dict[Any, list[Finding]] = {}
    if ids:
        rows = (await session.execute(select(Finding).where(Finding.incident_id.in_(ids)))).scalars().all()
        for f in rows:
            findings_by_incident.setdefault(f.incident_id, []).append(f)

    return [
        IncidentOut(
            id=i.id, correlation_key=i.correlation_key, severity=i.severity.value,
            status=i.status.value, title_en=i.title_en, title_ar=i.title_ar,
            narrative_en=i.narrative_en, narrative_ar=i.narrative_ar,
            recommendations=i.recommendations, affected_entities=i.affected_entities,
            predicted_breach_at=i.predicted_breach_at, confidence=i.confidence,
            opened_at=i.opened_at, resolved_at=i.resolved_at,
            findings=[
                FindingOut(
                    id=f.id, rule_id=f.rule_id, detector=f.detector, severity=f.severity.value,
                    entity_type=f.entity_type, entity_name=f.entity_name, title_en=f.title_en,
                    title_ar=f.title_ar, evidence=f.evidence, metric_value=f.metric_value,
                    threshold_value=f.threshold_value, detected_at=f.detected_at,
                ) for f in findings_by_incident.get(i.id, [])
            ],
        ) for i in incidents
    ]


@router.post("/incidents/{incident_id}/acknowledge", tags=["incidents"])
async def acknowledge(incident_id: UUID, session: AsyncSession = Depends(get_session),
                      user: dict = Depends(current_user)):
    inc = await session.get(Incident, incident_id)
    if inc is None:
        raise HTTPException(404, "Incident not found.")
    inc.status = IncidentStatus.acknowledged
    inc.acknowledged_by = user["sub"]
    await _audit(session, user["sub"], "incident.acknowledge", target=inc.correlation_key)
    await session.commit()
    return {"acknowledged": True, "by": user["sub"]}


@router.post("/incidents/{incident_id}/resolve", tags=["incidents"])
async def resolve(incident_id: UUID, body: IncidentResolveRequest = IncidentResolveRequest(),
                  session: AsyncSession = Depends(get_session), user: dict = Depends(current_user)):
    inc = await session.get(Incident, incident_id)
    if inc is None:
        raise HTTPException(404, "Incident not found.")
    inc.status = IncidentStatus.resolved
    inc.resolved_at = datetime.now(timezone.utc)
    inc.resolved_by = user["sub"]
    if body.resolution_notes:
        inc.resolution_notes = body.resolution_notes[:4000]
    if body.resolution_notes_ar:
        inc.resolution_notes_ar = body.resolution_notes_ar[:4000]
    await _audit(session, user["sub"], "incident.resolve", target=inc.correlation_key)
    await session.commit()

    # The resolution notes are already on the incident row, which is what the
    # similarity search reads. There is nothing further to index: the memory
    # and the record are now the same object.

    await grafana_annotations.annotate(
        text=f"Resolved: {inc.title_en}",
        tags=["farmsight", "incident-resolve", inc.severity.value],
        time_ms=int(inc.resolved_at.timestamp() * 1000),
    )
    return {"resolved": True}


@router.get("/incidents/{incident_id}/similar", response_model=list[SimilarIncidentOut], tags=["incidents"])
async def similar_incidents(incident_id: UUID, session: AsyncSession = Depends(get_session),
                            _: dict = Depends(current_user)):
    """Past incidents that resemble this one, and how they were fixed.

    Matched on the rules that fired and the things they fired about, rather
    than on how the titles read. "The same problem again" means the same rules
    on the same kind of entity - which are recorded fields, so they can be
    compared exactly and the score can be explained.
    """
    inc = await session.get(Incident, incident_id)
    if inc is None:
        raise HTTPException(404, "Incident not found.")

    matches = await memory.similar(session, inc, limit=5)
    return [
        SimilarIncidentOut(
            score=round(m.score, 3), correlation_key=m.correlation_key, title=m.title,
            severity=m.severity, rules=m.rules, opened_at=m.opened_at,
            resolution_notes=m.resolution_notes, outcome=m.outcome,
        )
        for m in matches
    ]


# --------------------------------------------------------------------------- #
# Overview & metrics
# --------------------------------------------------------------------------- #
# --------------------------------------------------------------------------- #
# Cluster scope
#
# Every page in this product is read by somebody who owns one farm, not the
# estate. Without a scope the only screen that knew clusters existed was the
# Clusters page: incidents, certificates, applications and the health rings all
# averaged the DMZ together with payroll and reported a number that was true of
# neither. These helpers are what let one query parameter mean the same thing
# on every endpoint.
# --------------------------------------------------------------------------- #
async def _scoped_nodes(session: AsyncSession, cluster: str | None) -> tuple[list[Node], Cluster | None]:
    """The nodes in scope, and the cluster they belong to.

    An unknown slug is a 404 rather than an empty list: silently showing the
    whole estate when a filter was asked for is how somebody reads the wrong
    farm's numbers and acts on them.
    """
    if not cluster:
        return (await session.execute(select(Node).order_by(Node.hostname))).scalars().all(), None
    row = (await session.execute(
        select(Cluster).where(Cluster.slug == cluster)
    )).scalar_one_or_none()
    if row is None:
        raise HTTPException(404, f"'{cluster}' is not a known cluster.")
    nodes = (await session.execute(
        select(Node).where(Node.cluster_id == row.id).order_by(Node.hostname)
    )).scalars().all()
    return nodes, row


def _in_cluster(key: str, cluster: str | None) -> bool:
    """Whether a correlation key belongs to a cluster.

    Matched on the key rather than on Incident.cluster_id because the column
    has never been populated - correlation keys are `iis:{cluster}:...` and
    always have been, so this works for every row already in the database as
    well as for new ones.
    """
    if not cluster:
        return True
    return str(key or "").startswith(f"iis:{cluster}:")


@router.get("/overview", tags=["dashboard"])
async def overview(cluster: str | None = None,
                   session: AsyncSession = Depends(get_session),
                   _: dict = Depends(current_user)):
    nodes, _scope = await _scoped_nodes(session, cluster)
    clusters = (await session.execute(select(Cluster).order_by(Cluster.name))).scalars().all()
    open_incidents = [
        i for i in (await session.execute(
            select(Incident).where(Incident.status.in_(
                [IncidentStatus.open, IncidentStatus.acknowledged]))
            .order_by(Incident.opened_at.desc()).limit(200)
        )).scalars().all()
        if _in_cluster(i.correlation_key, cluster)
    ][:50]

    by_state: dict[str, int] = {}
    for n in nodes:
        by_state[n.state.value] = by_state.get(n.state.value, 0) + 1

    # Per-cluster breakdown, ALWAYS across the whole estate even when a scope
    # is set. This is the strip somebody uses to decide which farm to look at,
    # so filtering it to the farm they are already looking at would remove the
    # only thing it is for.
    all_nodes = (await session.execute(select(Node))).scalars().all()
    all_open = (await session.execute(
        select(Incident.correlation_key).where(Incident.status.in_(
            [IncidentStatus.open, IncidentStatus.acknowledged]))
    )).scalars().all()
    per_cluster = []
    for c in clusters:
        members = [n for n in all_nodes if n.cluster_id == c.id]
        per_cluster.append({
            "slug": c.slug,
            "name": c.name,
            "nodes": len(members),
            "healthy": sum(1 for n in members if n.state == NodeState.healthy),
            "open_incidents": sum(1 for k in all_open if _in_cluster(k, c.slug)),
        })
    unassigned = [n for n in all_nodes if n.cluster_id is None]
    if unassigned:
        per_cluster.append({
            "slug": None, "name": "unassigned", "nodes": len(unassigned),
            "healthy": sum(1 for n in unassigned if n.state == NodeState.healthy),
            "open_incidents": 0,
        })

    predicted = [
        {
            "id": str(i.id), "title_en": i.title_en, "title_ar": i.title_ar,
            "severity": i.severity.value, "predicted_breach_at": i.predicted_breach_at,
            "confidence": i.confidence,
        }
        for i in open_incidents if i.predicted_breach_at
    ]

    return {
        "clusters": len(clusters),
        "nodes": len(nodes),
        "nodes_by_state": by_state,
        "open_incidents": len(open_incidents),
        "critical_incidents": sum(1 for i in open_incidents if i.severity.value == "critical"),
        "predicted_issues": sorted(predicted, key=lambda p: p["predicted_breach_at"] or datetime.max),
        "scope": cluster,
        "by_cluster": per_cluster,
    }


@router.get("/overview/health", response_model=FleetHealthOut, tags=["dashboard"])
async def fleet_health(days: int = 30, minutes: int = 60, node: str | None = None,
                       cluster: str | None = None,
                       session: AsyncSession = Depends(get_session),
                       _: dict = Depends(current_user)):
    """The four numbers behind the health rings on Overview.

    Every one of them is measured, not modelled. Availability comes from the
    same NodeStateEvent transitions the cluster uptime figure is built from;
    CPU, memory and disk are averaged across the fleet from what the collector
    already writes to InfluxDB every cycle (`cpu`, `iis_system`, `iis_disk`).

    A metric comes back as null - not zero - when there is nothing to average:
    InfluxDB disabled, unreachable, or simply no samples yet. A ring drawn at
    0% would say "the disks are empty", which is a very different claim from
    "no disk reading has arrived", and on a monitoring tool that distinction
    is the whole point.
    """
    nodes, _scope = await _scoped_nodes(session, cluster)
    if node:
        nodes = [n for n in nodes if n.hostname == node]
        if not nodes:
            raise HTTPException(404, f"'{node}' is not a registered node.")
    availability = await _availability_percent(session, nodes, days)

    cpu = memory = disk = None
    if nodes and settings.influx.enabled:
        window = max(int(minutes), 1)
        # The hostname is taken from the row just matched, never from the query
        # string, so nothing the caller typed reaches Influx's SQL text.
        scope = f" AND host = '{nodes[0].hostname}'" if node else ""
        cpu = await _fleet_average(
            f'SELECT host, "processor_time" AS value FROM "cpu" '
            f"WHERE time > now() - interval '{window} minutes'{scope}"
        )
        memory = await _fleet_memory_percent(window, scope)
        disk = await _fleet_disk_percent(window, scope)

    return FleetHealthOut(
        availability_percent=availability, availability_days=days,
        cpu_percent=cpu, memory_percent=memory, disk_percent=disk,
        window_minutes=minutes,
        metrics_available=settings.influx.enabled,
        nodes=len(nodes),
    )


async def _availability_percent(session: AsyncSession, nodes: list[Node], days: int) -> float | None:
    """Share of the window every node spent healthy, fleet-wide."""
    if not nodes:
        return None
    window_end = datetime.now(timezone.utc)
    window_start = window_end - timedelta(days=days)
    healthy_seconds = 0.0
    total_seconds = 0.0
    for n in nodes:
        events = (await session.execute(
            select(NodeStateEvent)
            .where(NodeStateEvent.node_id == n.id, NodeStateEvent.occurred_at <= window_end)
            .order_by(NodeStateEvent.occurred_at)
        )).scalars().all()
        # A node that has never reported has no availability, as opposed to an
        # availability of zero. Counting it as 100% downtime would invent an
        # outage that was never observed - and on a freshly added node it would
        # drag the whole fleet's figure to nothing within a minute of setup.
        if not events and n.last_seen is None:
            continue
        prior = [e for e in events if e.occurred_at <= window_start]
        state = prior[-1].state if prior else n.state
        cursor = window_start
        for e in events:
            if e.occurred_at <= window_start:
                continue
            if state == NodeState.healthy:
                healthy_seconds += max((min(e.occurred_at, window_end) - cursor).total_seconds(), 0.0)
            cursor = e.occurred_at
            state = e.state
        if state == NodeState.healthy:
            healthy_seconds += max((window_end - cursor).total_seconds(), 0.0)
        total_seconds += (window_end - window_start).total_seconds()
    return round((healthy_seconds / total_seconds) * 100, 1) if total_seconds > 0 else None


async def _fleet_average(sql: str) -> float | None:
    """Mean of a single numeric column over the window. None when empty."""
    rows = await influx.query(sql)
    values = [float(r["value"]) for r in rows if r.get("value") is not None]
    return round(sum(values) / len(values), 1) if values else None


async def _fleet_memory_percent(minutes: int, scope: str = "") -> float | None:
    """Memory in USE as a percentage. The collector reports total and free, so
    the figure the rings want has to be derived rather than read."""
    rows = await influx.query(
        f'SELECT host, total_memory_mb, free_memory_mb FROM "iis_system" '
        f"WHERE time > now() - interval '{minutes} minutes'{scope}"
    )
    used = [
        (1 - float(r["free_memory_mb"]) / float(r["total_memory_mb"])) * 100
        for r in rows
        if r.get("total_memory_mb") and r.get("free_memory_mb") is not None
        and float(r["total_memory_mb"]) > 0
    ]
    return round(sum(used) / len(used), 1) if used else None


async def _fleet_disk_percent(minutes: int, scope: str = "") -> float | None:
    """Disk in use, averaged over every fixed drive on every node."""
    rows = await influx.query(
        f'SELECT host, drive, percent_free FROM "iis_disk" '
        f"WHERE time > now() - interval '{minutes} minutes'{scope}"
    )
    used = [100 - float(r["percent_free"]) for r in rows if r.get("percent_free") is not None]
    return round(sum(used) / len(used), 1) if used else None


@router.get("/timeline", response_model=list[TimelineEventOut], tags=["timeline"])
async def read_timeline(node: str | None = None, hours: int = 24, kinds: str | None = None,
                        limit: int = 200, session: AsyncSession = Depends(get_session),
                        _: dict = Depends(current_user)):
    """What happened, newest first.

    One stream rather than five screens: Windows events, state transitions,
    configuration changes, pool recycles and incidents all land here, so
    "what changed before 14:22" is a single query instead of a manual join
    across the event log, the config history and the incident list.
    """
    node_row = None
    if node:
        node_row = (await session.execute(
            select(Node).where(Node.hostname == node)
        )).scalar_one_or_none()
        if node_row is None:
            raise HTTPException(404, f"'{node}' is not a registered node.")

    wanted: list[TimelineKind] = []
    for token in (kinds or "").split(","):
        token = token.strip()
        if not token:
            continue
        try:
            wanted.append(TimelineKind(token))
        except ValueError:
            raise HTTPException(400, f"Unknown timeline kind '{token}'.")

    since = datetime.now(timezone.utc) - timedelta(hours=min(max(int(hours), 1), 24 * 30))
    rows = await timeline.window(
        session, node_id=node_row.id if node_row else None,
        since=since, kinds=wanted or None, limit=limit,
    )
    return await _timeline_out(session, rows)


async def _timeline_out(session: AsyncSession, rows: list[TimelineEvent]) -> list[TimelineEventOut]:
    """Attach hostnames in one query rather than one per row."""
    ids = {r.node_id for r in rows if r.node_id}
    hosts = dict((await session.execute(
        select(Node.id, Node.hostname).where(Node.id.in_(ids))
    )).all()) if ids else {}
    return [
        TimelineEventOut(
            id=r.id, node_id=r.node_id, hostname=hosts.get(r.node_id),
            occurred_at=r.occurred_at, kind=r.kind.value, severity=r.severity,
            source=r.source, title_en=r.title_en, title_ar=r.title_ar,
            detail=r.detail, evidence=r.evidence or {}, entity_name=r.entity_name,
        ) for r in rows
    ]


@router.get("/incidents/{incident_id}/timeline", response_model=list[TimelineEventOut],
            tags=["incidents"])
async def incident_timeline(incident_id: UUID, before_minutes: int = 60,
                            after_minutes: int = 30,
                            session: AsyncSession = Depends(get_session),
                            _: dict = Depends(current_user)):
    """Change correlation: what happened around this incident.

    The window leans backwards on purpose. The useful question is almost never
    "what happened after the alert" - it is "what changed in the hour before
    it", because that is where the cause usually is.
    """
    incident = await session.get(Incident, incident_id)
    if incident is None:
        raise HTTPException(404, "Incident not found.")

    hosts = [e.get("name") for e in (incident.affected_entities or [])
             if e.get("type") == "node" and e.get("name")]
    node_id = (await session.execute(
        select(Node.id).where(Node.hostname.in_(hosts))
    )).scalars().first() if hosts else None

    opened = incident.opened_at
    if opened.tzinfo is None:
        opened = opened.replace(tzinfo=timezone.utc)

    rows = await timeline.window(
        session, node_id=node_id,
        since=opened - timedelta(minutes=min(max(before_minutes, 1), 1440)),
        until=(incident.resolved_at or datetime.now(timezone.utc))
              + timedelta(minutes=min(max(after_minutes, 0), 1440)),
        limit=200,
    )
    return await _timeline_out(session, rows)


@router.get("/nodes/{node_id}/drift", response_model=list[ConfigChangeOut], tags=["topology"])
async def node_drift(node_id: UUID, limit: int = 20,
                     session: AsyncSession = Depends(get_session),
                     _: dict = Depends(current_user)):
    """Configuration drift: each applicationHost.config revision, diffed
    against the one before it.

    Computed on read rather than stored. The bodies are already kept, diffing
    two of them is milliseconds, and doing it here means improving the differ
    improves every historical comparison instead of only the ones captured
    after the change.
    """
    node = await session.get(Node, node_id)
    if node is None:
        raise HTTPException(404, "Node not found.")

    snapshots = (await session.execute(
        select(ConfigSnapshot).where(ConfigSnapshot.node_id == node_id)
        .order_by(ConfigSnapshot.captured_at.desc())
        .limit(min(max(int(limit), 2), 100) + 1)
    )).scalars().all()

    out: list[ConfigChangeOut] = []
    for newer, older in zip(snapshots, snapshots[1:]):
        report = drift.compare(older.body or "", newer.body or "")
        out.append(ConfigChangeOut(
            captured_at=newer.captured_at, sha256=newer.sha256,
            previous_sha256=older.sha256, severity=report.severity,
            summary=report.summary(), parse_error=report.parse_error,
            changes=[c.as_dict() for c in report.changes],
        ))

    # The oldest snapshot has nothing before it - it is the baseline, and
    # saying so is more useful than omitting it.
    if snapshots:
        baseline = snapshots[-1]
        out.append(ConfigChangeOut(
            captured_at=baseline.captured_at, sha256=baseline.sha256,
            severity="info", summary="Baseline captured", changes=[],
        ))
    return out


@router.get("/certificates", response_model=CertificateReportOut, tags=["topology"])
async def certificates(node: str | None = None, cluster: str | None = None,
                       session: AsyncSession = Depends(get_session),
                       _: dict = Depends(current_user)):
    """Certificate intelligence across the fleet.

    Expiry is the least of it. What actually takes sites down is a certificate
    that is perfectly valid and wrong: issued for another hostname, missing its
    intermediate so only some clients fail, self-signed on a rebuilt server, or
    quietly shared by six sites so one renewal breaks all of them.
    """
    nodes, _scope = await _scoped_nodes(session, cluster)
    if node:
        nodes = [n for n in nodes if n.hostname == node]
        if not nodes:
            raise HTTPException(404, f"'{node}' is not a registered node.")

    out: list[CertificateOut] = []
    for n in nodes:
        rows = (await session.execute(
            select(Certificate).where(Certificate.node_id == n.id)
        )).scalars().all()
        sites = (await session.execute(
            select(Site).where(Site.node_id == n.id)
        )).scalars().all()
        # Deliberately NOT `if not rows: continue`. A node whose bindings all
        # reference certificates that are missing from its store has no
        # certificate rows and the most urgent finding on this page, and
        # skipping it was how that finding stayed invisible.
        if not rows and not any(
            b.get("cert_hash") for s_ in sites for b in (s_.bindings or [])
        ):
            continue

        raw_certs = [{
            "thumbprint": c.thumbprint, "subject": c.subject, "issuer": c.issuer,
            "not_after": c.not_after.isoformat() if c.not_after else None,
            "days_left": (c.not_after - datetime.now(timezone.utc)).days if c.not_after else None,
            "self_signed": c.self_signed, "signature": c.signature, "key_size": c.key_size,
            "chain_ok": c.chain_ok, "has_private_key": c.has_private_key,
            "dns_names": c.dns_names or [], "chain_status": c.chain_status or [],
        } for c in rows]
        raw_sites = [{"name": s.name, "bindings": s.bindings or []} for s in sites]

        for entry in certs.inventory(raw_certs, raw_sites):
            out.append(CertificateOut(
                node_id=n.id, hostname=n.hostname,
                installed=bool(entry.get("installed", True)),
                thumbprint=str(entry["thumbprint"]), subject=entry["subject"],
                common_name=entry["common_name"], issuer=entry["issuer"],
                not_after=_parse_iso(entry["not_after"]), days_left=entry["days_left"],
                dns_names=entry["dns_names"], self_signed=entry["self_signed"],
                signature=entry["signature"], key_size=entry["key_size"],
                chain_ok=entry["chain_ok"], sites=entry["sites"],
                issues=[CertIssueOut(**i) for i in entry["issues"]],
                severity=entry["severity"],
            ))

    # A binding whose certificate is not installed outranks any expiry date -
    # that site is failing its handshake right now, not in twelve days.
    out.sort(key=lambda c: (
        1 if c.installed else 0,
        c.days_left if c.days_left is not None else 99999,
    ))
    return CertificateReportOut(
        certificates=out,
        expiring_30=sum(1 for c in out if c.days_left is not None and 0 <= c.days_left <= 30),
        expired=sum(1 for c in out if c.days_left is not None and c.days_left < 0),
        critical_issues=sum(1 for c in out for i in c.issues if i.severity == "critical"),
        note=None if out else "No certificates have been collected yet. They are read on the "
                              "first inventory cycle from the bindings that use HTTPS.",
    )


def _parse_iso(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        return datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None


@router.get("/topology", response_model=TopologyOut, tags=["topology"])
async def dependency_map(cluster: str | None = None, session: AsyncSession = Depends(get_session),
                         _: dict = Depends(current_user)):
    # Named dependency_map, not topology: a handler called topology() shadows
    # the app.analysis.topology module it calls, and the failure is a runtime
    # AttributeError on the module's own function rather than anything the
    # import line hints at.
    """The dependency map: load balancer to cluster to node to site to pool.

    Built from the cluster, node, site and pool tables, with open incident
    counts overlaid so the picture shows where it hurts, not just what connects
    to what.
    """
    data = await topology.build(session, cluster)
    if not data["nodes"]:
        return TopologyOut(
            available=True,
            note="No topology has been recorded yet. It is written on the first "
                 "inventory cycle after a node is added.",
        )

    open_incidents = (await session.execute(
        select(Incident).where(Incident.status.in_(
            [IncidentStatus.open, IncidentStatus.acknowledged]))
    )).scalars().all()

    # Counted per host, not per name. An incident about the pool 'shaheensso'
    # on web-01 says so by naming both; attributing it to every pool called
    # 'shaheensso' in the estate would light up healthy servers - and on a
    # load-balanced farm every member runs identically named pools, so that
    # mistake would paint the whole map red from one fault.
    hits: dict[tuple[str, str], int] = {}
    for inc in open_incidents:
        entities = inc.affected_entities or []
        hosts = [str(e.get("name")) for e in entities
                 if e.get("type") == "node" and e.get("name")]
        for entity in entities:
            name = entity.get("name")
            if not name:
                continue
            if entity.get("type") == "node":
                hits[("node", str(name))] = hits.get(("node", str(name)), 0) + 1
            else:
                for host in hosts or [""]:
                    key = (host, str(name))
                    hits[key] = hits.get(key, 0) + 1

    def incidents_for(entry: dict[str, Any]) -> int:
        name = str(entry.get("name") or "")
        if entry.get("kind") in ("cluster", "node"):
            return hits.get(("node", name), 0)
        # Pool and site ids embed the host they belong to, which is what makes
        # the per-host attribution above resolvable here.
        return sum(count for (host, entity), count in hits.items()
                   if entity == name and host and host in str(entry.get("id") or ""))

    nodes = [TopologyNodeOut(**n, incidents=incidents_for(n)) for n in data["nodes"]]
    edges = [TopologyEdgeOut(**e) for e in data["edges"]]
    return TopologyOut(nodes=nodes, edges=edges, available=True)


@router.get("/nodes/{node_id}/pools/{pool_name}", response_model=PoolDeepDiveOut,
            tags=["topology"])
async def pool_deep_dive(node_id: UUID, pool_name: str, hours: int = 24,
                         session: AsyncSession = Depends(get_session),
                         _: dict = Depends(current_user)):
    """Everything about one application pool, in one place.

    Assembled rather than newly collected: the configuration is already stored
    with the pool, the sites already know which pool they run in, the recycles
    are on the timeline and the counters are in InfluxDB. The value here is
    that an administrator stops opening four screens to answer one question.
    """
    node = await session.get(Node, node_id)
    if node is None:
        raise HTTPException(404, "Node not found.")

    pool = (await session.execute(
        select(AppPool).where(AppPool.node_id == node_id, AppPool.name == pool_name)
    )).scalar_one_or_none()
    if pool is None:
        raise HTTPException(404, f"'{pool_name}' has not been collected from {node.hostname}.")

    sites = (await session.execute(
        select(Site).where(Site.node_id == node_id, Site.app_pool == pool_name)
        .order_by(Site.name)
    )).scalars().all()

    since = datetime.now(timezone.utc) - timedelta(hours=min(max(int(hours), 1), 24 * 30))
    recycles = [
        r for r in await timeline.window(
            session, node_id=node_id, since=since,
            kinds=[TimelineKind.pool_recycle], limit=200,
        )
        # WAS names the pool in the message; events that never named one are
        # kept rather than dropped, because a recycle on a single-pool host is
        # still this pool's recycle.
        if r.entity_name in (None, pool_name)
    ]
    summary: dict[str, int] = {}
    for r in recycles:
        reason = str((r.evidence or {}).get("reason") or "unknown")
        summary[reason] = summary.get(reason, 0) + 1

    metrics: list[MetricsSeriesOut] = []
    for metric in ("cpu_percent", "worker_private_mb", "requests_per_sec", "queue_depth"):
        measurement, field = METRIC_FIELD_MAP[metric]
        rows = await influx.query(
            f'SELECT time, "{field}" AS value FROM "{measurement}" '
            f"WHERE host = '{node.hostname}' AND time > now() - interval '{int(hours)} hours' "
            f"ORDER BY time"
        )
        points = [
            MetricSamplePoint(timestamp=str(r.get("time")), value=float(r.get("value")))
            for r in rows if r.get("value") is not None and r.get("time") is not None
        ]
        if points:
            metrics.append(MetricsSeriesOut(node=node.hostname, metric=metric, points=points))

    return PoolDeepDiveOut(
        node_id=node.id, hostname=node.hostname, name=pool.name, state=pool.state,
        runtime_version=pool.runtime_version, pipeline_mode=pool.pipeline_mode,
        identity_type=pool.identity_type, enable32bit=bool(pool.enable32bit),
        worker_pids=pool.worker_pids or [], config=pool.config_snapshot or {},
        sites=[SiteOut(name=s.name, state=s.state, physical_path=s.physical_path,
                       bindings=s.bindings, cert_subject=s.cert_subject,
                       cert_expiry=s.cert_expiry) for s in sites],
        recycles=await _timeline_out(session, recycles),
        recycle_summary=summary,
        metrics=metrics,
    )


@router.get("/incidents/trend", response_model=IncidentTrendOut, tags=["incidents"])
async def incident_trend(hours: int = 24, cluster: str | None = None,
                         session: AsyncSession = Depends(get_session),
                         _: dict = Depends(current_user)):
    """Incidents opened and resolved per hour, for the Overview trend chart.

    Bucketed in Python rather than SQL so that empty hours are present as
    zeroes: a chart that silently drops quiet hours compresses time and makes
    a burst look like steady traffic.
    """
    span = min(max(int(hours), 1), 24 * 14)
    now = datetime.now(timezone.utc)
    start = (now - timedelta(hours=span - 1)).replace(minute=0, second=0, microsecond=0)

    rows = [
        r for r in (await session.execute(
            select(Incident.opened_at, Incident.resolved_at, Incident.status,
                   Incident.resolved_by, Incident.correlation_key)
            .where(Incident.opened_at >= start - timedelta(hours=1))
        )).all()
        if _in_cluster(r[4], cluster)
    ]

    buckets: dict[datetime, dict[str, int]] = {}
    for i in range(span):
        buckets[start + timedelta(hours=i)] = {"opened": 0, "resolved": 0}

    def slot(moment: datetime) -> datetime | None:
        if moment is None:
            return None
        if moment.tzinfo is None:
            moment = moment.replace(tzinfo=timezone.utc)
        key = moment.replace(minute=0, second=0, microsecond=0)
        return key if key in buckets else None

    open_now = 0
    resolved_now = 0
    resolved_by_person = 0
    for opened_at, resolved_at, incident_status, resolved_by, _key in rows:
        key = slot(opened_at)
        if key is not None:
            buckets[key]["opened"] += 1
        key = slot(resolved_at)
        if key is not None:
            buckets[key]["resolved"] += 1
        if incident_status == IncidentStatus.resolved:
            resolved_now += 1
            # resolved_by is only set by the resolve endpoint, which records
            # the signed-in user. Absent means the collector closed it.
            if resolved_by:
                resolved_by_person += 1
        else:
            open_now += 1

    points = [
        IncidentTrendPoint(hour=k.isoformat(), opened=v["opened"], resolved=v["resolved"])
        for k, v in sorted(buckets.items())
    ]
    return IncidentTrendOut(
        hours=span, points=points,
        total=open_now + resolved_now, open=open_now, resolved=resolved_now,
        resolved_by_person=resolved_by_person,
    )


@router.get("/clusters/{cluster_id}/comparison", tags=["dashboard"])
async def cluster_comparison(cluster_id: UUID, metric: str = "cpu_percent", minutes: int = 30,
                             session: AsyncSession = Depends(get_session), _: dict = Depends(current_user)):
    """Per-node values for one metric plus the peer median. This backs the node
    deviation strip - the view that makes an asymmetric node obvious."""
    cluster = await session.get(Cluster, cluster_id)
    if cluster is None:
        raise HTTPException(404, "Cluster not found.")

    if metric not in METRIC_FIELD_MAP:
        raise HTTPException(400, f"Unknown metric '{metric}'.")
    measurement, field = METRIC_FIELD_MAP[metric]

    sql = (
        f'SELECT host, avg("{field}") AS value FROM "{measurement}" '
        f"WHERE cluster = '{cluster.slug}' AND time > now() - interval '{int(minutes)} minutes' "
        f"GROUP BY host"
    )
    rows = await influx.query(sql)
    values = [float(r.get("value") or 0) for r in rows if r.get("value") is not None]
    median = sorted(values)[len(values) // 2] if values else 0.0

    return {
        "cluster": cluster.slug,
        "metric": metric,
        "window_minutes": minutes,
        "peer_median": round(median, 2),
        "nodes": sorted(
            [{"host": r.get("host"), "value": round(float(r.get("value") or 0), 2),
              "deviation": round(float(r.get("value") or 0) - median, 2)} for r in rows],
            key=lambda x: x["value"], reverse=True,
        ),
    }


@router.get("/metrics/timeseries", response_model=MetricsSeriesOut, tags=["dashboard"])
async def metrics_timeseries(node: str, metric: str = "cpu_percent", minutes: int = 60,
                             session: AsyncSession = Depends(get_session), _: dict = Depends(current_user)):
    """A single node/metric series for in-app sparklines, so a value can be
    inspected without leaving the app for Grafana. `node` is validated against
    the registered fleet before being interpolated into SQL - Influx 3's SQL
    endpoint takes raw text, and this is the one query in the app where the
    identifier comes straight from a query string rather than a UUID lookup."""
    known = (await session.execute(select(Node.hostname).where(Node.hostname == node))).scalar_one_or_none()
    if known is None:
        raise HTTPException(404, f"'{node}' is not a registered node.")
    if metric not in METRIC_FIELD_MAP:
        raise HTTPException(400, f"Unknown metric '{metric}'.")
    measurement, field = METRIC_FIELD_MAP[metric]
    safe_node = known.replace("'", "")

    sql = (
        f'SELECT time, "{field}" AS value FROM "{measurement}" '
        f"WHERE host = '{safe_node}' AND time > now() - interval '{int(minutes)} minutes' "
        f"ORDER BY time"
    )
    rows = await influx.query(sql)
    points = [
        MetricSamplePoint(timestamp=str(r.get("time")), value=float(r.get("value")))
        for r in rows if r.get("value") is not None and r.get("time") is not None
    ]
    return MetricsSeriesOut(node=known, metric=metric, points=points)


@router.get("/clusters/{cluster_id}/uptime", response_model=ClusterUptimeOut, tags=["dashboard"])
async def cluster_uptime(cluster_id: UUID, days: int = 30,
                         session: AsyncSession = Depends(get_session), _: dict = Depends(current_user)):
    """Rolling per-node and cluster availability, computed from NodeStateEvent
    transitions rather than a separate metrics pipeline - see that model's
    docstring. A node with no recorded transition in the window is assumed to
    have held whatever state it was last seen in."""
    cluster = await session.get(Cluster, cluster_id)
    if cluster is None:
        raise HTTPException(404, "Cluster not found.")

    window_start = datetime.now(timezone.utc) - timedelta(days=days)
    window_end = datetime.now(timezone.utc)
    nodes = (await session.execute(select(Node).where(Node.cluster_id == cluster_id))).scalars().all()

    node_results = []
    overall_healthy = 0.0
    overall_total = 0.0
    for n in nodes:
        events = (await session.execute(
            select(NodeStateEvent)
            .where(NodeStateEvent.node_id == n.id, NodeStateEvent.occurred_at <= window_end)
            .order_by(NodeStateEvent.occurred_at)
        )).scalars().all()

        # State held at window_start: the last event before it, or the node's
        # current state if it has never transitioned.
        prior = [e for e in events if e.occurred_at <= window_start]
        state = prior[-1].state if prior else n.state
        cursor = window_start
        healthy_seconds = 0.0
        for e in events:
            if e.occurred_at <= window_start:
                continue
            span = (min(e.occurred_at, window_end) - cursor).total_seconds()
            if state == NodeState.healthy:
                healthy_seconds += max(span, 0.0)
            cursor = e.occurred_at
            state = e.state
        tail = (window_end - cursor).total_seconds()
        if state == NodeState.healthy:
            healthy_seconds += max(tail, 0.0)

        total_seconds = (window_end - window_start).total_seconds()
        pct = round((healthy_seconds / total_seconds) * 100, 2) if total_seconds > 0 else 0.0
        node_results.append({"hostname": n.hostname, "uptime_percent": pct})
        overall_healthy += healthy_seconds
        overall_total += total_seconds

    overall = round((overall_healthy / overall_total) * 100, 2) if overall_total > 0 else 0.0
    return ClusterUptimeOut(cluster=cluster.slug, days=days, overall_percent=overall, nodes=node_results)


@router.post("/collect/now", tags=["dashboard"])
async def collect_now(full: bool = True, _: dict = Depends(require_admin)):
    return await orchestrator.run_cycle(full=full)


# --------------------------------------------------------------------------- #
# Maintenance windows - suppress incidents during planned work
# --------------------------------------------------------------------------- #
@router.get("/maintenance-windows", response_model=list[MaintenanceWindowOut], tags=["setup"])
async def list_maintenance_windows(session: AsyncSession = Depends(get_session), _: dict = Depends(current_user)):
    rows = (await session.execute(
        select(MaintenanceWindow).order_by(MaintenanceWindow.starts_at.desc())
    )).scalars().all()
    clusters = dict((await session.execute(select(Cluster.id, Cluster.slug))).all())
    hosts = dict((await session.execute(select(Node.id, Node.hostname))).all())
    now = datetime.now(timezone.utc)

    return [
        MaintenanceWindowOut(
            id=w.id, cluster_id=w.cluster_id, node_id=w.node_id,
            scope_label=(clusters.get(w.cluster_id) if w.cluster_id else hosts.get(w.node_id)) or "—",
            reason=w.reason, starts_at=w.starts_at, ends_at=w.ends_at,
            created_by=w.created_by, created_at=w.created_at,
            active=w.starts_at <= now <= w.ends_at,
        ) for w in rows
    ]


@router.post("/maintenance-windows", response_model=MaintenanceWindowOut, status_code=201, tags=["setup"])
async def create_maintenance_window(body: MaintenanceWindowCreate, session: AsyncSession = Depends(get_session),
                                    user: dict = Depends(require_admin)):
    if not body.cluster_id and not body.node_id:
        raise HTTPException(400, "A maintenance window needs a cluster or a node.")
    if body.ends_at <= body.starts_at:
        raise HTTPException(400, "End time must be after the start time.")

    window = MaintenanceWindow(**body.model_dump(), created_by=user["sub"])
    session.add(window)
    await _audit(session, user["sub"], "maintenance_window.create", target=body.reason)
    await session.commit()

    scope_label = "—"
    if window.cluster_id:
        c = await session.get(Cluster, window.cluster_id)
        scope_label = c.slug if c else scope_label
    elif window.node_id:
        n = await session.get(Node, window.node_id)
        scope_label = n.hostname if n else scope_label

    now = datetime.now(timezone.utc)
    return MaintenanceWindowOut(
        id=window.id, cluster_id=window.cluster_id, node_id=window.node_id, scope_label=scope_label,
        reason=window.reason, starts_at=window.starts_at, ends_at=window.ends_at,
        created_by=window.created_by, created_at=window.created_at,
        active=window.starts_at <= now <= window.ends_at,
    )


@router.delete("/maintenance-windows/{window_id}", status_code=204, tags=["setup"])
async def delete_maintenance_window(window_id: UUID, session: AsyncSession = Depends(get_session),
                                    user: dict = Depends(require_admin)):
    window = await session.get(MaintenanceWindow, window_id)
    if window is None:
        raise HTTPException(404, "Maintenance window not found.")
    await session.delete(window)
    await _audit(session, user["sub"], "maintenance_window.delete", target=window.reason)
    await session.commit()


# --------------------------------------------------------------------------- #
# Ask FarmSight - read-only conversational assistant (see app/llm/assistant.py)
# --------------------------------------------------------------------------- #
@router.post("/assistant/ask", response_model=AssistantAskResponse, tags=["assistant"])
async def assistant_ask(body: AssistantAskRequest, session: AsyncSession = Depends(get_session),
                        user: dict = Depends(current_user)):
    result = await assistant_service.ask(
        session, body.question, body.history,
        incident_id=body.incident_id, node_id=body.node_id, cluster_id=body.cluster_id,
    )
    session.add(AssistantExchange(
        actor=user["sub"], question=body.question, answer_en=result["answer_en"],
        answer_ar=result.get("answer_ar"), grounded_in=result.get("grounded_in", []),
        generated_by=result["generated_by"],
        scope={"incident_id": str(body.incident_id) if body.incident_id else None,
               "node_id": str(body.node_id) if body.node_id else None,
               "cluster_id": str(body.cluster_id) if body.cluster_id else None},
    ))
    await session.commit()
    return AssistantAskResponse(**result)


# --------------------------------------------------------------------------- #
# Fleet intelligence reports (see app/llm/reports.py)
# --------------------------------------------------------------------------- #
@router.get("/reports", response_model=list[ReportOut], tags=["reports"])
async def list_reports(limit: int = 20, session: AsyncSession = Depends(get_session),
                       _: dict = Depends(current_user)):
    rows = (await session.execute(
        select(Report).order_by(Report.generated_at.desc()).limit(limit)
    )).scalars().all()
    return [ReportOut.model_validate(r, from_attributes=True) for r in rows]


@router.get("/reports/{report_id}", response_model=ReportOut, tags=["reports"])
async def get_report(report_id: UUID, session: AsyncSession = Depends(get_session),
                     _: dict = Depends(current_user)):
    report = await session.get(Report, report_id)
    if report is None:
        raise HTTPException(404, "Report not found.")
    return ReportOut.model_validate(report, from_attributes=True)


@router.post("/reports/generate", response_model=ReportOut, status_code=201, tags=["reports"])
async def generate_report(window_hours: int = 24, session: AsyncSession = Depends(get_session),
                          user: dict = Depends(require_admin)):
    report = await report_generator.generate(session, window_hours=window_hours)
    await _audit(session, user["sub"], "report.generate", detail={"window_hours": window_hours})
    await session.commit()
    return ReportOut.model_validate(report, from_attributes=True)


# --------------------------------------------------------------------------- #
# Health
# --------------------------------------------------------------------------- #
# --------------------------------------------------------------------------- #
# Applications
# --------------------------------------------------------------------------- #
def _app_name(site_name: str, path: str) -> str:
    return site_name if path in ("", "/") else f"{site_name}{path}"


async def _log_rollup(
    session: AsyncSession, node_id: UUID, site: str, hours: int = 1
) -> dict[str, float]:
    """Access-log figures for one site over the most recent windows.

    Summed across windows rather than taking the latest: the collector writes
    one window per inventory tick, and a single ten-minute window on a quiet
    site is too small a sample for a 95th percentile to mean anything. The
    percentile is taken as the worst of the windows, which is the honest
    reduction - averaging percentiles is not a percentile of anything.
    """
    since = datetime.now(timezone.utc) - timedelta(hours=max(1, hours))
    rows = (await session.execute(
        select(SiteLogWindow)
        .where(SiteLogWindow.node_id == node_id)
        .where(SiteLogWindow.site == site)
        .where(SiteLogWindow.window_start >= since)
    )).scalars().all()
    if not rows:
        return {}
    requests = sum(r.requests for r in rows)
    errors = sum(r.status_4xx + r.status_5xx for r in rows)
    weighted = sum(r.avg_ms * r.requests for r in rows)
    return {
        "requests": float(requests),
        "errors": float(errors),
        "error_rate": (errors / requests) if requests else 0.0,
        "avg_ms": (weighted / requests) if requests else 0.0,
        "p95_ms": max((r.p95_ms for r in rows), default=0.0),
        "total_ms": weighted,
    }


async def _applications_for(
    session: AsyncSession, *, cluster: str | None = None, node_id: UUID | None = None,
    hours: int = 1,
) -> list[dict[str, Any]]:
    """Assemble every application with its metrics, cost share and verdict."""
    query = select(WebApplication, Node).join(Node, Node.id == WebApplication.node_id)
    if node_id is not None:
        query = query.where(WebApplication.node_id == node_id)
    rows = (await session.execute(query)).all()
    if not rows:
        return []

    clusters = {c.id: c for c in (await session.execute(select(Cluster))).scalars().all()}
    # A site has one access log, however many applications live under it, and
    # IIS does not record which application served a request. So when a site
    # holds more than one application every one of them inherits the same
    # volume and latency figures - which is defensible, but only if the UI
    # says so rather than presenting four applications that each appear to
    # serve the site's entire traffic.
    per_site: dict[tuple[UUID, str], int] = {}
    for app, _node in rows:
        key = (app.node_id, app.site_name)
        per_site[key] = per_site.get(key, 0) + 1

    assembled: list[dict[str, Any]] = []
    # One query per (node, site) rather than per application: a site with
    # twelve applications shares one access log, and twelve identical queries
    # for it is twelve times the work for the same answer.
    log_cache: dict[tuple[UUID, str], dict[str, float]] = {}

    for app, node in rows:
        cluster_obj = clusters.get(node.cluster_id) if node.cluster_id else None
        if cluster and (cluster_obj.slug if cluster_obj else None) != cluster:
            continue
        key = (app.node_id, app.site_name)
        if key not in log_cache:
            log_cache[key] = await _log_rollup(session, app.node_id, app.site_name, hours)
        logs = log_cache[key]
        metrics = app.metrics or {}
        slowness = app.slowness or {}

        assembled.append({
            "id": app.id,
            "node_id": app.node_id,
            "hostname": node.hostname,
            "cluster": cluster_obj.slug if cluster_obj else None,
            "site_name": app.site_name,
            "path": app.path,
            "name": _app_name(app.site_name, app.path),
            "app_pool": app.app_pool,
            "physical_path": app.physical_path,
            "path_exists": app.path_exists,
            "runtime": app.runtime,
            "last_deploy_at": app.last_deploy_at,
            "assembly_count": app.assembly_count,
            "metrics_at": app.metrics_at,
            # Access-log figures belong to the SITE, so an application that is
            # one of several under a site inherits its site's volume. Said
            # plainly rather than silently: IIS does not log which application
            # served a request, only which URL, and splitting by URL prefix
            # would be a guess at anything but the simplest layout.
            "site_traffic_shared": per_site.get(key, 1) > 1,
            "requests": logs.get("requests", 0.0),
            "errors": logs.get("errors", 0.0),
            "error_rate": logs.get("error_rate", 0.0),
            "p95_ms": logs.get("p95_ms", 0.0),
            "avg_ms": logs.get("avg_ms", 0.0),
            "total_ms": logs.get("total_ms", 0.0),
            "cpu_percent": float(metrics.get("cpu_percent") or 0.0),
            "memory_mb": float(metrics.get("memory_mb") or 0.0),
            "exceptions_per_sec": float(metrics.get("exceptions_per_sec") or 0.0),
            "sql_hard_connects_per_sec": float(metrics.get("sql_hard_connects_per_sec") or 0.0),
            "sql_active_connections": float(metrics.get("sql_active_connections") or 0.0),
            "slowness": slowness or None,
            "practice_issues": app_analysis.practice_issues(app.config_facts or {}),
            "unattributable": list(metrics.get("unattributable_worker_instances") or []),
            "_config_facts": app.config_facts or {},
            "_connection_strings": app.connection_strings or [],
            "_assemblies": app.assemblies or [],
            "_metrics": metrics,
        })

    return app_analysis.rank(assembled)


@router.get("/applications", response_model=list[ApplicationOut], tags=["applications"])
async def list_applications(
    cluster: str | None = None,
    node_id: UUID | None = None,
    slow_only: bool = False,
    hours: int = 1,
    session: AsyncSession = Depends(get_session),
    _: dict = Depends(current_user),
):
    """Every application on the estate, ranked by what it costs its server.

    This is the level the rest of the product was missing. Sites and pools are
    infrastructure; an application is the thing somebody owns, deploys and gets
    called about, and it is the only level at which "which one is the problem"
    has an answer worth acting on.
    """
    rows = await _applications_for(session, cluster=cluster, node_id=node_id,
                                   hours=max(1, min(int(hours), 168)))
    if slow_only:
        rows = [r for r in rows if (r.get("slowness") or {}).get("slow")]
    return [ApplicationOut(**{k: v for k, v in r.items() if not k.startswith("_")})
            for r in rows]


@router.get("/applications/{application_id}", response_model=ApplicationDetailOut,
            tags=["applications"])
async def application_detail(
    application_id: UUID,
    hours: int = 6,
    session: AsyncSession = Depends(get_session),
    _: dict = Depends(current_user),
):
    """One application, with the evidence behind the verdict.

    Deliberately assembled from what is already stored rather than collected on
    demand: the counters were joined during the cycle, the slow URLs came out
    of the access log, the dependencies came out of the socket table. Opening
    this page costs a few reads, not a WinRM round trip to a server that may
    already be struggling.
    """
    app = await session.get(WebApplication, application_id)
    if app is None:
        raise HTTPException(404, "Application not found.")

    rows = await _applications_for(session, node_id=app.node_id, hours=max(1, min(int(hours), 168)))
    row = next((r for r in rows if r["id"] == application_id), None)
    if row is None:
        raise HTTPException(404, "Application not found.")

    since = datetime.now(timezone.utc) - timedelta(hours=max(1, min(int(hours), 168)))

    url_rows = (await session.execute(
        select(UrlStat)
        .where(UrlStat.node_id == app.node_id)
        .where(UrlStat.site == app.site_name)
        .where(UrlStat.window_start >= since)
    )).scalars().all()

    # The same endpoint appears in several windows; merge before ranking so
    # the top-ten is a top-ten of endpoints and not of endpoint-windows.
    merged: dict[str, dict[str, float]] = {}
    for u in url_rows:
        cur = merged.setdefault(u.url, {"hits": 0.0, "errors": 0.0, "server_errors": 0.0,
                                        "total_ms": 0.0, "p95_ms": 0.0, "max_ms": 0.0})
        cur["hits"] += u.hits
        cur["errors"] += u.errors
        cur["server_errors"] += u.server_errors
        cur["total_ms"] += u.total_ms
        cur["p95_ms"] = max(cur["p95_ms"], u.p95_ms)
        cur["max_ms"] = max(cur["max_ms"], u.max_ms)
    url_out = [
        UrlStatOut(
            url=url, hits=int(v["hits"]), errors=int(v["errors"]),
            server_errors=int(v["server_errors"]),
            avg_ms=round(v["total_ms"] / v["hits"], 1) if v["hits"] else 0.0,
            p95_ms=v["p95_ms"], max_ms=v["max_ms"], total_ms=v["total_ms"],
        )
        for url, v in merged.items()
    ]

    # Applications under a path only own the URLs beneath it. The site root
    # owns everything that is not claimed by a child application, which is the
    # closest an access log can get to per-application attribution.
    if app.path not in ("", "/"):
        prefix = app.path.lower().rstrip("/")
        url_out = [u for u in url_out
                   if prefix in u.url.lower()]

    deps = (await session.execute(
        select(AppDependency)
        .where(AppDependency.node_id == app.node_id)
        .where(AppDependency.app_pool == (app.app_pool or ""))
        .order_by(AppDependency.connections.desc())
    )).scalars().all()

    slow = (await session.execute(
        select(SlowRequest)
        .where(SlowRequest.node_id == app.node_id)
        .where(SlowRequest.app_pool == (app.app_pool or ""))
        .where(SlowRequest.observed_at >= since)
        .order_by(SlowRequest.elapsed_ms.desc())
        .limit(25)
    )).scalars().all()

    deployments = [
        e for e in await timeline.window(
            session, node_id=app.node_id, since=since - timedelta(days=30),
            kinds=[TimelineKind.deployment], limit=50,
        )
        if e.entity_name == row["name"]
    ]

    payload = {k: v for k, v in row.items() if not k.startswith("_")}
    return ApplicationDetailOut(
        **payload,
        config_facts=row["_config_facts"],
        connection_strings=row["_connection_strings"],
        assemblies=[AssemblyOut(**a) for a in row["_assemblies"] if isinstance(a, dict)],
        metrics=row["_metrics"],
        dependencies=[
            DependencyOut(
                app_pool=d.app_pool, address=d.address, port=d.port, target=d.target,
                kind=d.kind, database=d.database, connections=d.connections,
                declared=d.declared, first_seen=d.first_seen, last_seen=d.last_seen,
            ) for d in deps
        ],
        slow_urls=sorted(url_out, key=lambda u: u.p95_ms, reverse=True)[:15],
        top_urls=sorted(url_out, key=lambda u: u.total_ms, reverse=True)[:15],
        error_urls=sorted([u for u in url_out if u.errors],
                          key=lambda u: u.errors, reverse=True)[:15],
        slow_requests=[
            SlowRequestOut(
                observed_at=r.observed_at, app_pool=r.app_pool, site=r.site, url=r.url,
                verb=r.verb, client_ip=r.client_ip, elapsed_ms=r.elapsed_ms,
                pipeline_state=r.pipeline_state, module=r.module,
            ) for r in slow
        ],
        deployments=await _timeline_out(session, deployments),
    )


@router.get("/applications/{application_id}/deployment-impact",
            response_model=DeploymentImpactOut, tags=["applications"])
async def application_deployment_impact(
    application_id: UUID,
    window_minutes: int = 60,
    session: AsyncSession = Depends(get_session),
    _: dict = Depends(current_user),
):
    """Did this deployment break anything?

    The question every change review asks and nobody can answer, because
    answering it needs a baseline that somebody had to think to capture before
    the release. Here the baseline is simply the access-log windows either side
    of the deployment timestamp - which are collected anyway, for every
    application, whether or not anybody expected to need them.

    An equal window is used on both sides so the comparison is not confounded
    by comparing an hour of traffic against ten minutes of it.
    """
    app = await session.get(WebApplication, application_id)
    if app is None:
        raise HTTPException(404, "Application not found.")
    if app.last_deploy_at is None:
        return DeploymentImpactOut(
            available=False,
            note="No deployment has been detected for this application yet. The "
                 "timestamp comes from the newest file under its bin folder, so it "
                 "appears after the first publish the monitor observes.",
        )

    span = timedelta(minutes=max(5, min(int(window_minutes), 24 * 60)))
    deployed = app.last_deploy_at

    async def window_metrics(start: datetime, end: datetime) -> dict[str, float]:
        rows = (await session.execute(
            select(SiteLogWindow)
            .where(SiteLogWindow.node_id == app.node_id)
            .where(SiteLogWindow.site == app.site_name)
            .where(SiteLogWindow.window_start >= start)
            .where(SiteLogWindow.window_start < end)
        )).scalars().all()
        if not rows:
            return {}
        requests = sum(r.requests for r in rows)
        errors = sum(r.status_5xx for r in rows)
        weighted = sum(r.avg_ms * r.requests for r in rows)
        return {
            "requests": float(requests),
            "avg_ms": (weighted / requests) if requests else 0.0,
            "p95_ms": max((r.p95_ms for r in rows), default=0.0),
            "error_rate": (errors / requests) if requests else 0.0,
        }

    before = await window_metrics(deployed - span, deployed)
    after = await window_metrics(deployed, deployed + span)
    if not before or not after:
        return DeploymentImpactOut(
            available=False,
            deployed_at=deployed,
            window_minutes=int(span.total_seconds() // 60),
            note="There is not enough access-log history either side of this "
                 "deployment to compare. Both windows need traffic in them, and "
                 "log windows are kept for "
                 f"{settings.collection.url_stat_retention_days} days.",
        )

    impact = app_analysis.deployment_impact(before, after)
    return DeploymentImpactOut(
        available=True,
        deployed_at=deployed,
        window_minutes=int(span.total_seconds() // 60),
        **impact,
    )


@router.get("/nodes/{node_id}/slow-requests", response_model=list[SlowRequestOut],
            tags=["applications"])
async def node_slow_requests(
    node_id: UUID,
    hours: int = 6,
    limit: int = 100,
    session: AsyncSession = Depends(get_session),
    _: dict = Depends(current_user),
):
    """The requests that were actually taking too long, with their URLs.

    Read out of IIS's own runtime state - the requests in flight at the moment
    of collection - rather than reconstructed from a log after the fact, so a
    request that has not finished (and therefore has not been logged anywhere)
    still appears here. That is the case people most want and least often get.
    """
    since = datetime.now(timezone.utc) - timedelta(hours=max(1, min(int(hours), 24 * 7)))
    rows = (await session.execute(
        select(SlowRequest)
        .where(SlowRequest.node_id == node_id)
        .where(SlowRequest.observed_at >= since)
        .order_by(SlowRequest.elapsed_ms.desc())
        .limit(max(1, min(int(limit), 500)))
    )).scalars().all()
    return [
        SlowRequestOut(
            observed_at=r.observed_at, app_pool=r.app_pool, site=r.site, url=r.url,
            verb=r.verb, client_ip=r.client_ip, elapsed_ms=r.elapsed_ms,
            pipeline_state=r.pipeline_state, module=r.module,
        ) for r in rows
    ]


# --------------------------------------------------------------------------- #
# System health
# --------------------------------------------------------------------------- #
# What each block of the collection script brings back, and on which tick. The
# descriptions are here rather than in the UI because they are a statement
# about the collector's behaviour, and the collector is what has to be changed
# if they stop being true.
_COLLECTORS: list[tuple[str, str, str, str, str]] = [
    # key, label_en, describes_en, tick, count_key
    ("counters", "Performance counters",
     "HTTP.sys queues, worker processes, ASP.NET, the CLR, SQL client pools, "
     "CPU, memory, disk latency and network - every path in one Get-Counter call.",
     "metrics", "counters"),
    ("worker", "Worker processes",
     "Each w3wp: its pool, process id, private bytes, handles, threads and start time.",
     "metrics", "worker_processes"),
    ("requests", "In-flight requests",
     "Requests still executing when the node was sampled, with URL, verb, "
     "elapsed time and pipeline stage. Read from IIS runtime state, so a "
     "request that never finished still appears.",
     "metrics", "live_requests"),
    ("events", "Windows event log",
     "WAS, W3SVC and HttpEvent entries plus unhandled .NET exceptions, "
     "classified into recycle causes and crashes.",
     "metrics", "events"),
    ("inventory", "Sites and application pools",
     "Every site with its bindings, and every pool with its recycling, "
     "rapid-fail and identity settings.",
     "inventory", "sites"),
    ("applications", "Applications",
     "Applications under each site: path, pool, physical path, assemblies "
     "with versions, deployment timestamp and web.config practice settings.",
     "inventory", "applications"),
    ("dependencies", "Outbound dependencies",
     "Established TCP connections owned by each worker process, classified by "
     "port, plus anything named in a connection string.",
     "inventory", "dependencies"),
    ("logs", "Access-log analytics",
     "Per-URL response times, status mix and volume parsed from the tail of "
     "each site's W3C log.",
     "inventory", "log_windows"),
    ("certificates", "Certificates",
     "Every certificate bound to HTTPS, with its chain built on the node "
     "itself, its SAN list, key size and signature algorithm.",
     "inventory", "certificates"),
    ("config", "applicationHost.config",
     "The whole file, hashed, so configuration drift is detectable between "
     "cycles and between farm members.",
     "inventory", "configs"),
]

_COLLECTOR_LABELS_AR: dict[str, str] = {
    "counters": "عدادات الأداء",
    "worker": "عمليات العمل",
    "requests": "الطلبات قيد التنفيذ",
    "events": "سجل أحداث ويندوز",
    "inventory": "المواقع وتجمّعات التطبيقات",
    "applications": "التطبيقات",
    "dependencies": "الاعتماديات الصادرة",
    "logs": "تحليلات سجلات الوصول",
    "certificates": "الشهادات",
    "config": "ملف applicationHost.config",
}


def _run_out(row: CollectionRun | None) -> CollectionRunOut | None:
    if row is None:
        return None
    return CollectionRunOut(
        cycle=row.cycle, started_at=row.started_at, finished_at=row.finished_at,
        duration_seconds=row.duration_seconds, heavy=row.heavy, nodes=row.nodes,
        reachable=row.reachable, incidents=row.incidents,
        metric_points=row.metric_points, collected=row.collected or {},
        error=row.error,
    )


async def _postgres_service() -> ServiceHealthOut:
    """Identity and round-trip time of the database this process is using.

    Probed with a real query rather than a TCP connect: a Postgres that
    accepts connections and then refuses every statement - out of disk, in
    recovery, connection limit reached - is not healthy, and a socket test
    would call it green.
    """
    cfg = settings.postgres
    out = ServiceHealthOut(
        key="postgres", label="PostgreSQL", role="database",
        endpoint=f"postgresql://{cfg.host}:{cfg.port}/{cfg.database}",
        host=cfg.host, port=cfg.port,
        detail={"database": cfg.database, "user": cfg.user, "pool_size": cfg.pool_size},
    )
    dns = await diagnostics.resolve(cfg.host)
    out.resolved = dns.get("resolved")
    out.address = dns.get("address")
    out.addresses = dns.get("addresses") or []

    started = time.perf_counter()
    try:
        async with SessionLocal() as session:
            version = (await session.execute(text("SELECT version()"))).scalar_one()
            size = (await session.execute(text(
                "SELECT pg_size_pretty(pg_database_size(current_database()))"
            ))).scalar_one()
            connections = (await session.execute(text(
                "SELECT count(*) FROM pg_stat_activity WHERE datname = current_database()"
            ))).scalar_one()
        out.reachable = True
        out.latency_ms = round((time.perf_counter() - started) * 1000, 1)
        # "PostgreSQL 16.4 on x86_64-pc-linux-gnu, compiled by..." - the first
        # two words are the part anybody reads.
        out.version = " ".join(str(version).split()[:2])
        out.detail.update({"size": str(size), "connections": int(connections)})
    except Exception as exc:  # noqa: BLE001 - a health page reports failures
        out.reachable = False
        out.error = str(exc)
    return out


async def _influx_service() -> ServiceHealthOut:
    cfg = settings.influx
    out = ServiceHealthOut(
        key="influxdb", label="InfluxDB", role="metrics", enabled=cfg.enabled,
        endpoint=diagnostics.redact_url(cfg.url),
        detail={"database": cfg.database, "org": cfg.org,
                "token": "set" if cfg.token else "not set"},
    )
    if not cfg.enabled:
        out.reachable = None
        return out
    probe = await diagnostics.endpoint_probe(cfg.url)
    out.host = probe.get("host")
    out.port = probe.get("port")
    out.address = probe.get("address")
    out.addresses = probe.get("addresses") or []
    out.resolved = probe.get("resolved")
    out.error = probe.get("error")
    # The application-level check is the authority; the socket probe only
    # supplies the address and the round trip.
    report = await influx.health()
    out.reachable = bool(report.get("reachable"))
    out.latency_ms = probe.get("latency_ms")
    if report.get("error"):
        out.error = str(report["error"])
    if report.get("status"):
        out.detail["http_status"] = report["status"]
    return out


async def _llm_service() -> ServiceHealthOut:
    cfg = settings.llm
    profile = ai_providers.profile("default")
    out = ServiceHealthOut(
        key="llm", label="Language model", role="ai", enabled=cfg.enabled,
        endpoint=diagnostics.redact_url(profile["base_url"]),
        detail={"provider": profile["provider"],
                "model": profile["model"],
                # Whether this deployment asks the model to reason, so a
                # thinking model that is quietly being suppressed (or an
                # instruct model being told to think) is visible.
                "thinking": "suppressed" if profile["suppress_thinking"] else "enabled"},
    )
    if not cfg.enabled:
        return out
    report = await narrative_service.health()
    out.reachable = bool(report.get("reachable"))
    if report.get("error"):
        out.error = str(report["error"])
    base = profile["base_url"]
    if base:
        probe = await diagnostics.endpoint_probe(base)
        out.host = probe.get("host")
        out.port = probe.get("port")
        out.address = probe.get("address")
        out.addresses = probe.get("addresses") or []
        out.resolved = probe.get("resolved")
        out.latency_ms = probe.get("latency_ms")
    return out


async def _grafana_service() -> ServiceHealthOut:
    cfg = settings.grafana
    out = ServiceHealthOut(
        key="grafana", label="Grafana", role="dashboards", enabled=cfg.enabled,
        endpoint=diagnostics.redact_url(cfg.url),
        detail={"embed_base": cfg.embed_base, "dashboard": cfg.default_dashboard_uid},
    )
    if not cfg.enabled:
        return out
    probe = await diagnostics.endpoint_probe(cfg.url)
    out.host = probe.get("host"); out.port = probe.get("port")
    out.address = probe.get("address"); out.addresses = probe.get("addresses") or []
    out.resolved = probe.get("resolved"); out.reachable = probe.get("reachable")
    out.latency_ms = probe.get("latency_ms"); out.error = probe.get("error")
    return out


async def _notification_services() -> list[ServiceHealthOut]:
    """SMTP and the webhook, probed only as far as a socket.

    Deliberately never sends anything. A health page that proved the mail
    relay works by mailing somebody would be its own incident.
    """
    cfg = settings.notifications
    out: list[ServiceHealthOut] = []

    smtp = ServiceHealthOut(
        key="smtp", label="SMTP relay", role="alerting", enabled=cfg.smtp_enabled,
        endpoint=f"{cfg.smtp_host}:{cfg.smtp_port}" if cfg.smtp_host else None,
        host=cfg.smtp_host or None, port=cfg.smtp_port,
        detail={"tls": cfg.smtp_use_tls, "from": cfg.smtp_from or None,
                "min_severity": cfg.min_severity},
    )
    if cfg.smtp_enabled and cfg.smtp_host:
        dns = await diagnostics.resolve(cfg.smtp_host)
        smtp.resolved = dns.get("resolved")
        smtp.address = dns.get("address")
        smtp.addresses = dns.get("addresses") or []
        if dns.get("resolved"):
            probe = await diagnostics.tcp_probe(dns["address"], cfg.smtp_port)
            smtp.reachable = probe.get("reachable")
            smtp.latency_ms = probe.get("latency_ms")
            smtp.error = probe.get("error")
        else:
            smtp.reachable = False
            smtp.error = dns.get("error")
    out.append(smtp)

    hook = ServiceHealthOut(
        key="webhook", label="Alert webhook", role="alerting",
        enabled=cfg.webhook_enabled,
        endpoint=diagnostics.redact_url(cfg.webhook_url) or None,
        detail={"min_severity": cfg.min_severity},
    )
    if cfg.webhook_enabled and cfg.webhook_url:
        probe = await diagnostics.endpoint_probe(cfg.webhook_url)
        hook.host = probe.get("host"); hook.port = probe.get("port")
        hook.address = probe.get("address"); hook.addresses = probe.get("addresses") or []
        hook.resolved = probe.get("resolved"); hook.reachable = probe.get("reachable")
        hook.latency_ms = probe.get("latency_ms"); hook.error = probe.get("error")
    out.append(hook)
    return out


async def _node_reachability(node: Node, cluster: str | None, *, probe: bool) -> NodeReachabilityOut:
    """Where a node is, and whether this process can currently reach it.

    Separate from the node's collection state on purpose. "Unreachable" in the
    estate view means the last collection failed, which could be a credential,
    a WinRM configuration or a PowerShell error. This says something narrower
    and more useful when that happens: the name resolves to this address, and
    something is or is not listening on the WinRM port right now.
    """
    scheme = "HTTPS" if node.winrm_use_ssl else "HTTP"
    out = NodeReachabilityOut(
        id=node.id, hostname=node.hostname, cluster=cluster,
        enabled=bool(node.enabled), state=node.state.value,
        port=node.winrm_port,
        # The encryption setting is only shown when it is not the default,
        # because a node running with encryption off is a deliberate exception
        # that somebody should be able to see without opening its edit form.
        transport=f"{scheme} {node.winrm_port} / {(node.winrm_auth or '').upper()}"
                  + ("" if (node.winrm_encryption or "auto") == "auto" else " / unencrypted"),
        last_seen=node.last_seen, last_error=node.last_error,
        os_version=node.os_version, iis_version=node.iis_version,
    )
    if not probe:
        return out

    dns = await diagnostics.resolve(node.hostname)
    out.resolved = dns.get("resolved")
    out.address = dns.get("address")
    out.addresses = dns.get("addresses") or []
    if not dns.get("resolved"):
        out.reachable = False
        out.dns_error = dns.get("error")
        return out

    result = await diagnostics.tcp_probe(dns["address"], node.winrm_port)
    out.reachable = result.get("reachable")
    out.latency_ms = result.get("latency_ms")
    out.probe_error = result.get("error")
    return out


@router.get("/system/health", response_model=SystemHealthOut, tags=["system"])
async def system_health(
    probe: bool = True,
    cluster: str | None = None,
    session: AsyncSession = Depends(get_session),
    _: dict = Depends(current_user),
):
    """Everything about the monitor itself: its dependencies, its collectors
    and whether it can reach the estate.

    The platform has always been able to say whether a web server is healthy
    and never whether the thing watching it is. That asymmetry is how an
    air-gapped install goes quiet for a day: InfluxDB fills its disk, writes
    start failing, and every screen keeps showing the last value it had.

    Probes run concurrently and are individually capped, so a page opened
    during an outage returns in about the timeout rather than in the timeout
    multiplied by the number of things that are down. `probe=false` skips the
    network entirely and returns configuration and recorded state only.
    """
    # The estate list narrows with the scope; the platform's own dependencies
    # never do - Postgres does not belong to a cluster.
    nodes, _scope = await _scoped_nodes(session, cluster)
    clusters = {c.id: c for c in (await session.execute(select(Cluster))).scalars().all()}

    service_tasks = [
        _postgres_service(), _influx_service(), _llm_service(), _grafana_service(),
    ]
    node_tasks = [
        _node_reachability(
            n, clusters[n.cluster_id].slug if n.cluster_id in clusters else None, probe=probe
        )
        for n in nodes
    ]
    gathered = await asyncio.gather(
        *service_tasks, _notification_services(), *node_tasks, return_exceptions=True
    )

    services: list[ServiceHealthOut] = []
    for item in gathered[:4]:
        if isinstance(item, ServiceHealthOut):
            services.append(item)
        elif isinstance(item, BaseException):
            log.warning("service_probe_failed", error=str(item))
    notifications = gathered[4]
    if isinstance(notifications, list):
        services.extend(notifications)

    node_health: list[NodeReachabilityOut] = [
        item for item in gathered[5:] if isinstance(item, NodeReachabilityOut)
    ]

    # --- collection ------------------------------------------------------- #
    runs = (await session.execute(
        select(CollectionRun).order_by(CollectionRun.started_at.desc()).limit(30)
    )).scalars().all()
    last = runs[0] if runs else None
    last_heavy = next((r for r in runs if r.heavy), None)
    if last_heavy is None:
        last_heavy = (await session.execute(
            select(CollectionRun).where(CollectionRun.heavy.is_(True))
            .order_by(CollectionRun.started_at.desc()).limit(1)
        )).scalar_one_or_none()

    collectors: list[CollectorOut] = []
    for key, label, describes, tick, count_key in _COLLECTORS:
        source = last_heavy if tick == "inventory" else last
        collectors.append(CollectorOut(
            key=key, label=label, describes=describes, tick=tick,
            interval_seconds=(settings.collection.inventory_interval_seconds
                              if tick == "inventory"
                              else settings.collection.metrics_interval_seconds),
            last_count=(source.collected or {}).get(count_key) if source else None,
            last_collected_at=source.started_at if source else None,
        ))

    collection = CollectionHealthOut(
        running=bool(runs),
        metrics_interval_seconds=settings.collection.metrics_interval_seconds,
        inventory_interval_seconds=settings.collection.inventory_interval_seconds,
        max_parallel_nodes=settings.collection.max_parallel_nodes,
        node_cycle_budget_seconds=settings.collection.node_cycle_budget_seconds,
        last_run=_run_out(last),
        last_inventory_run=_run_out(last_heavy),
        recent=[r for r in (_run_out(x) for x in runs) if r is not None],
        collectors=collectors,
        note=None if runs else (
            "No collection cycle has been recorded yet. The collector writes one "
            "row per cycle, so this stays empty until it runs - check that the "
            "collector container is up and that at least one node is enabled."
        ),
    )

    collector_alive = await _collector_alive(session)
    problems = problem_builder.build_problems(
        cfg=settings, services=services, node_health=node_health, nodes=nodes, runs=runs,
        collector_alive=collector_alive, log_dir=settings.log_dir,
        log_writable=problem_builder.log_dir_writable(settings.log_dir),
    )

    return SystemHealthOut(
        environment=settings.app.environment,
        app_name=settings.app.name,
        generated_at=datetime.now(timezone.utc),
        probed=probe,
        services=services,
        collection=collection,
        nodes=node_health,
        problems=[ProblemOut(**p) for p in problems],
        collector_alive=collector_alive,
        retention_days=settings.retention.days,
    )


async def _collector_alive(session: AsyncSession) -> bool | None:
    """True while a collector process holds its lock (worker.py). None when
    pg_locks cannot be read, rather than a false alarm."""
    try:
        held = (await session.execute(text(
            "SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' AND granted "
            "AND classid = 0 AND objid = :k AND objsubid = 1"
        ), {"k": COLLECTOR_LOCK_KEY})).scalar()
        return bool(held)
    except Exception as exc:  # noqa: BLE001
        log.warning("collector_lock_unreadable", error=str(exc))
        return None


@router.get("/system/logs", response_model=LogTailOut, tags=["system"])
async def system_logs(
    service: str = "collector", lines: int = 300, level: str = "info", q: str | None = None,
    _: dict = Depends(require_admin),
):
    """Tail of the api or collector log, so nobody needs a shell on the server."""
    if service not in problem_builder.LOG_SERVICES:
        raise HTTPException(400, f"service must be one of {', '.join(problem_builder.LOG_SERVICES)}")
    path = problem_builder.log_path(settings.log_dir, service)
    entries = await asyncio.to_thread(
        problem_builder.read_log, settings.log_dir, service,
        lines=max(1, min(lines, 2000)), min_level=level.lower(), q=q,
    )
    return LogTailOut(
        service=service, path=str(path), exists=path.is_file(),
        size_bytes=path.stat().st_size if path.is_file() else 0,
        writable=problem_builder.log_dir_writable(settings.log_dir),
        entries=[LogEntryOut(**e) for e in entries],
    )


@router.get("/system/logs/download", tags=["system"])
async def download_log(service: str = "collector", _: dict = Depends(require_admin)):
    if service not in problem_builder.LOG_SERVICES:
        raise HTTPException(400, "unknown service")
    path = problem_builder.log_path(settings.log_dir, service)
    if not path.is_file():
        raise HTTPException(404, f"{path} does not exist - file logging may be disabled")
    return FileResponse(path, media_type="text/plain", filename=f"{service}.log")


@router.get("/health", tags=["system"])
async def health():
    return {
        "status": "ok",
        "environment": settings.app.environment,
        "dependencies": {
            "influxdb": await influx.health(),
            "llm": await narrative_service.health(),
        },
    }


@router.get("/brand", tags=["system"])
async def brand_info():
    """Product name and look (branding/brand.local, else brand.example). Public: the sign-in page needs it."""
    return brand.public()


@router.get("/brand/{key}", tags=["system"])
async def brand_file(key: str):
    path = brand.file_path(key)
    if not path:
        raise HTTPException(status_code=404, detail=f"brand has no {key}")
    return FileResponse(path, media_type=brand.media_type(path), headers={"Cache-Control": "no-cache"})


@router.get("/settings/public", tags=["system"])
async def public_settings():
    """Non-sensitive settings the frontend needs before sign-in."""
    return {
        "app_name": settings.app.name,
        "environment": settings.app.environment,
        "default_locale": settings.app.default_locale,
        "grafana": {
            "enabled": settings.grafana.enabled,
            "embed_base": settings.grafana.embed_base,
            "default_dashboard_uid": settings.grafana.default_dashboard_uid,
        },
        "llm_enabled": settings.llm.enabled,
        # The assistant and reports pages both degrade to a deterministic
        # fallback when the model is unavailable, so they stay visible either
        # way - this flag is only used to label answers/reports appropriately.
        "reports_enabled": settings.reports.enabled,
        "remediation_enabled": settings.remediation.enabled,
        "demo": settings.app.demo,
    }
