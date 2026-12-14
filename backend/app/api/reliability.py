"""Reliability and assurance API: synthetic checks, availability, SLOs,
exception groups, security posture and printable reports.

Kept out of routes.py, which is already the size of a small book. The data
gatherers (the `*_data` functions) are plain async functions over a session
so the printable reports and the weekly e-mail reuse exactly what the pages
show - one set of numbers, three ways to read them.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import HTMLResponse
from sqlalchemy import and_, case, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.analysis import lifecycle
from app.analysis import security as sec
from app.analysis import slo as slo_math
from app.analysis import synthetic
from app.api.routes import _audit, _scoped_nodes
from app.api.schemas import AlertRouteIn, NodeActionIn, SloIn, SyntheticCheckIn, SyntheticCheckUpdate
from app.collectors.winrm_collector import collector
from app.core import notify
from app.core.crypto import decrypt, encrypt
from app.core import report_html
from app.core.config import settings
from app.core.security import current_user, require_admin
from app.db.models import (
    AlertRoute, AppException, AppPool, Certificate, Cluster, ConfigSnapshot, Incident, IncidentStatus,
    Node, NodeState, Report, Site, SloTarget, SyntheticCheck, SyntheticResult, WebApplication,
)
from app.db.session import get_session

router = APIRouter()


def _iso(value: datetime | None) -> str | None:
    if value is None:
        return None
    return (value if value.tzinfo else value.replace(tzinfo=timezone.utc)).isoformat()


async def _cluster_id(session: AsyncSession, cluster: str | None) -> UUID | None:
    if not cluster:
        return None
    _nodes, row = await _scoped_nodes(session, cluster)
    return row.id if row else None


# --------------------------------------------------------------------------- #
# Synthetic checks
# --------------------------------------------------------------------------- #
def _check_out(c: SyntheticCheck, clusters: dict[UUID, str]) -> dict[str, Any]:
    return {
        "id": str(c.id), "name": c.name, "url": c.url, "method": c.method,
        "expected_status": c.expected_status, "contains": c.contains,
        "timeout_seconds": c.timeout_seconds, "interval_seconds": c.interval_seconds,
        "latency_warn_ms": c.latency_warn_ms, "verify_tls": c.verify_tls,
        "cluster_id": str(c.cluster_id) if c.cluster_id else None,
        "cluster": clusters.get(c.cluster_id) if c.cluster_id else None,
        "enabled": c.enabled, "last_status": c.last_status,
        "last_checked_at": _iso(c.last_checked_at), "last_latency_ms": c.last_latency_ms,
        "last_http_status": c.last_http_status, "last_error": c.last_error,
        "fail_streak": c.fail_streak,
        "cert_expires_at": _iso(c.cert_expires_at),
        "cert_days_left": ((c.cert_expires_at if c.cert_expires_at.tzinfo
                            else c.cert_expires_at.replace(tzinfo=timezone.utc))
                           - datetime.now(timezone.utc)).days if c.cert_expires_at else None,
    }


async def _cluster_names(session: AsyncSession) -> dict[UUID, str]:
    return {c.id: c.slug for c in (await session.execute(select(Cluster))).scalars().all()}


@router.get("/checks", tags=["availability"])
async def list_checks(cluster: str | None = None, session: AsyncSession = Depends(get_session),
                      _: dict = Depends(current_user)):
    cid = await _cluster_id(session, cluster)
    stmt = select(SyntheticCheck).order_by(SyntheticCheck.name)
    if cid:
        stmt = stmt.where(SyntheticCheck.cluster_id == cid)
    names = await _cluster_names(session)
    return [_check_out(c, names) for c in (await session.execute(stmt)).scalars().all()]


@router.post("/checks", status_code=201, tags=["availability"])
async def create_check(body: SyntheticCheckIn, request: Request,
                       session: AsyncSession = Depends(get_session), user: dict = Depends(require_admin)):
    if (await session.execute(select(SyntheticCheck).where(SyntheticCheck.name == body.name))).scalar_one_or_none():
        raise HTTPException(409, f"A check named '{body.name}' already exists.")
    check = SyntheticCheck(**body.model_dump())
    session.add(check)
    await _audit(session, user["sub"], "check.create", body.name, {"url": body.url},
                 request.client.host if request.client else None)
    await session.commit()
    return _check_out(check, await _cluster_names(session))


@router.patch("/checks/{check_id}", tags=["availability"])
async def update_check(check_id: UUID, body: SyntheticCheckUpdate, request: Request,
                       session: AsyncSession = Depends(get_session), user: dict = Depends(require_admin)):
    check = await session.get(SyntheticCheck, check_id)
    if check is None:
        raise HTTPException(404, "Check not found.")
    changes = body.model_dump(exclude_unset=True)
    for key, value in changes.items():
        setattr(check, key, value)
    # A changed URL or expectation makes the last verdict meaningless.
    if {"url", "method", "expected_status", "contains"} & changes.keys():
        check.last_checked_at = None
        check.fail_streak = 0
        check.last_status = "pending"
    await _audit(session, user["sub"], "check.update", check.name, {k: str(v) for k, v in changes.items()},
                 request.client.host if request.client else None)
    await session.commit()
    return _check_out(check, await _cluster_names(session))


@router.delete("/checks/{check_id}", status_code=204, tags=["availability"])
async def delete_check(check_id: UUID, request: Request,
                       session: AsyncSession = Depends(get_session), user: dict = Depends(require_admin)):
    check = await session.get(SyntheticCheck, check_id)
    if check is None:
        raise HTTPException(404, "Check not found.")
    await _audit(session, user["sub"], "check.delete", check.name, {"url": check.url},
                 request.client.host if request.client else None)
    await session.delete(check)
    await session.commit()


@router.post("/checks/test", tags=["availability"])
async def test_check(body: SyntheticCheckIn, _: dict = Depends(require_admin)):
    """Run a check once without saving it, so a typo shows up before it pages anyone."""
    outcome = await synthetic.run_check(body.model_dump())
    return {**outcome, "checked_at": _iso(outcome["checked_at"]),
            "cert_expires_at": _iso(outcome["cert_expires_at"]),
            "header_checks": sec.header_checks(body.url, outcome["headers"]) if outcome["headers"] else []}


@router.post("/checks/{check_id}/run", tags=["availability"])
async def run_check_now(check_id: UUID, session: AsyncSession = Depends(get_session),
                        _: dict = Depends(require_admin)):
    check = await session.get(SyntheticCheck, check_id)
    if check is None:
        raise HTTPException(404, "Check not found.")
    outcome = await synthetic.run_check(synthetic._as_dict(check))
    synthetic.apply_outcome(session, check, outcome)
    await session.commit()
    return _check_out(check, await _cluster_names(session))


@router.get("/checks/{check_id}/results", tags=["availability"])
async def check_results(check_id: UUID, hours: int = 24, session: AsyncSession = Depends(get_session),
                        _: dict = Depends(current_user)):
    since = datetime.now(timezone.utc) - timedelta(hours=max(1, min(hours, 24 * 30)))
    rows = (await session.execute(
        select(SyntheticResult).where(SyntheticResult.check_id == check_id,
                                      SyntheticResult.checked_at >= since)
        .order_by(SyntheticResult.checked_at.desc()).limit(2000)
    )).scalars().all()
    return [{"checked_at": _iso(r.checked_at), "status": r.status, "http_status": r.http_status,
             "latency_ms": r.latency_ms, "error": r.error} for r in reversed(rows)]


async def availability_data(session: AsyncSession, days: int = 30,
                            cluster: str | None = None) -> dict[str, Any]:
    """Per-check uptime, latency and daily history over `days`."""
    days = max(1, min(days, 90))
    since = datetime.now(timezone.utc) - timedelta(days=days)
    cid = await _cluster_id(session, cluster)
    stmt = select(SyntheticCheck).order_by(SyntheticCheck.name)
    if cid:
        stmt = stmt.where(SyntheticCheck.cluster_id == cid)
    checks = (await session.execute(stmt)).scalars().all()
    names = await _cluster_names(session)

    good_expr = func.sum(case((SyntheticResult.status != "down", 1), else_=0))
    totals = {r[0]: r for r in (await session.execute(
        select(SyntheticResult.check_id, func.count(), good_expr,
               func.avg(SyntheticResult.latency_ms),
               func.percentile_cont(0.95).within_group(SyntheticResult.latency_ms.asc()))
        .where(SyntheticResult.checked_at >= since).group_by(SyntheticResult.check_id)
    )).all()}
    day = func.date_trunc("day", SyntheticResult.checked_at)
    daily: dict[Any, list[dict[str, Any]]] = {}
    for check_id, d, total, good, avg in (await session.execute(
        select(SyntheticResult.check_id, day, func.count(), good_expr, func.avg(SyntheticResult.latency_ms))
        .where(SyntheticResult.checked_at >= since)
        .group_by(SyntheticResult.check_id, day).order_by(day)
    )).all():
        daily.setdefault(check_id, []).append({
            "date": d.date().isoformat(),
            "uptime": round(float(good or 0) / total * 100, 3) if total else None,
            "avg_ms": round(float(avg), 1) if avg is not None else None,
        })

    incident_counts: dict[str, int] = {}
    for key, n in (await session.execute(
        select(Incident.correlation_key, func.count())
        .where(Incident.correlation_key.like(f"iis:{synthetic.CLUSTER_KEY}:%"),
               Incident.opened_at >= since)
        .group_by(Incident.correlation_key)
    )).all():
        parts = key.split(":")
        if len(parts) > 2:
            incident_counts[parts[2]] = incident_counts.get(parts[2], 0) + n

    out = []
    for c in checks:
        row = totals.get(c.id)
        total = int(row[1]) if row else 0
        good = int(row[2] or 0) if row else 0
        interval = c.interval_seconds or settings.synthetic.default_interval_seconds
        out.append({
            **_check_out(c, names),
            "runs": total,
            "uptime": round(good / total * 100, 3) if total else None,
            "avg_ms": round(float(row[3]), 1) if row and row[3] is not None else None,
            "p95_ms": round(float(row[4]), 1) if row and row[4] is not None else None,
            "downtime_minutes": round((total - good) * interval / 60, 1),
            "incidents": incident_counts.get(c.name, 0),
            "daily": daily.get(c.id, []),
        })
    measured = [c["uptime"] for c in out if c["uptime"] is not None]
    return {
        "days": days,
        "checks": out,
        "overall_uptime": round(sum(measured) / len(measured), 3) if measured else None,
        "up": sum(1 for c in out if c["enabled"] and c["last_status"] == "up"),
        "degraded": sum(1 for c in out if c["enabled"] and c["last_status"] == "degraded"),
        "down": sum(1 for c in out if c["enabled"] and c["last_status"] == "down"),
    }


@router.get("/availability", tags=["availability"])
async def availability(days: int = 30, cluster: str | None = None,
                       session: AsyncSession = Depends(get_session), _: dict = Depends(current_user)):
    return await availability_data(session, days, cluster)


# --------------------------------------------------------------------------- #
# SLOs
# --------------------------------------------------------------------------- #
async def slo_data(session: AsyncSession, cluster: str | None = None) -> list[dict[str, Any]]:
    cid = await _cluster_id(session, cluster)
    stmt = select(SloTarget).order_by(SloTarget.name)
    if cid:
        stmt = stmt.where(SloTarget.cluster_id == cid)
    names = await _cluster_names(session)
    checks = {c.id: c.name for c in (await session.execute(select(SyntheticCheck))).scalars().all()}
    out = []
    for s in (await session.execute(stmt)).scalars().all():
        out.append({
            "id": str(s.id), "name": s.name, "kind": s.kind,
            "check_id": str(s.check_id) if s.check_id else None,
            "check": checks.get(s.check_id) if s.check_id else None,
            "site": s.site, "cluster_id": str(s.cluster_id) if s.cluster_id else None,
            "cluster": names.get(s.cluster_id) if s.cluster_id else None,
            "objective_percent": s.objective_percent, "latency_ms": s.latency_ms,
            "window_days": s.window_days,
            **(await slo_math.evaluate(session, s)),
        })
    return out


@router.get("/slos", tags=["slo"])
async def list_slos(cluster: str | None = None, session: AsyncSession = Depends(get_session),
                    _: dict = Depends(current_user)):
    return await slo_data(session, cluster)


@router.post("/slos", status_code=201, tags=["slo"])
async def create_slo(body: SloIn, request: Request, session: AsyncSession = Depends(get_session),
                     user: dict = Depends(require_admin)):
    if body.kind == "check" and not body.check_id:
        raise HTTPException(422, "Choose the synthetic check this objective measures.")
    if body.kind == "site" and not body.site:
        raise HTTPException(422, "Choose the site this objective measures.")
    if body.check_id and await session.get(SyntheticCheck, body.check_id) is None:
        raise HTTPException(404, "That check no longer exists.")
    row = SloTarget(**body.model_dump())
    session.add(row)
    await _audit(session, user["sub"], "slo.create", body.name, body.model_dump(mode="json"),
                 request.client.host if request.client else None)
    await session.commit()
    return {"id": str(row.id)}


@router.delete("/slos/{slo_id}", status_code=204, tags=["slo"])
async def delete_slo(slo_id: UUID, request: Request, session: AsyncSession = Depends(get_session),
                     user: dict = Depends(require_admin)):
    row = await session.get(SloTarget, slo_id)
    if row is None:
        raise HTTPException(404, "Objective not found.")
    await _audit(session, user["sub"], "slo.delete", row.name, {},
                 request.client.host if request.client else None)
    await session.delete(row)
    await session.commit()


@router.get("/slos/sites", tags=["slo"])
async def slo_site_choices(session: AsyncSession = Depends(get_session), _: dict = Depends(current_user)):
    """Site names that have access-log data, for the objective form."""
    rows = (await session.execute(select(Site.name).distinct().order_by(Site.name))).scalars().all()
    return list(rows)


# --------------------------------------------------------------------------- #
# Exceptions
# --------------------------------------------------------------------------- #
async def exceptions_data(session: AsyncSession, hours: int = 24, cluster: str | None = None,
                          node: str | None = None, limit: int = 200) -> dict[str, Any]:
    hours = max(1, min(hours, 24 * 7))
    now = datetime.now(timezone.utc)
    since = now - timedelta(hours=hours)
    nodes, _scope = await _scoped_nodes(session, cluster)
    if node:
        nodes = [n for n in nodes if n.hostname == node]
    by_id = {n.id: n for n in nodes}
    if not by_id:
        return {"hours": hours, "groups": [], "total_groups": 0, "new_groups": 0, "occurrences": 0}

    rows = (await session.execute(
        select(AppException).where(AppException.node_id.in_(by_id.keys()),
                                   AppException.last_seen >= since)
        .order_by(AppException.last_seen.desc()).limit(limit)
    )).scalars().all()

    hour_keys = [(now - timedelta(hours=h)).strftime("%Y-%m-%dT%H") for h in range(23, -1, -1)]
    window_keys = {(now - timedelta(hours=h)).strftime("%Y-%m-%dT%H") for h in range(hours + 1)}
    groups = []
    for r in rows:
        hourly = r.hourly or {}
        first = r.first_seen if r.first_seen.tzinfo else r.first_seen.replace(tzinfo=timezone.utc)
        groups.append({
            "id": str(r.id), "hostname": by_id[r.node_id].hostname, "source": r.source,
            "exception_type": r.exception_type, "message": r.message, "app_path": r.app_path,
            "app_pool": r.app_pool, "request_url": r.request_url, "top_frame": r.top_frame,
            "stack": r.stack, "count": r.count,
            "in_window": sum(v for k, v in hourly.items() if k in window_keys),
            "sparkline": [hourly.get(k, 0) for k in hour_keys],
            "first_seen": _iso(r.first_seen), "last_seen": _iso(r.last_seen),
            "is_new": first >= now - timedelta(hours=24),
        })
    # Busiest first; rows arrive newest first, and the sort is stable.
    groups.sort(key=lambda g: -g["in_window"])
    return {
        "hours": hours,
        "groups": groups,
        "total_groups": len(groups),
        "new_groups": sum(1 for g in groups if g["is_new"]),
        "occurrences": sum(g["in_window"] for g in groups),
    }


@router.get("/exceptions", tags=["exceptions"])
async def list_exceptions(hours: int = 24, cluster: str | None = None, node: str | None = None,
                          session: AsyncSession = Depends(get_session), _: dict = Depends(current_user)):
    return await exceptions_data(session, hours, cluster, node)


# --------------------------------------------------------------------------- #
# Security posture
# --------------------------------------------------------------------------- #
async def security_data(session: AsyncSession, cluster: str | None = None) -> dict[str, Any]:
    nodes, scope = await _scoped_nodes(session, cluster)
    node_ids = [n.id for n in nodes]

    latest = select(ConfigSnapshot.node_id, func.max(ConfigSnapshot.captured_at).label("at")) \
        .where(ConfigSnapshot.node_id.in_(node_ids)).group_by(ConfigSnapshot.node_id).subquery()
    configs = dict((await session.execute(
        select(ConfigSnapshot.node_id, ConfigSnapshot.body).join(
            latest, and_(ConfigSnapshot.node_id == latest.c.node_id,
                         ConfigSnapshot.captured_at == latest.c.at))
    )).all()) if node_ids else {}

    def group(rows, key=lambda r: r.node_id):
        out: dict[Any, list] = {}
        for r in rows:
            out.setdefault(key(r), []).append(r)
        return out

    sites = group((await session.execute(select(Site).where(Site.node_id.in_(node_ids)))).scalars().all())
    pools = group((await session.execute(select(AppPool).where(AppPool.node_id.in_(node_ids)))).scalars().all())
    apps = group((await session.execute(
        select(WebApplication).where(WebApplication.node_id.in_(node_ids)))).scalars().all())
    certs = group((await session.execute(
        select(Certificate).where(Certificate.node_id.in_(node_ids)))).scalars().all())

    node_out = []
    all_checks: list[dict[str, Any]] = []
    for n in nodes:
        checks = sec.node_posture(
            facts=n.security_facts,
            config_xml=configs.get(n.id),
            sites=[{"name": s.name, "bindings": s.bindings or []} for s in sites.get(n.id, [])],
            pools=[{"name": p.name, "identity_type": p.identity_type} for p in pools.get(n.id, [])],
            apps=[{"name": a.site_name if a.path in ("", "/") else f"{a.site_name}{a.path}",
                   "config_facts": a.config_facts or {}} for a in apps.get(n.id, [])],
            certs=[{"thumbprint": c.thumbprint, "subject": c.subject, "key_size": c.key_size,
                    "signature": c.signature} for c in certs.get(n.id, [])],
        )
        all_checks += checks
        node_out.append({"node_id": str(n.id), "hostname": n.hostname,
                         "os_version": n.os_version, "iis_version": n.iis_version,
                         **sec.score(checks), "checks": checks})

    check_stmt = select(SyntheticCheck).where(SyntheticCheck.enabled.is_(True))
    if scope:
        check_stmt = check_stmt.where(SyntheticCheck.cluster_id == scope.id)
    url_out = []
    for c in (await session.execute(check_stmt)).scalars().all():
        if not c.response_headers:
            continue
        checks = sec.header_checks(c.url, c.response_headers)
        all_checks += checks
        url_out.append({"name": c.name, "url": c.url, **sec.score(checks), "checks": checks})

    # Fleet view: each check once, with the nodes/URLs that fail it.
    summary: dict[str, dict[str, Any]] = {}
    for item in node_out:
        for c in item["checks"]:
            entry = summary.setdefault(c["id"], {**{k: c[k] for k in (
                "id", "category", "severity", "title_en", "title_ar")}, "failing": [], "passing": 0,
                "remediation": None})
            if c["status"] == "fail":
                entry["failing"].append(item["hostname"])
                entry["remediation"] = entry["remediation"] or c["remediation"]
            elif c["status"] == "pass":
                entry["passing"] += 1
    for item in url_out:
        for c in item["checks"]:
            entry = summary.setdefault(c["id"], {**{k: c[k] for k in (
                "id", "category", "severity", "title_en", "title_ar")}, "failing": [], "passing": 0,
                "remediation": None})
            if c["status"] == "fail":
                entry["failing"].append(item["name"])
                entry["remediation"] = entry["remediation"] or c["remediation"]
            elif c["status"] == "pass":
                entry["passing"] += 1
    rank = {"critical": 0, "warning": 1, "info": 2}
    findings = sorted(summary.values(), key=lambda e: (not e["failing"], rank[e["severity"]], e["id"]))
    return {
        **sec.score(all_checks),
        "nodes": sorted(node_out, key=lambda n: (n["score"] is None, n["score"] or 0)),
        "urls": url_out,
        "findings": findings,
    }


@router.get("/security/posture", tags=["security"])
async def security_posture(cluster: str | None = None, session: AsyncSession = Depends(get_session),
                           _: dict = Depends(current_user)):
    return await security_data(session, cluster)


# --------------------------------------------------------------------------- #
# Printable reports
# --------------------------------------------------------------------------- #
async def executive_data(session: AsyncSession, days: int, cluster: str | None) -> dict[str, Any]:
    now = datetime.now(timezone.utc)
    since = now - timedelta(days=days)
    nodes, _scope = await _scoped_nodes(session, cluster)
    incidents = [i for i in (await session.execute(
        select(Incident).where(Incident.opened_at >= since).order_by(Incident.opened_at.desc())
    )).scalars().all() if not cluster or i.correlation_key.startswith(f"iis:{cluster}:")]
    resolved = [i for i in incidents if i.resolved_at]
    mttr = (sum((i.resolved_at - i.opened_at).total_seconds() for i in resolved) / len(resolved) / 60
            if resolved else None)
    latest_report = (await session.execute(
        select(Report).order_by(Report.generated_at.desc()).limit(1))).scalar_one_or_none()
    certs = (await session.execute(
        select(Certificate, Node.hostname).join(Node, Node.id == Certificate.node_id)
        .where(Certificate.node_id.in_([n.id for n in nodes]),
               Certificate.not_after <= now + timedelta(days=30))
        .order_by(Certificate.not_after)
    )).all() if nodes else []
    return {
        "nodes": len(nodes),
        "healthy": sum(1 for n in nodes if n.state == NodeState.healthy),
        "incidents_opened": len(incidents),
        "incidents_critical": sum(1 for i in incidents if i.severity.value == "critical"),
        "incidents_resolved": len(resolved),
        "incidents_open": sum(1 for i in incidents if i.status in (IncidentStatus.open, IncidentStatus.acknowledged)),
        "mttr_minutes": round(mttr, 1) if mttr is not None else None,
        "top_incidents": [{"title": i.title_en, "title_ar": i.title_ar, "severity": i.severity.value,
                           "status": i.status.value, "opened_at": _iso(i.opened_at)}
                          for i in sorted(incidents, key=lambda i: (i.severity.value != "critical",
                                                                     -i.opened_at.timestamp()))[:10]],
        "certs_expiring": [{"subject": c.subject, "hostname": h, "not_after": _iso(c.not_after)}
                           for c, h in certs[:15]],
        "fleet_summary_en": latest_report.summary_en if latest_report else None,
        "fleet_summary_ar": latest_report.summary_ar if latest_report else None,
    }


async def build_report(session: AsyncSession, kind: str, *, days: int = 30, lang: str = "en",
                       cluster: str | None = None, autoprint: bool = False) -> str:
    days = max(1, min(days, 90))
    meta = {"days": days, "cluster": cluster, "lang": lang, "autoprint": autoprint,
            "generated_at": datetime.now(timezone.utc), "app_name": settings.app.name}
    if kind == "availability":
        data = {"availability": await availability_data(session, days, cluster),
                "slos": await slo_data(session, cluster)}
    elif kind == "security":
        data = {"security": await security_data(session, cluster)}
    elif kind == "lifecycle":
        data = {"lifecycle": await lifecycle_data(session, cluster)}
    elif kind == "executive":
        data = {"executive": await executive_data(session, days, cluster),
                "availability": await availability_data(session, days, cluster),
                "slos": await slo_data(session, cluster),
                "security": await security_data(session, cluster),
                "exceptions": await exceptions_data(session, min(days * 24, 168), cluster, limit=10)}
    else:
        raise HTTPException(404, "Unknown report. Use executive, availability, security or lifecycle.")
    return report_html.render(kind, data, meta)


@router.get("/exports/{kind}", response_class=HTMLResponse, tags=["reports"])
async def export_report(kind: str, days: int = 30, lang: str = "en", cluster: str | None = None,
                        autoprint: bool = False, session: AsyncSession = Depends(get_session),
                        _: dict = Depends(current_user)):
    """A self-contained, print-ready report. The browser's Print > Save as PDF
    produces the PDF, with correct Arabic shaping and right-to-left layout -
    which no server-side PDF library available offline does as well."""
    html = await build_report(session, kind, days=days, lang="ar" if lang == "ar" else "en",
                              cluster=cluster, autoprint=autoprint)
    return HTMLResponse(html)


# --------------------------------------------------------------------------- #
# Support lifecycle (end-of-life / modernisation)
# --------------------------------------------------------------------------- #
async def lifecycle_data(session: AsyncSession, cluster: str | None) -> dict[str, Any]:
    nodes, _scope = await _scoped_nodes(session, cluster)
    today = datetime.now(timezone.utc).date()
    ids = [n.id for n in nodes]
    hosts = {n.id: n.hostname for n in nodes}
    items: list[dict[str, Any]] = []
    for n in nodes:
        items += lifecycle.node_items(n.hostname, n.os_version, n.security_facts, today)
    if ids:
        pool_clr = {(p.node_id, p.name): p.runtime_version for p in (await session.execute(
            select(AppPool).where(AppPool.node_id.in_(ids)))).scalars().all()}
        for a in (await session.execute(select(WebApplication).where(WebApplication.node_id.in_(ids)))).scalars().all():
            target = a.runtime or (a.config_facts or {}).get("target_framework")
            items += lifecycle.app_items(hosts[a.node_id], a.site_name, "" if a.path == "/" else a.path,
                                         target, pool_clr.get((a.node_id, a.app_pool)), today)
    order = {"eol": 0, "ending": 1, "extended": 2, "unknown": 3, "supported": 4}
    items.sort(key=lambda i: (order[i["status"]], i["end"] or "", i["host"]))
    return {"counts": lifecycle.summarise(items), "items": items}


@router.get("/lifecycle", tags=["security"])
async def lifecycle_report(cluster: str | None = None, session: AsyncSession = Depends(get_session),
                           _: dict = Depends(current_user)):
    return await lifecycle_data(session, cluster)


# --------------------------------------------------------------------------- #
# Remediation: admin-only, audited actions on pools and sites
# --------------------------------------------------------------------------- #
_ACTIONS = {
    # action: (target kind, command, state read back afterwards)
    "recycle_pool": ("pool", "Restart-WebAppPool -Name '{n}'", "(Get-WebAppPoolState -Name '{n}').Value"),
    "start_pool": ("pool", "Start-WebAppPool -Name '{n}'", "(Get-WebAppPoolState -Name '{n}').Value"),
    "stop_pool": ("pool", "Stop-WebAppPool -Name '{n}'", "(Get-WebAppPoolState -Name '{n}').Value"),
    "start_site": ("site", "Start-Website -Name '{n}'", "(Get-WebsiteState -Name '{n}').Value"),
    "stop_site": ("site", "Stop-Website -Name '{n}'", "(Get-WebsiteState -Name '{n}').Value"),
}


def action_script(action: str, target: str) -> str:
    _kind, command, readback = _ACTIONS[action]
    name = target.replace("'", "''")   # single-quoted PowerShell literal: nothing expands inside
    return (f"Import-Module WebAdministration -ErrorAction Stop; {command.format(n=name)} -ErrorAction Stop; "
            f"Start-Sleep -Milliseconds 500; {readback.format(n=name)}")


@router.post("/nodes/{node_id}/actions", tags=["remediation"])
async def node_action(node_id: UUID, body: NodeActionIn, request: Request,
                      session: AsyncSession = Depends(get_session), user: dict = Depends(require_admin)):
    """Start, stop or recycle one pool or site, over the node's own WinRM
    account. Only names the inventory already knows are accepted, so the
    request can never become an arbitrary command."""
    if not settings.remediation.enabled:
        raise HTTPException(403, "Actions are turned off on this installation (remediation.enabled).")
    node = await session.get(Node, node_id)
    if node is None:
        raise HTTPException(404, "Node not found.")
    kind = _ACTIONS[body.action][0]
    model = AppPool if kind == "pool" else Site
    row = (await session.execute(select(model).where(model.node_id == node_id, model.name == body.target))
           ).scalar_one_or_none()
    if row is None:
        raise HTTPException(404, f"No {kind} named '{body.target}' on {node.hostname}.")
    from app.collectors.orchestrator import orchestrator
    spec = next((s for s in await orchestrator._load_nodes(session) if s["id"] == str(node_id)), None)
    if spec is None:
        raise HTTPException(409, f"{node.hostname} is disabled or has no usable credential.")
    ip = request.client.host if request.client else None
    detail = {"action": body.action, kind: body.target}
    try:
        state = await collector.run_action(spec, action_script(body.action, body.target))
    except Exception as exc:  # noqa: BLE001 - reported to the operator and audited
        await _audit(session, user["sub"], f"remediation.{body.action}", target=node.hostname,
                     detail={**detail, "ok": False, "error": str(exc)[:500]}, ip=ip)
        await session.commit()
        raise HTTPException(502, f"{node.hostname} refused the action: {str(exc)[:300]}")
    state = state.splitlines()[-1].strip() if state else ""
    if state in ("Started", "Stopped", "Starting", "Stopping"):
        row.state = state
    await _audit(session, user["sub"], f"remediation.{body.action}", target=node.hostname,
                 detail={**detail, "ok": True, "state": state}, ip=ip)
    await session.commit()
    return {"ok": True, "state": state or None}


# --------------------------------------------------------------------------- #
# Alert routing
# --------------------------------------------------------------------------- #
def _mask(target: str) -> str:
    """Show enough to recognise a target, not enough to reuse it."""
    if "@" in target and "://" not in target:
        return target
    head = target.split("?")[0]
    return head[:40] + ("..." if len(target) > 40 else "")


def _route_out(r: AlertRoute) -> dict[str, Any]:
    try:
        target = _mask(decrypt(r.target_encrypted))
    except ValueError:
        target = "(cannot be decrypted - re-enter it)"
    return {"id": str(r.id), "name": r.name, "enabled": r.enabled, "cluster": r.cluster, "match": r.match,
            "min_severity": r.min_severity, "channel": r.channel, "target": target,
            "created_at": _iso(r.created_at)}


@router.get("/alert-routes", tags=["notifications"])
async def list_alert_routes(session: AsyncSession = Depends(get_session), _: dict = Depends(require_admin)):
    rows = (await session.execute(select(AlertRoute).order_by(AlertRoute.name))).scalars().all()
    return [_route_out(r) for r in rows]


def _check_target(body: AlertRouteIn) -> None:
    if body.channel == "email":
        if not all("@" in r for r in body.target.split(",") if r.strip()):
            raise HTTPException(422, "Give e-mail addresses separated by commas.")
    elif not body.target.startswith(("https://", "http://")):
        raise HTTPException(422, "Give the webhook URL (https://...).")


@router.post("/alert-routes", status_code=201, tags=["notifications"])
async def create_alert_route(body: AlertRouteIn, session: AsyncSession = Depends(get_session),
                             user: dict = Depends(require_admin)):
    _check_target(body)
    if (await session.execute(select(AlertRoute).where(AlertRoute.name == body.name))).scalar_one_or_none():
        raise HTTPException(409, "A route with this name already exists.")
    row = AlertRoute(name=body.name, enabled=body.enabled, cluster=body.cluster or None,
                     match=(body.match or "").strip() or None, min_severity=body.min_severity,
                     channel=body.channel, target_encrypted=encrypt(body.target.strip()))
    session.add(row)
    await _audit(session, user["sub"], "alert_route.create", target=body.name,
                 detail={"channel": body.channel, "cluster": body.cluster, "match": body.match})
    await session.commit()
    return _route_out(row)


@router.delete("/alert-routes/{route_id}", status_code=204, tags=["notifications"])
async def delete_alert_route(route_id: UUID, session: AsyncSession = Depends(get_session),
                             user: dict = Depends(require_admin)):
    row = await session.get(AlertRoute, route_id)
    if row is None:
        raise HTTPException(404, "Route not found.")
    await session.delete(row)
    await _audit(session, user["sub"], "alert_route.delete", target=row.name)
    await session.commit()


@router.post("/alert-routes/test", tags=["notifications"])
async def test_alert_route(body: AlertRouteIn, _: dict = Depends(require_admin)):
    """Send a clearly-labelled sample incident over the route before saving it."""
    _check_target(body)
    sample = {"correlation_key": f"iis:{body.cluster or 'test'}:test:test:route.test", "severity": "warning",
              "title_en": f"Test message from {settings.app.name}: route '{body.name}'",
              "narrative_en": "If you can read this, incidents that match this route will arrive here.",
              "recommendations": [], "affected_entities": []}
    problem = await notify.send_to_route(body.model_dump(), sample)
    return {"ok": problem is None, "error": problem}
