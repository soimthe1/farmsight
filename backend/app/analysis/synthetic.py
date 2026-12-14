"""Synthetic HTTP checks: can a user actually load the page?

Counters and event logs describe the server. None of them answer the question
the business asks - "is the portal up?" - because a server can be perfectly
healthy behind a broken load balancer, an expired certificate or a deployment
that returns a friendly 200 error page. A check is a real request from the
collector to the URL people use, judged on status, content and time.

Three parts:
  run_check()  one HTTP request -> one outcome (pure apart from the network)
  run_due()    the scheduler entry point: run whatever is due, store results
  findings()   the current verdict as RawFindings for the incident pipeline
"""
from __future__ import annotations

import asyncio
import ssl
import time
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlsplit

import httpx
import structlog
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.analysis.rules import RawFinding
from app.core.config import settings
from app.db.models import Cluster, MaintenanceWindow, SyntheticCheck, SyntheticResult
from app.db.session import SessionLocal

log = structlog.get_logger(__name__)

# The pseudo-cluster synthetic findings are correlated under. Checks are not
# nodes; giving them their own namespace keeps them out of the cross-node
# grouping the real clusters rely on.
CLUSTER_KEY = "synthetic"

# Response headers worth keeping: the security posture reads them, and they
# are what an external scanner would see.
SECURITY_HEADERS = (
    "strict-transport-security", "content-security-policy", "x-frame-options",
    "x-content-type-options", "referrer-policy", "permissions-policy",
    "server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version",
)


def _cert_expiry(host: str, port: int, timeout: float) -> datetime | None:
    """notAfter of the certificate the server presents, verified or not.

    Expiry is worth knowing even for a check that skips verification - an
    internal CA does not make an expired certificate any less expired."""
    try:
        from cryptography import x509  # installed with python-jose[cryptography]
        import socket

        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as tls:
                der = tls.getpeercert(binary_form=True)
        if not der:
            return None
        cert = x509.load_der_x509_certificate(der)
        expiry = getattr(cert, "not_valid_after_utc", None) or cert.not_valid_after.replace(tzinfo=timezone.utc)
        return expiry
    except Exception:  # noqa: BLE001 - expiry is a nicety, never a failure
        return None


async def run_check(check: dict[str, Any]) -> dict[str, Any]:
    """Run one check. Never raises: every failure is an outcome.

    `check` carries url, method, expected_status, contains, timeout_seconds,
    latency_warn_ms and verify_tls - a plain dict so the "test before saving"
    path can run a check that does not exist yet.
    """
    url = str(check["url"])
    timeout = float(check.get("timeout_seconds") or 10)
    started = time.perf_counter()
    outcome: dict[str, Any] = {
        "status": "down", "http_status": None, "latency_ms": None, "error": None,
        "headers": {}, "cert_expires_at": None,
        "checked_at": datetime.now(timezone.utc),
    }
    try:
        async with httpx.AsyncClient(
            verify=bool(check.get("verify_tls", True)),
            timeout=timeout,
            follow_redirects=True,
            headers={"User-Agent": settings.synthetic.user_agent},
        ) as client:
            response = await client.request(str(check.get("method") or "GET").upper(), url)
        latency = (time.perf_counter() - started) * 1000.0
        outcome["latency_ms"] = round(latency, 1)
        outcome["http_status"] = response.status_code
        outcome["headers"] = {k: response.headers[k] for k in SECURITY_HEADERS if k in response.headers}

        expected = int(check.get("expected_status") or 200)
        needle = check.get("contains")
        if response.status_code != expected:
            outcome["error"] = f"HTTP {response.status_code}, expected {expected}"
        elif needle and needle not in response.text:
            outcome["error"] = f"Response did not contain '{needle[:80]}'"
        else:
            warn = check.get("latency_warn_ms")
            outcome["status"] = "degraded" if warn and latency > float(warn) else "up"
    except httpx.TimeoutException:
        outcome["error"] = f"No answer within {timeout:.0f} s"
    except httpx.ConnectError as exc:
        outcome["error"] = _connect_error(exc)
    except httpx.HTTPError as exc:
        outcome["error"] = f"{type(exc).__name__}: {exc}"[:1000]
    except Exception as exc:  # noqa: BLE001
        outcome["error"] = f"{type(exc).__name__}: {exc}"[:1000]

    parts = urlsplit(url)
    if parts.scheme == "https" and parts.hostname:
        outcome["cert_expires_at"] = await asyncio.to_thread(
            _cert_expiry, parts.hostname, parts.port or 443, min(timeout, 5.0)
        )
    return outcome


def _connect_error(exc: Exception) -> str:
    text = str(exc)
    lowered = text.lower()
    if "certificate" in lowered or "ssl" in lowered:
        return f"TLS handshake failed: {text}"[:1000]
    if "name or service not known" in lowered or "getaddrinfo" in lowered or "nodename" in lowered:
        return f"DNS lookup failed: {text}"[:1000]
    if "refused" in lowered:
        return "Connection refused - nothing is listening on that port"
    return f"Connection failed: {text}"[:1000]


async def run_due() -> int:
    """Run every enabled check whose interval has elapsed. Returns how many ran.

    Called by the collector's scheduler every synthetic.tick_seconds. Each
    check keeps its own cadence; the tick only bounds how late one can be.
    """
    if not settings.synthetic.enabled:
        return 0
    now = datetime.now(timezone.utc)
    async with SessionLocal() as session:
        checks = (await session.execute(
            select(SyntheticCheck).where(SyntheticCheck.enabled.is_(True))
        )).scalars().all()
        due = [c for c in checks if _is_due(c, now)]
        if not due:
            return 0

        sem = asyncio.Semaphore(settings.synthetic.max_concurrency)

        async def one(c: SyntheticCheck) -> tuple[SyntheticCheck, dict[str, Any]]:
            async with sem:
                return c, await run_check(_as_dict(c))

        for check, outcome in await asyncio.gather(*(one(c) for c in due)):
            apply_outcome(session, check, outcome)
        await session.commit()
    return len(due)


def _is_due(check: SyntheticCheck, now: datetime) -> bool:
    if check.last_checked_at is None:
        return True
    last = check.last_checked_at if check.last_checked_at.tzinfo else check.last_checked_at.replace(tzinfo=timezone.utc)
    interval = check.interval_seconds or settings.synthetic.default_interval_seconds
    return (now - last).total_seconds() >= interval


def _as_dict(check: SyntheticCheck) -> dict[str, Any]:
    return {
        "url": check.url, "method": check.method, "expected_status": check.expected_status,
        "contains": check.contains, "timeout_seconds": check.timeout_seconds,
        "latency_warn_ms": check.latency_warn_ms, "verify_tls": check.verify_tls,
    }


def apply_outcome(session: AsyncSession, check: SyntheticCheck, outcome: dict[str, Any]) -> None:
    """Record one run: a history row, and the latest state on the check."""
    session.add(SyntheticResult(
        check_id=check.id, checked_at=outcome["checked_at"], status=outcome["status"],
        http_status=outcome["http_status"], latency_ms=outcome["latency_ms"],
        error=(outcome["error"] or None) and outcome["error"][:1000],
    ))
    check.last_status = outcome["status"]
    check.last_checked_at = outcome["checked_at"]
    check.last_latency_ms = outcome["latency_ms"]
    check.last_http_status = outcome["http_status"]
    check.last_error = outcome["error"]
    check.fail_streak = (check.fail_streak or 0) + 1 if outcome["status"] == "down" else 0
    if outcome.get("cert_expires_at"):
        check.cert_expires_at = outcome["cert_expires_at"]
    if outcome.get("headers") and outcome["status"] != "down":
        check.response_headers = outcome["headers"]


async def findings(session: AsyncSession) -> dict[str, list[RawFinding]]:
    """The current verdict of every enabled check, keyed by check name.

    Passing checks are present with no findings, so correlation sees the
    whole set: two failing out of three is a shared cause (network, the load
    balancer) and is grouped, one out of twenty is that application.
    Checks in a cluster under maintenance are left out, which both
    suppresses new incidents and lets open ones clear.
    """
    checks = (await session.execute(
        select(SyntheticCheck).where(SyntheticCheck.enabled.is_(True))
    )).scalars().all()
    if not checks:
        return {}

    now = datetime.now(timezone.utc)
    in_maintenance = set((await session.execute(
        select(MaintenanceWindow.cluster_id).where(
            MaintenanceWindow.starts_at <= now, MaintenanceWindow.ends_at >= now,
            MaintenanceWindow.cluster_id.is_not(None),
        )
    )).scalars().all())
    cluster_names = {c.id: c.slug for c in (await session.execute(select(Cluster))).scalars().all()}

    need = settings.synthetic.failures_before_alert
    out: dict[str, list[RawFinding]] = {}
    for c in checks:
        if c.cluster_id and c.cluster_id in in_maintenance:
            continue
        found: list[RawFinding] = []
        evidence = {
            "url": c.url, "http_status": c.last_http_status, "error": c.last_error,
            "latency_ms": c.last_latency_ms, "fail_streak": c.fail_streak,
            "cluster": cluster_names.get(c.cluster_id) if c.cluster_id else None,
            "check": c.name,
        }
        if c.last_status == "down" and (c.fail_streak or 0) >= need:
            found.append(RawFinding(
                rule_id="synthetic.down",
                severity="critical",
                title_en=f"{c.name} is not answering correctly on {c.url}",
                title_ar=f"{c.name} لا يستجيب بشكل صحيح على {c.url}",
                entity_type="site", entity_name=c.name[:255],
                detector="synthetic", evidence=evidence,
                metric_value=float(c.fail_streak or 0), threshold_value=float(need),
            ))
        elif c.last_status == "degraded":
            found.append(RawFinding(
                rule_id="synthetic.slow",
                severity="warning",
                title_en=f"{c.name} answered in {c.last_latency_ms or 0:.0f} ms on {c.url}",
                title_ar=f"{c.name} استجاب خلال {c.last_latency_ms or 0:.0f} ملّي ثانية على {c.url}",
                entity_type="site", entity_name=c.name[:255],
                detector="synthetic", evidence=evidence,
                metric_value=c.last_latency_ms, threshold_value=float(c.latency_warn_ms or 0),
            ))
        out[c.name] = found
    return out

