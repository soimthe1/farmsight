"""Service level objectives and error budgets.

An SLO turns "is it good enough?" into arithmetic everybody can check: 99.9%
over 30 days allows 0.1% of requests (or check runs) to fail, and the error
budget is how much of that allowance is left. Burn rate says how fast it is
going - a burn rate of 1 spends the budget exactly over the window; 14.4
sustained for an hour spends 2% of a 30-day budget, the conventional
threshold for paging somebody.

Both SLIs come from data the monitor already collects, with no agent:
  check   synthetic runs that did not fail / all runs
  site    W3C requests that were not 5xx / all requests, and, if a latency
          target is set, the share of log windows whose p95 met it
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy import case, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models import Node, SiteLogWindow, SloTarget, SyntheticResult

FAST_BURN = 14.4


def budget(good: float, total: float, objective_percent: float) -> dict[str, Any]:
    """Pure error-budget arithmetic over one window."""
    if total <= 0:
        return {"sli": None, "good": 0, "total": 0, "budget_remaining_percent": None,
                "budget_consumed_percent": None, "status": "no_data"}
    allowed_fraction = max(0.0, 1.0 - objective_percent / 100.0)
    bad = max(0.0, total - good)
    sli = good / total * 100.0
    if allowed_fraction == 0:
        consumed = 0.0 if bad == 0 else 100.0
    else:
        consumed = bad / (total * allowed_fraction) * 100.0
    remaining = max(0.0, 100.0 - consumed)
    status = ("breached" if sli < objective_percent
              else "at_risk" if remaining < 25.0
              else "met")
    return {
        "sli": round(sli, 4), "good": int(good), "total": int(total),
        "budget_remaining_percent": round(remaining, 2),
        "budget_consumed_percent": round(min(consumed, 9999.0), 2),
        "status": status,
    }


def burn_rate(good: float, total: float, objective_percent: float) -> float | None:
    if total <= 0:
        return None
    allowed_fraction = 1.0 - objective_percent / 100.0
    if allowed_fraction <= 0:
        return None
    return round(((total - good) / total) / allowed_fraction, 2)


_STATUS_RANK = {"no_data": 0, "met": 1, "at_risk": 2, "breached": 3}


async def _check_counts(session: AsyncSession, check_id, since: datetime) -> tuple[float, float]:
    row = (await session.execute(
        select(func.count(),
               func.sum(case((SyntheticResult.status != "down", 1), else_=0)))
        .where(SyntheticResult.check_id == check_id, SyntheticResult.checked_at >= since)
    )).one()
    return float(row[1] or 0), float(row[0] or 0)


def _site_filter(slo: SloTarget, since: datetime):
    stmt = [SiteLogWindow.site == slo.site, SiteLogWindow.window_start >= since]
    if slo.cluster_id:
        stmt.append(SiteLogWindow.node_id.in_(
            select(Node.id).where(Node.cluster_id == slo.cluster_id)))
    return stmt


async def _site_counts(session: AsyncSession, slo: SloTarget, since: datetime) -> tuple[float, float]:
    row = (await session.execute(
        select(func.sum(SiteLogWindow.requests), func.sum(SiteLogWindow.status_5xx))
        .where(*_site_filter(slo, since))
    )).one()
    total = float(row[0] or 0)
    return total - float(row[1] or 0), total


async def _site_latency_counts(session: AsyncSession, slo: SloTarget, since: datetime) -> tuple[float, float]:
    """Requests in windows whose p95 met the target / all requests - a
    request-weighted time-slice SLI, the closest honest measure the log
    rollups support."""
    row = (await session.execute(
        select(func.sum(SiteLogWindow.requests),
               func.sum(case((SiteLogWindow.p95_ms <= float(slo.latency_ms or 0), SiteLogWindow.requests),
                             else_=0)))
        .where(*_site_filter(slo, since), SiteLogWindow.requests > 0)
    )).one()
    return float(row[1] or 0), float(row[0] or 0)


async def _daily(session: AsyncSession, slo: SloTarget, since: datetime) -> list[dict[str, Any]]:
    if slo.kind == "check" and slo.check_id:
        day = func.date_trunc("day", SyntheticResult.checked_at)
        rows = (await session.execute(
            select(day, func.count(), func.sum(case((SyntheticResult.status != "down", 1), else_=0)))
            .where(SyntheticResult.check_id == slo.check_id, SyntheticResult.checked_at >= since)
            .group_by(day).order_by(day)
        )).all()
        return [{"date": d.date().isoformat(), "sli": round(float(g or 0) / t * 100, 3) if t else None}
                for d, t, g in rows]
    day = func.date_trunc("day", SiteLogWindow.window_start)
    rows = (await session.execute(
        select(day, func.sum(SiteLogWindow.requests), func.sum(SiteLogWindow.status_5xx))
        .where(*_site_filter(slo, since)).group_by(day).order_by(day)
    )).all()
    return [{"date": d.date().isoformat(),
             "sli": round((float(t) - float(b or 0)) / float(t) * 100, 3) if t else None}
            for d, t, b in rows]


async def evaluate(session: AsyncSession, slo: SloTarget) -> dict[str, Any]:
    """Everything the SLO page and the reports show for one objective."""
    now = datetime.now(timezone.utc)
    since = now - timedelta(days=max(1, slo.window_days or 30))
    hour = now - timedelta(hours=1)

    if slo.kind == "check" and slo.check_id:
        good, total = await _check_counts(session, slo.check_id, since)
        good_1h, total_1h = await _check_counts(session, slo.check_id, hour)
    elif slo.kind == "site" and slo.site:
        good, total = await _site_counts(session, slo, since)
        good_1h, total_1h = await _site_counts(session, slo, hour)
    else:
        good = total = good_1h = total_1h = 0.0

    availability = budget(good, total, slo.objective_percent)
    burn = burn_rate(good_1h, total_1h, slo.objective_percent)
    out: dict[str, Any] = {
        **availability,
        "burn_rate_1h": burn,
        "fast_burn": bool(burn is not None and burn >= FAST_BURN),
        "latency": None,
        "daily": await _daily(session, slo, since),
    }
    if slo.kind == "site" and slo.site and slo.latency_ms:
        lat_good, lat_total = await _site_latency_counts(session, slo, since)
        out["latency"] = budget(lat_good, lat_total, slo.objective_percent)
        # The objective is met only if both halves are.
        if _STATUS_RANK[out["latency"]["status"]] > _STATUS_RANK[out["status"]]:
            out["status"] = out["latency"]["status"]
    return out
