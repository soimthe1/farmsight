"""Data retention: keep `retention.days` of history, delete everything older.

Runs once at collector start and then daily. Two stores hold history:

  * InfluxDB (the metrics) - given a database retention period, which Influx
    then enforces itself. One HTTP call; nothing to sweep.
  * PostgreSQL (incidents, findings, timeline, reports, ...) - swept here.

What is never deleted, however old: the configuration (nodes, clusters,
credentials, sites, pools, applications), incidents still open, and the one
most recent config snapshot and state event per node - drift detection and
uptime need a starting point, and dropping it would make an unchanged server
look changed and a healthy one look unknown.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

import structlog
from sqlalchemy import and_, delete, func, select

from app.core.config import settings
from app.db.models import (
    AppException, SyntheticResult,
    AppDependency, AssistantExchange, AuditLog, ConfigSnapshot, Finding, Incident,
    IncidentStatus, MaintenanceWindow, NodeStateEvent, Report, SiteLogWindow, SlowRequest,
    TimelineEvent, UrlStat,
)
from app.db.session import SessionLocal
from app.storage.influx import influx

log = structlog.get_logger(__name__)


def _older_than_latest_per_node(model, ts_col, cutoff):
    """Rows before the cutoff that are not their node's newest row."""
    newest = (select(model.node_id, func.max(ts_col).label("ts"))
              .group_by(model.node_id).subquery())
    keep = select(model.id).join(newest, and_(model.node_id == newest.c.node_id, ts_col == newest.c.ts))
    return delete(model).where(ts_col < cutoff, model.id.not_in(keep))


async def apply() -> dict[str, int]:
    days = settings.retention.days
    cutoff = datetime.now(timezone.utc) - timedelta(days=days)
    removed: dict[str, int] = {}

    statements = {
        "findings": delete(Finding).where(Finding.detected_at < cutoff),
        # Closed incidents only; their findings are gone above or orphaned (SET NULL).
        "incidents": delete(Incident).where(
            Incident.opened_at < cutoff,
            Incident.status.not_in([IncidentStatus.open, IncidentStatus.acknowledged,
                                    IncidentStatus.suppressed])),
        "timeline_events": delete(TimelineEvent).where(TimelineEvent.occurred_at < cutoff),
        "reports": delete(Report).where(Report.generated_at < cutoff),
        "assistant_exchanges": delete(AssistantExchange).where(AssistantExchange.created_at < cutoff),
        "audit_log": delete(AuditLog).where(AuditLog.created_at < cutoff),
        "maintenance_windows": delete(MaintenanceWindow).where(MaintenanceWindow.ends_at < cutoff),
        "slow_requests": delete(SlowRequest).where(SlowRequest.observed_at < cutoff),
        "url_stats": delete(UrlStat).where(UrlStat.window_start < cutoff),
        "site_log_windows": delete(SiteLogWindow).where(SiteLogWindow.window_start < cutoff),
        "dependencies_not_seen": delete(AppDependency).where(AppDependency.last_seen < cutoff),
        "synthetic_results": delete(SyntheticResult).where(SyntheticResult.checked_at < cutoff),
        "app_exceptions_not_seen": delete(AppException).where(AppException.last_seen < cutoff),
        "config_snapshots": _older_than_latest_per_node(ConfigSnapshot, ConfigSnapshot.captured_at, cutoff),
        "node_state_events": _older_than_latest_per_node(NodeStateEvent, NodeStateEvent.occurred_at, cutoff),
    }
    async with SessionLocal() as session:
        for name, stmt in statements.items():
            result = await session.execute(stmt)
            removed[name] = result.rowcount or 0
        await session.commit()

    influx_ok = await influx.set_retention(days)
    log.info("retention_applied", days=days, cutoff=cutoff.isoformat(),
             influx_retention_set=influx_ok, removed={k: v for k, v in removed.items() if v})
    return removed
