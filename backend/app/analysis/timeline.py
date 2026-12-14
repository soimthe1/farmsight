"""Writing to the timeline.

Everything that wants to record something on a node's history goes through
here, so dedup and fingerprinting are decided in one place rather than at each
call site. The rule is simple: a caller describes what happened, and this
module decides whether it is new.

Why dedup matters here more than usual: the collector asks every node for the
last ten minutes of Windows events on every twenty-second cycle, so each event
is genuinely reported about thirty times. Storing thirty copies would make the
timeline unreadable and the "what changed before 14:22" question unanswerable,
which is the entire reason the table exists.
"""
from __future__ import annotations

import hashlib
from datetime import datetime, timezone
from typing import Any, Iterable
from uuid import UUID

import structlog
from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models import TimelineEvent, TimelineKind

log = structlog.get_logger(__name__)

# Windows events that mean an application pool restarted, and what each one is
# actually telling you. Sourced from the WAS and W3SVC-WP providers; the ids
# are stable across Windows Server versions.
POOL_RECYCLE_EVENTS: dict[int, tuple[str, str]] = {
    5074: ("scheduled", "A worker process was shut down at its scheduled recycle time."),
    5076: ("memory", "A worker process exceeded its private memory limit and was recycled."),
    5077: ("memory", "A worker process exceeded its virtual memory limit and was recycled."),
    5078: ("requests", "A worker process reached its request limit and was recycled."),
    5079: ("config", "A configuration change caused the application pool to recycle."),
    5080: ("manual", "An administrator recycled the application pool."),
    5117: ("rapid_fail", "The application pool was disabled by rapid-fail protection."),
    5186: ("idle", "A worker process was shut down after the idle timeout elapsed."),
    5011: ("crash", "A worker process terminated unexpectedly."),
    5013: ("crash", "A worker process failed to respond to a ping and was terminated."),
}

# A recycle that is routine versus one worth looking at. Idle and scheduled
# restarts are IIS working as configured; a crash or rapid-fail stop is not.
_RECYCLE_SEVERITY = {
    "scheduled": "info", "idle": "info", "requests": "info", "manual": "info",
    "config": "warning", "memory": "warning",
    "crash": "critical", "rapid_fail": "critical",
}


def fingerprint(*parts: Any) -> str:
    """Stable identity for one occurrence.

    Time is included at second resolution: the same Windows event re-reported
    thirty times carries the same TimeCreated, so it collapses, while two
    genuine recycles a second apart stay separate.
    """
    raw = "|".join("" if p is None else str(p) for p in parts)
    return hashlib.sha256(raw.encode("utf-8", errors="replace")).hexdigest()[:48]


def _as_utc(value: Any) -> datetime | None:
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


async def record(session: AsyncSession, events: Iterable[dict[str, Any]]) -> int:
    """Insert timeline rows, skipping any already present.

    ON CONFLICT DO NOTHING against the fingerprint index rather than a
    read-then-write: the collector runs every twenty seconds across every node
    in parallel, and a check-then-insert would race with itself and fail on the
    unique constraint under exactly the load this is built for.
    """
    rows = [e for e in events if e.get("fingerprint") and e.get("occurred_at")]
    if not rows:
        return 0
    stmt = pg_insert(TimelineEvent).values(rows)
    stmt = stmt.on_conflict_do_nothing(index_elements=[TimelineEvent.fingerprint])
    result = await session.execute(stmt)
    return int(result.rowcount or 0)


def from_windows_events(node_id: UUID, hostname: str,
                        raw_events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Turn the node's Windows event payload into timeline rows.

    A pool recycle is classified rather than passed through: "Event 5186" means
    nothing to most readers, while "idle timeout - a worker process shut down
    after the idle timeout elapsed" is the answer they came for.
    """
    out: list[dict[str, Any]] = []
    for e in raw_events or []:
        occurred = _as_utc(e.get("time"))
        if occurred is None:
            continue
        event_id = e.get("id")
        provider = str(e.get("provider") or "")
        message = str(e.get("message") or "").strip()

        try:
            event_id_int = int(event_id)
        except (TypeError, ValueError):
            event_id_int = -1

        recycle = POOL_RECYCLE_EVENTS.get(event_id_int)
        if recycle:
            reason, explanation = recycle
            kind = TimelineKind.pool_recycle
            severity = _RECYCLE_SEVERITY.get(reason, "info")
            title = f"Application pool recycled - {reason.replace('_', ' ')}"
            evidence = {"event_id": event_id_int, "reason": reason,
                        "explanation": explanation, "provider": provider}
        else:
            kind = TimelineKind.windows_event
            level = str(e.get("level") or "").lower()
            severity = ("critical" if level in ("critical", "error")
                        else "warning" if level == "warning" else "info")
            title = f"{provider or 'Windows'} event {event_id_int if event_id_int >= 0 else '?'}"
            evidence = {"event_id": event_id_int, "provider": provider, "level": e.get("level")}

        out.append({
            "node_id": node_id,
            "occurred_at": occurred,
            "kind": kind,
            "severity": severity,
            "source": provider or "Windows",
            "title_en": title[:400],
            "detail": message[:4000] or None,
            "evidence": evidence,
            "entity_name": _pool_from_message(message),
            # The node, the event id and the exact moment identify an
            # occurrence; the message is excluded because Windows sometimes
            # localises or pads it between reads of the same record.
            "fingerprint": fingerprint(hostname, "winevent", event_id_int, occurred.isoformat()),
        })
    return out


def _pool_from_message(message: str) -> str | None:
    """WAS messages name the pool in quotes: 'DefaultAppPool'."""
    if "'" not in message:
        return None
    start = message.find("'")
    end = message.find("'", start + 1)
    if end <= start:
        return None
    candidate = message[start + 1:end].strip()
    return candidate[:255] or None


def state_change(node_id: UUID, hostname: str, state: str,
                 occurred_at: datetime, reason: str | None = None) -> dict[str, Any]:
    severity = {"healthy": "info", "degraded": "warning",
                "unreachable": "critical", "critical": "critical"}.get(state, "info")
    return {
        "node_id": node_id,
        "occurred_at": occurred_at,
        "kind": TimelineKind.state_change,
        "severity": severity,
        "source": "farmsight",
        "title_en": f"Node became {state}",
        "detail": reason,
        "evidence": {"state": state},
        "entity_name": hostname,
        "fingerprint": fingerprint(hostname, "state", state, occurred_at.isoformat()),
    }


def config_change(node_id: UUID, hostname: str, occurred_at: datetime,
                  summary: str, changes: list[dict[str, Any]], sha: str) -> dict[str, Any]:
    return {
        "node_id": node_id,
        "occurred_at": occurred_at,
        "kind": TimelineKind.config_change,
        "severity": "warning",
        "source": "applicationHost.config",
        "title_en": summary[:400],
        "detail": None,
        "evidence": {"changes": changes[:40], "sha256": sha},
        "entity_name": hostname,
        "fingerprint": fingerprint(hostname, "config", sha),
    }


def deployment(node_id: UUID, hostname: str, occurred_at: datetime,
               site: str, path: str, app_pool: str | None,
               assemblies: list[dict[str, Any]]) -> dict[str, Any]:
    """A publish, inferred from the newest write under the application.

    There is no deployment API to subscribe to on an air-gapped estate and no
    build server this monitor can see. What there is, on every web server, is
    a bin folder whose files get a new timestamp the moment somebody
    publishes. That is not a deployment record, it is evidence of one - but
    it is enough to put a marker on the timeline at 14:02, which is what
    makes "the errors started at 14:05" a sentence with an answer in it.
    """
    app = f"{site}{path}" if path and path != "/" else site
    return {
        "node_id": node_id,
        "occurred_at": occurred_at,
        "kind": TimelineKind.deployment,
        "severity": "info",
        "source": "filesystem",
        "title_en": f"Deployment detected: {app}"[:400],
        "title_ar": f"تم رصد نشر: {app}"[:400],
        "detail": None,
        "evidence": {
            "site": site, "path": path, "app_pool": app_pool,
            "assemblies": assemblies[:5],
        },
        "entity_name": app,
        "fingerprint": fingerprint(hostname, "deploy", app, occurred_at.isoformat()),
    }


def incident_event(node_hostname: str | None, node_id: UUID | None, occurred_at: datetime,
                   title: str, severity: str, correlation_key: str,
                   opened: bool) -> dict[str, Any]:
    return {
        "node_id": node_id,
        "occurred_at": occurred_at,
        "kind": TimelineKind.incident,
        "severity": severity if opened else "info",
        "source": "farmsight",
        "title_en": (f"Incident opened: {title}" if opened else f"Incident resolved: {title}")[:400],
        "detail": None,
        "evidence": {"correlation_key": correlation_key, "opened": opened},
        "entity_name": node_hostname,
        "fingerprint": fingerprint(node_hostname, "incident", correlation_key,
                                   "open" if opened else "resolved", occurred_at.isoformat()),
    }


async def window(session: AsyncSession, *, node_id: UUID | None = None,
                 since: datetime | None = None, until: datetime | None = None,
                 kinds: list[TimelineKind] | None = None,
                 limit: int = 200) -> list[TimelineEvent]:
    """Read a slice of history, newest first."""
    stmt = select(TimelineEvent)
    if node_id is not None:
        stmt = stmt.where(TimelineEvent.node_id == node_id)
    if since is not None:
        stmt = stmt.where(TimelineEvent.occurred_at >= since)
    if until is not None:
        stmt = stmt.where(TimelineEvent.occurred_at <= until)
    if kinds:
        stmt = stmt.where(TimelineEvent.kind.in_(kinds))
    stmt = stmt.order_by(TimelineEvent.occurred_at.desc()).limit(min(max(limit, 1), 1000))
    return list((await session.execute(stmt)).scalars().all())
