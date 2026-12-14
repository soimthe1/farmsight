"""Unhandled exceptions, grouped, from the event log IIS already writes.

An APM agent earns its keep on errors by telling you three things: which
exception, where in the code, and how often since it first appeared. All three
are already on every IIS server. ASP.NET writes event 1309 for each unhandled
exception, with the type, message, request URL and stack; the CLR writes 1026
when one kills the worker process; the ASP.NET Core Module writes its own
errors for .NET Core apps that fail to start or crash. This module turns those
into groups - one row per distinct bug - over WinRM, with nothing installed.

The parsing is pure and lives at the top so it can be tested against real
message text; persistence is the one async function at the bottom.
"""
from __future__ import annotations

import hashlib
import re
from datetime import datetime, timedelta, timezone
from typing import Any
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models import AppException

ANCM_PROVIDERS = ("IIS AspNetCore Module V2", "IIS AspNetCore Module")

# Exceptions that only ever wrap the real one. When the message names more than
# one type, the first that is not one of these is the bug.
_WRAPPERS = {
    "HttpUnhandledException", "System.Web.HttpUnhandledException",
    "TargetInvocationException", "System.Reflection.TargetInvocationException",
    "AggregateException", "System.AggregateException",
}

_FIELD = {
    "type": re.compile(r"^\s*Exception type:\s*(.+?)\s*$", re.M),
    "message": re.compile(r"^\s*Exception message:\s*(.+?)\s*$", re.M),
    "vpath": re.compile(r"^\s*Application Virtual Path:\s*(.+?)\s*$", re.M),
    "account": re.compile(r"^\s*Account name:\s*IIS APPPOOL\\(.+?)\s*$", re.M | re.I),
    "url": re.compile(r"^\s*Request URL:\s*(.+?)\s*$", re.M),
    "clr_type": re.compile(r"^\s*Exception Info:\s*(.+?)\s*$", re.M),
}
_APP_DOMAIN = re.compile(r"/LM/W3SVC/(\d+)/ROOT(/[^\s'\"-]*)?", re.I)
_FRAME = re.compile(r"^\s*at\s+(.+?)\s*$", re.M)

# Frame noise that changes between builds of the same code: file paths and
# line numbers, compiler-generated closure and state-machine names.
_FRAME_NOISE = [
    (re.compile(r"\s+in\s+.+?(:line\s+\d+)?$"), ""),
    (re.compile(r"<>c__DisplayClass\d+(_\d+)?"), "<>c"),
    (re.compile(r"b__\d+(_\d+)?"), "b__"),
    (re.compile(r"d__\d+"), "d__"),
    (re.compile(r"`\d+"), ""),
]


def _first(pattern: re.Pattern[str], text: str) -> str | None:
    m = pattern.search(text)
    return m.group(1).strip() if m else None


def _normalise_frame(frame: str) -> str:
    out = frame
    for pattern, repl in _FRAME_NOISE:
        out = pattern.sub(repl, out)
    return out.strip()


def _top_frame(frames: list[str]) -> str | None:
    """The first frame in the application's own code, which is where somebody
    starts reading. Framework frames are only shown when there is nothing else."""
    for f in frames:
        if not f.startswith(("System.", "Microsoft.", "Owin.", "lambda_method")):
            return f[:500]
    return frames[0][:500] if frames else None


def parse_event(event: dict[str, Any]) -> dict[str, Any] | None:
    """One Windows event in, one exception occurrence out - or None when the
    event is not an application exception (most events are not)."""
    try:
        event_id = int(event.get("id"))
    except (TypeError, ValueError):
        return None
    provider = str(event.get("provider") or "")
    message = str(event.get("message") or "")

    if event_id == 1309:
        source = "aspnet"
        types = [t.strip() for t in _FIELD["type"].findall(message)]
        exc_type = next((t for t in types if t not in _WRAPPERS), types[0] if types else None)
        exc_message = _first(_FIELD["message"], message)
    elif event_id == 1026 and "w3wp" in message.lower():
        source = "clr_crash"
        exc_type = _first(_FIELD["clr_type"], message)
        exc_message = "The worker process was terminated by this unhandled exception."
    elif provider in ANCM_PROVIDERS:
        source = "aspnetcore"
        exc_type = f"ASP.NET Core Module event {event_id}"
        exc_message = (message.strip().splitlines() or [""])[0][:1000]
    else:
        return None

    if not exc_type:
        exc_type = "Unknown exception"
    # A CLR type line can carry the message after a colon; keep the type only.
    exc_type = exc_type.split(" : ")[0].strip()[:300]

    domain = _APP_DOMAIN.search(message)
    site_id = int(domain.group(1)) if domain else None
    app_path = _first(_FIELD["vpath"], message)
    if not app_path and domain:
        app_path = domain.group(2) or "/"

    frames = [f for f in _FRAME.findall(message)][:50]
    normalised = [_normalise_frame(f) for f in frames[:5]]
    signature = hashlib.sha256(
        "|".join([source, exc_type, (app_path or "").lower(), str(site_id or ""), *normalised])
        .encode("utf-8")
    ).hexdigest()

    occurred = _as_utc(event.get("time"))
    return {
        "signature": signature,
        "source": source,
        "exception_type": exc_type,
        "message": (exc_message or "")[:4000] or None,
        "app_path": (app_path or None) and app_path[:500],
        "site_id_iis": site_id,
        "app_pool": ((_first(_FIELD["account"], message) or "")[:255] or None),
        "request_url": ((_first(_FIELD["url"], message) or "")[:2000] or None),
        "top_frame": _top_frame(frames),
        "stack": "\n".join(f"at {f}" for f in frames) or None,
        "occurred_at": occurred,
    }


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


def bursts(events: list[dict[str, Any]], threshold: int) -> list[dict[str, Any]]:
    """Exception groups at or over `threshold` occurrences in this payload.

    The payload is one event-log lookback (ten minutes by default), so this is
    a rate, and it is what the detection rule fires on - the grouping table is
    history, this is "right now"."""
    counts: dict[tuple[str, str | None], dict[str, Any]] = {}
    for e in events or []:
        parsed = parse_event(e)
        if not parsed or parsed["source"] != "aspnet":
            continue
        key = (parsed["exception_type"], parsed["app_path"])
        entry = counts.setdefault(key, {**parsed, "count": 0})
        entry["count"] += 1
    return sorted((v for v in counts.values() if v["count"] >= threshold),
                  key=lambda v: -v["count"])


async def record(session: AsyncSession, node_id: UUID, events: list[dict[str, Any]]) -> int:
    """Fold this cycle's exception events into their groups. Returns how many
    new occurrences were counted.

    The script re-reports a ten-minute lookback every cycle, so the same event
    arrives many times. An occurrence counts only if it is newer than the
    group's last_seen, which makes re-reporting free without a second table
    of event fingerprints."""
    parsed = [p for p in (parse_event(e) for e in events or []) if p and p["occurred_at"]]
    if not parsed:
        return 0

    by_sig: dict[str, list[dict[str, Any]]] = {}
    for p in parsed:
        by_sig.setdefault(p["signature"], []).append(p)

    counted = 0
    horizon = datetime.now(timezone.utc) - timedelta(days=7)
    for sig, occurrences in by_sig.items():
        occurrences.sort(key=lambda p: p["occurred_at"])
        row = (await session.execute(
            select(AppException).where(AppException.node_id == node_id,
                                       AppException.signature == sig)
        )).scalar_one_or_none()
        if row is None:
            row = AppException(node_id=node_id, signature=sig, count=0, hourly={},
                               first_seen=occurrences[0]["occurred_at"],
                               last_seen=occurrences[0]["occurred_at"] - timedelta(microseconds=1))
            session.add(row)
        last = row.last_seen if row.last_seen.tzinfo else row.last_seen.replace(tzinfo=timezone.utc)
        fresh = [p for p in occurrences if p["occurred_at"] > last]
        if not fresh:
            continue

        hourly = {k: v for k, v in (row.hourly or {}).items()
                  if (_as_utc(k + ":00:00+00:00") or horizon) >= horizon}
        for p in fresh:
            bucket = p["occurred_at"].strftime("%Y-%m-%dT%H")
            hourly[bucket] = hourly.get(bucket, 0) + 1
        latest = fresh[-1]
        row.hourly = hourly
        row.count = (row.count or 0) + len(fresh)
        row.last_seen = latest["occurred_at"]
        for field in ("source", "exception_type", "message", "app_path", "site_id_iis",
                      "app_pool", "request_url", "top_frame", "stack"):
            value = latest.get(field)
            if value is not None:
                setattr(row, field, value.replace("\x00", "") if isinstance(value, str) else value)
        counted += len(fresh)
    return counted
