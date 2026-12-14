"""What is wrong with the monitoring itself, and where to fix it.

Every fact here was already known somewhere - a log line, a JSON column, a
startup warning, a probe result - but spread across five places, most of them
only readable from a shell on the server. This turns them into one list an
administrator can work down: what, where, and what to change.
"""
from __future__ import annotations

import json
import os
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from app.core import winrm_hints
from app.core.config import Settings, check_setting_coherence

LOG_SERVICES = ("api", "collector")
_TAIL_BYTES = 2 * 1024 * 1024


def _ago(seconds: float) -> str:
    if seconds >= 2 * 86400:
        return f"{int(seconds // 86400)} days"
    if seconds >= 2 * 3600:
        return f"{int(seconds // 3600)} hours"
    return f"{int(seconds // 60)} min"


def _problem(severity: str, area: str, where: str, title: str,
             detail: str | None = None, fix: str | None = None, link: str | None = None,
             hint: dict | None = None) -> dict:
    return {"severity": severity, "area": area, "where": where, "title": title,
            "detail": detail, "fix": fix, "link": link, "hint": hint}


def _node_problem(severity: str, where: str, title: str, error: str | None, link: str) -> dict:
    """Node problems carry the same structured remediation the node page shows."""
    hint = winrm_hints.hint_for(error)
    return _problem(severity, "node", where, title, error, hint["fix"], link, hint)


# --------------------------------------------------------------------------- #
def build_problems(
    *, cfg: Settings, services: list[Any], node_health: list[Any], nodes: list[Any],
    runs: list[Any], collector_alive: bool | None, log_dir: Path, log_writable: bool,
) -> list[dict]:
    out: list[dict] = []
    c = cfg.collection

    # --- the collector process ------------------------------------------- #
    last = runs[0] if runs else None
    now = datetime.now(timezone.utc)
    if collector_alive is False:
        out.append(_problem(
            "critical", "collector", "collector container",
            "No collector process is running",
            "Nothing holds the collector lock in PostgreSQL, so no node is being polled. "
            "Every screen is showing old data.",
            "docker compose -f docker-compose.prod.yaml up -d collector, then check its log below.",
            link="#logs",
        ))
    if last is not None:
        started = last.started_at if last.started_at.tzinfo else last.started_at.replace(tzinfo=timezone.utc)
        age = (now - started).total_seconds()
        if age > max(180, 6 * c.metrics_interval_seconds):
            out.append(_problem(
                "critical", "collector", "collector container",
                f"Last collection cycle was {_ago(age)} ago",
                f"Cycles are due every {c.metrics_interval_seconds}s.",
                "Check the collector log for cycle_failed / unhandled exceptions.", link="#logs"))
        if last.error:
            out.append(_problem(
                "critical", "collector", f"cycle #{last.cycle}", "Last collection cycle failed",
                last.error[:500], "See the collector log for the traceback.",
                link="#logs"))
        if len(runs) >= 5:
            light = [r for r in runs if not r.heavy]
            slow = [r for r in light if r.duration_seconds > c.metrics_interval_seconds]
            if len(slow) >= max(2, len(light) // 3):
                out.append(_problem(
                    "warning", "collector", "collection cadence",
                    f"{len(slow)} of the last {len(light)} cycles took longer than the "
                    f"{c.metrics_interval_seconds}s interval",
                    "Overrunning cycles are skipped, so graphs have gaps and detection runs less often.",
                    "Raise collection.max_parallel_nodes, or find the slow node below (slowest stage)."))
    elif collector_alive is not False:
        out.append(_problem("warning", "collector", "collector container",
                            "No collection cycle recorded yet",
                            fix="Check the collector container is up and at least one node is enabled."))

    # --- dependencies ---------------------------------------------------- #
    for s in services:
        if s.enabled and s.reachable is False:
            out.append(_problem(
                "critical", "service", s.label, f"{s.label} is unreachable",
                s.error, f"Check {s.endpoint or s.key} is up and reachable from the API container."))

    # --- nodes ------------------------------------------------------------ #
    probes = {n.id: n for n in node_health}
    need = max(1, c.unreachable_after_failures)
    for node in nodes:
        if not node.enabled:
            continue
        where = node.hostname
        link = f"/nodes?node={node.id}"
        lc = node.last_collection or {}
        probe = probes.get(node.id)
        streak = int(lc.get("failure_streak") or 0)
        state = getattr(node.state, "value", node.state)

        if probe is not None and probe.dns_error:
            out.append(_node_problem("critical", where, "Hostname does not resolve from the monitor",
                                     f"name or service not known: {probe.dns_error}", link))
        elif probe is not None and probe.reachable is False:
            out.append(_node_problem("critical", where,
                                     f"WinRM port {probe.port} not reachable from the monitor",
                                     probe.probe_error, link))
        elif state == "unreachable":
            out.append(_node_problem("critical", where,
                                     f"Collection failing ({streak} cycles in a row)",
                                     lc.get("error") or node.last_error, link))
        elif 0 < streak < need:
            out.append(_node_problem("warning", where,
                                     "Collection failed on the last cycle (not yet counted as an outage)",
                                     lc.get("error"), link))

        # Flapping: fails, recovers, fails. Name the commonest reason and say
        # whether only the 5-minute inventory cycle is affected - that one
        # fact separates "node too big for its budget" from "network drops".
        hour_ago = (now - timedelta(hours=1)).isoformat()
        recent = [f for f in lc.get("failures") or [] if f.get("at", "") > hour_ago]
        if len(recent) >= 2 and state != "unreachable":
            reason, count = Counter(f.get("error") or "unknown" for f in recent).most_common(1)[0]
            heavy_only = all(f.get("heavy") for f in recent)
            p = _node_problem(
                "warning", where,
                f"Intermittent: {len(recent)} failed collections in the last hour"
                + (" - inventory cycle only" if heavy_only else ""),
                f"Most common ({count}x): {reason}", link)
            if heavy_only:
                p["fix"] = ("The 20-second cycles succeed; only the 5-minute inventory cycle fails, so "
                            "the node is reachable but too large to inventory in time. Raise "
                            f"collection.inventory_cycle_budget_seconds (now {c.inventory_cycle_budget_seconds}s).")
            out.append(p)

        if node.last_seen is None and state != "unreachable":
            out.append(_problem("warning", "node", where, "Never collected successfully",
                                fix="Wait one cycle, or run Setup -> Test connection.", link=link))
        if not lc.get("ok"):
            continue

        skipped, truncated = lc.get("skipped") or [], lc.get("truncated") or {}
        if skipped or truncated:
            stages = sorted(set(skipped) | set(truncated))
            which = ("inventory_cycle_budget_seconds" if lc.get("heavy")
                     else "node_cycle_budget_seconds")
            p = _node_problem(
                "warning", where, "Partial data - collection hit its time limit",
                "Partial collection. Missing or cut short: " + ", ".join(
                    f"{s} ({truncated[s]})" if s in truncated else s for s in stages), link)
            p["fix"] = (f"Raise collection.{which} (now {lc.get('budget_s')}s). "
                        f"Slowest stage: {lc.get('slowest_stage')} ({lc.get('slowest_ms')} ms).")
            out.append(p)
        elif lc.get("budget_s") and lc.get("duration_ms", 0) > 0.8 * lc["budget_s"] * 1000:
            out.append(_problem(
                "warning", "node", where,
                f"Collection uses {round(lc['duration_ms'] / 10 / lc['budget_s'])}% of its time budget",
                f"Slowest stage: {lc.get('slowest_stage')} ({lc.get('slowest_ms')} ms).",
                "Close to dropping data; raise the budget before it does.", link))

        errs = lc.get("script_errors") or []
        if errs:
            by_stage = Counter(e["stage"] for e in errs)
            p = _node_problem(
                "warning", where,
                f"{lc.get('script_error_count', len(errs))} collection errors on the node "
                f"({', '.join(sorted(by_stage))})",
                "Collection stage errors (" + ", ".join(sorted(by_stage)) + "). "
                + " | ".join(f"{e['stage']}: {e['message']}" for e in errs[:3]), link)
            out.append(p)

    # --- configuration --------------------------------------------------- #
    for message in check_setting_coherence(cfg):
        out.append(_problem("warning", "config", "config/config*.yaml", "Settings work against each other",
                            message, "Adjust the two values named so they agree."))

    # --- logging ---------------------------------------------------------- #
    if cfg.logging.enabled and not log_writable:
        out.append(_problem(
            "warning", "logging", str(log_dir), "Log files are not being written",
            "The log directory is missing or not writable from the API container.",
            "Check the ./logs:/logs volume exists and is writable (on SELinux hosts add :z)."))
    for service in LOG_SERVICES:
        top = recent_error_events(log_dir, service, minutes=60)
        if top:
            total = sum(top.values())
            out.append(_problem(
                "info", "logging", f"{service}.log", f"{total} errors/warnings in the last hour",
                ", ".join(f"{e} x{n}" for e, n in top.most_common(5)),
                "Open the log viewer below, filter by level.", link="#logs"))

    order = {"critical": 0, "warning": 1, "info": 2}
    out.sort(key=lambda p: (order.get(p["severity"], 9), p["area"], p["where"]))
    return out


# --------------------------------------------------------------------------- #
# Logs
# --------------------------------------------------------------------------- #
def log_path(log_dir: Path, service: str) -> Path:
    if service not in LOG_SERVICES:  # never a caller-supplied path
        raise ValueError(service)
    return log_dir / f"{service}.log"


def log_dir_writable(log_dir: Path) -> bool:
    return log_dir.is_dir() and os.access(log_dir, os.W_OK)


def tail_lines(path: Path, limit: int) -> list[str]:
    if not path.is_file():
        return []
    with path.open("rb") as fh:
        fh.seek(0, os.SEEK_END)
        size = fh.tell()
        fh.seek(max(0, size - _TAIL_BYTES))
        data = fh.read().decode("utf-8", errors="replace")
    lines = data.splitlines()
    if size > _TAIL_BYTES:
        lines = lines[1:]  # first one is probably cut in half
    return lines[-limit:]


def parse_line(line: str) -> dict:
    try:
        doc = json.loads(line)
        if isinstance(doc, dict):
            return {
                "timestamp": doc.get("timestamp"),
                "level": str(doc.get("level") or "info").lower(),
                "event": doc.get("event"),
                "text": line,
            }
    except ValueError:
        pass
    low = line.lower()
    level = next((lv for lv in ("critical", "error", "warning") if lv in low), "info")
    return {"timestamp": None, "level": level, "event": None, "text": line}


_RANK = {"debug": 0, "info": 1, "warning": 2, "error": 3, "critical": 4}


def read_log(log_dir: Path, service: str, *, lines: int, min_level: str, q: str | None) -> list[dict]:
    want = _RANK.get(min_level, 0)
    needle = (q or "").lower()
    # Read more than asked so a level filter still fills the page.
    out = [parse_line(x) for x in tail_lines(log_path(log_dir, service), lines * 20 if want or needle else lines)]
    out = [e for e in out if _RANK.get(e["level"], 1) >= want and (not needle or needle in e["text"].lower())]
    return out[-lines:]


def recent_error_events(log_dir: Path, service: str, *, minutes: int) -> Counter:
    cutoff = datetime.now(timezone.utc) - timedelta(minutes=minutes)
    top: Counter = Counter()
    for e in read_log(log_dir, service, lines=2000, min_level="warning", q=None):
        ts = e["timestamp"]
        try:
            when = datetime.fromisoformat(str(ts).replace("Z", "+00:00")) if ts else None
        except ValueError:
            when = None
        if when is not None and when.tzinfo is None:
            when = when.replace(tzinfo=timezone.utc)
        if when is None or when < cutoff:
            continue
        top[e["event"] or "unstructured"] += 1
    return top
