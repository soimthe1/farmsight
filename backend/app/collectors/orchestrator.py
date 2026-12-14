"""
The collection cycle.

Sequence per tick:
    1. Fan out WinRM collection across nodes, bounded by max_parallel_nodes.
    2. Write normalised metrics to InfluxDB (best effort).
    3. Persist inventory, certificates, timeline events and config to Postgres.
    4. Run tier 1 (rules) and tier 2 (statistical) per node.
    5. Run cross-node asymmetry per cluster - this needs the whole fleet, so it
       happens after the fan-out completes rather than per node.
    6. Correlate into incidents, then enrich with narrative (tier 4).

A slow or dead node cannot stall the cycle: each node has its own budget and
failures become findings rather than exceptions.
"""
from __future__ import annotations

import asyncio
import hashlib
from datetime import datetime, timedelta, timezone
from typing import Any

import structlog
from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.analysis import applications, correlation, drift, memory, rules, statistical, timeline
from app.analysis import exceptions as app_exceptions
from app.analysis import synthetic
from app.collectors.winrm_collector import CollectionResult, MetricPoint, collector
from app.core import notify
from app.core.config import settings
from app.core.crypto import decrypt
from app.db.models import (
    AlertRoute,
    AppDependency,
    AppPool,
    Certificate,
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
    Severity,
    Site,
    SiteLogWindow,
    SlowRequest,
    UrlStat,
    WebApplication,
)
from app.db.session import SessionLocal
from app.llm.narrative import narrative_service
from app.storage import grafana as grafana_annotations
from app.storage.influx import influx

log = structlog.get_logger(__name__)

# Rolling in-memory history for forecasting. Kept here rather than re-queried
# from Influx each cycle because the forecast window is short and the query
# cost per node per minute would dominate the cycle.
_history: dict[str, list[tuple[datetime, float]]] = {}
_HISTORY_LIMIT = 240  # ~80 minutes at a 20s tick


def _remember(key: str, value: float, ts: datetime) -> None:
    series = _history.setdefault(key, [])
    series.append((ts, value))
    if len(series) > _HISTORY_LIMIT:
        del series[: len(series) - _HISTORY_LIMIT]


def _series(key: str, window_minutes: int = 60) -> statistical.TimeSeries | None:
    raw = _history.get(key) or []
    cutoff = datetime.now(timezone.utc) - timedelta(minutes=window_minutes)
    trimmed = [(t, v) for t, v in raw if t >= cutoff]
    if len(trimmed) < 12:
        return None
    return statistical.TimeSeries(
        timestamps=[t for t, _ in trimmed], values=[v for _, v in trimmed]
    )


class Orchestrator:
    def __init__(self) -> None:
        self._cycle = 0
        self._running = False

    async def run_cycle(self, *, full: bool = False) -> dict[str, Any]:
        if self._running:
            log.info("cycle_skipped_overlap")
            return {"skipped": True}

        self._running = True
        self._cycle += 1
        started = datetime.now(timezone.utc)
        # Inventory, config and event log are expensive; only pull them on the
        # slow tick or when explicitly asked for.
        heavy = full or (self._cycle % max(1, settings.collection.inventory_interval_seconds
                                           // settings.collection.metrics_interval_seconds) == 1)

        try:
            async with SessionLocal() as session:
                node_specs = await self._load_nodes(session)
                if not node_specs:
                    # HTTP checks need no registered server, so an estate that
                    # starts with checks alone still gets their incidents.
                    checks_only = {synthetic.CLUSTER_KEY: await synthetic.findings(session)}
                    opened = await self._raise_incidents(session, checks_only, heavy=heavy)
                    await session.commit()
                    return {"nodes": 0, "incidents": len(opened), "note": "No nodes configured yet."}

                all_specs = node_specs
                all_results = results = await self._fan_out(node_specs, heavy=heavy)
                streaks = await self._persist_collection_health(session, node_specs, results, heavy=heavy)
                # A node that failed fewer than unreachable_after_failures
                # cycles in a row sits this cycle out: no state change, no
                # findings. One dropped TCP connection is not an outage.
                need = max(1, settings.collection.unreachable_after_failures)
                held = {r.hostname for r in results if not r.ok and streaks.get(r.hostname, 0) < need}
                if held:
                    log.info("node_failure_debounced", hosts=sorted(held), need=need)
                    node_specs = [s for s in node_specs if s["hostname"] not in held]
                    results = [r for r in results if r.hostname not in held]
                await self._write_metrics(results)
                # Liveness every cycle, inventory only on the heavy one - see
                # _persist_liveness for why these were separated.
                await self._persist_liveness(session, node_specs, results, heavy=heavy)
                await self._persist_events(session, node_specs, results)
                # Slow in-flight requests are read on EVERY cycle, because
                # that is the only cadence at which "what is slow right now"
                # means anything - by the heavy tick the request is gone.
                await self._persist_slow_requests(session, node_specs, results)
                # Per-application counters and the slowness verdict, refreshed
                # on every cycle - the applications themselves are discovered
                # on the heavy tick, but "why is it slow" has to be current.
                await self._persist_app_health(session, node_specs, results)
                if heavy:
                    await self._persist_inventory(session, node_specs, results)

                per_cluster = await self._analyse(session, node_specs, results, heavy=heavy)
                # HTTP checks run on their own schedule (worker.py); their
                # current verdict joins the same incident pipeline here, so a
                # failing URL is correlated, narrated, suppressed by
                # maintenance and notified exactly like a node finding.
                per_cluster[synthetic.CLUSTER_KEY] = await synthetic.findings(session)
                maintenance = await self._active_maintenance(session)
                incidents = await self._raise_incidents(session, per_cluster, maintenance, heavy=heavy)
                await session.commit()

            duration = (datetime.now(timezone.utc) - started).total_seconds()
            log.info(
                "cycle_complete",
                cycle=self._cycle,
                nodes=len(all_specs),
                reachable=sum(1 for r in all_results if r.ok),
                incidents=len(incidents),
                heavy=heavy,
                seconds=round(duration, 2),
            )
            await self._record_run(
                started=started, duration=duration, heavy=heavy,
                specs=all_specs, results=all_results, incidents=len(incidents),
            )
            return {
                "cycle": self._cycle,
                "nodes": len(all_specs),
                "reachable": sum(1 for r in all_results if r.ok),
                "incidents": len(incidents),
                "heavy": heavy,
                "duration_seconds": round(duration, 2),
            }
        except Exception as exc:  # noqa: BLE001
            # A single bad cycle - a constraint violation on a row that will
            # be exactly as bad on the next attempt, a WinRM surprise that
            # slipped past collector-level handling, anything - must not take
            # the whole collector process down. Without this, worker.py's
            # unprotected first call (`await orchestrator.run_cycle(full=True)`)
            # propagates straight out of main(), the process exits non-zero,
            # and `restart: unless-stopped` turns one bad cycle into a
            # permanent crash loop that never recovers on its own, since the
            # same data fails the same way every time. The docstring above
            # already promised "failures become findings, not exceptions" -
            # this is what actually makes that true at the top level, not
            # just per-node inside _fan_out.
            log.error(
                "cycle_failed", cycle=self._cycle, heavy=heavy,
                error_type=type(exc).__name__, error=str(exc),
            )
            # Recorded on its own connection, because the session that failed
            # is already rolled back. A cycle that died is the single most
            # important thing the health page can show, so losing the record
            # of it to the same failure would be the worst possible outcome.
            await self._record_run(
                started=started,
                duration=(datetime.now(timezone.utc) - started).total_seconds(),
                heavy=heavy, specs=[], results=[], incidents=0, error=str(exc),
            )
            return {"cycle": self._cycle, "heavy": heavy, "error": str(exc)}
        finally:
            self._running = False

    async def _record_run(
        self, *, started: datetime, duration: float, heavy: bool,
        specs: list[dict[str, Any]], results: list[CollectionResult],
        incidents: int, error: str | None = None,
    ) -> None:
        """Write one row describing what this cycle actually collected.

        In production the collector is its own container, so nothing it keeps
        in memory can be read by the API that serves the health page. This row
        is the only channel between "the collector is working" and anybody
        being able to see that it is.

        Never allowed to fail the cycle: telemetry about the work is worth
        less than the work.
        """
        collected = {
            "counters": 0, "worker_processes": 0, "live_requests": 0,
            "sites": 0, "pools": 0, "applications": 0, "dependencies": 0,
            "certificates": 0, "events": 0, "log_windows": 0, "configs": 0,
        }
        points = 0
        for r in results:
            if not r.ok:
                continue
            points += len(r.points)
            raw = r.raw or {}
            collected["counters"] += len(raw.get("counters") or {})
            collected["worker_processes"] += len(raw.get("worker") or [])
            collected["live_requests"] += len(raw.get("requests") or [])
            collected["sites"] += len(raw.get("sites") or [])
            collected["pools"] += len(raw.get("pools") or [])
            collected["applications"] += len(raw.get("applications") or [])
            collected["dependencies"] += len(raw.get("dependencies") or [])
            collected["certificates"] += len(raw.get("certificates") or [])
            collected["events"] += len(raw.get("events") or [])
            collected["log_windows"] += len(raw.get("logs") or [])
            collected["configs"] += 1 if (raw.get("config") or {}).get("sha256") else 0

        try:
            async with SessionLocal() as session:
                session.add(CollectionRun(
                    cycle=self._cycle,
                    started_at=started,
                    finished_at=datetime.now(timezone.utc),
                    duration_seconds=round(duration, 3),
                    heavy=heavy,
                    nodes=len(specs),
                    reachable=sum(1 for r in results if r.ok),
                    incidents=incidents,
                    metric_points=points,
                    collected=collected,
                    error=self._pg_safe(error),
                ))
                # Bounded history: enough to show a cadence and a recent
                # failure, not an audit log. The timeline already owns the
                # long-lived narrative.
                cutoff = datetime.now(timezone.utc) - timedelta(days=2)
                await session.execute(
                    delete(CollectionRun).where(CollectionRun.started_at < cutoff)
                )
                await session.commit()
        except Exception as exc:  # noqa: BLE001 - never fail a cycle over telemetry
            log.warning("collection_run_not_recorded", error=str(exc))

    # ------------------------------------------------------------------ #
    async def _load_nodes(self, session: AsyncSession) -> list[dict[str, Any]]:
        stmt = select(Node).where(Node.enabled.is_(True))
        nodes = (await session.execute(stmt)).scalars().all()

        creds = {c.id: c for c in (await session.execute(select(Credential))).scalars().all()}
        clusters = {c.id: c for c in (await session.execute(select(Cluster))).scalars().all()}

        specs: list[dict[str, Any]] = []
        for n in nodes:
            cred = creds.get(n.credential_id) if n.credential_id else None
            if cred is None:
                log.warning("node_missing_credential", host=n.hostname)
                continue
            try:
                password = decrypt(cred.password_encrypted)
            except ValueError as exc:
                log.error("credential_undecryptable", host=n.hostname, error=str(exc))
                continue

            cluster = clusters.get(n.cluster_id) if n.cluster_id else None
            # Shared with the API so a credential that works in the "test
            # connection" dialog works identically on every cycle.
            from app.api.routes import qualify_username
            username = qualify_username(cred.domain, cred.username)
            specs.append({
                "id": str(n.id),
                "hostname": n.hostname,
                "username": username,
                "password": password,
                "winrm_port": n.winrm_port,
                "winrm_use_ssl": n.winrm_use_ssl,
                "winrm_auth": n.winrm_auth,
                "cluster_slug": cluster.slug if cluster else "standalone",
                "cluster_id": str(n.cluster_id) if n.cluster_id else None,
                "collection_mode": n.collection_mode.value,
            })
        return specs

    async def _fan_out(self, specs: list[dict[str, Any]], *, heavy: bool) -> list[CollectionResult]:
        sem = asyncio.Semaphore(settings.collection.max_parallel_nodes)

        async def one(spec: dict[str, Any]) -> CollectionResult:
            async with sem:
                return await collector.collect(
                    spec,
                    include_inventory=heavy,
                    include_config=heavy,
                    include_eventlog=True,
                    # Log analytics rides the heavy tick: parsing the tail of
                    # every site's access log is the most expensive thing the
                    # script does, and per-URL latency does not move usefully
                    # on a 20-second cadence anyway.
                    include_logs=heavy,
                )

        return list(await asyncio.gather(*(one(s) for s in specs)))

    @staticmethod
    def _parse_dt(value: Any) -> datetime | None:
        """Timestamps arrive as ISO strings from PowerShell; a malformed one
        must not abort the cycle for every other node."""
        if isinstance(value, datetime):
            return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
        if not value:
            return None
        try:
            parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        except ValueError:
            return None
        return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)

    @staticmethod
    def _pg_safe(value: Any) -> Any:
        """Postgres' text/JSON types flatly reject any string containing a
        NUL (0x00) byte - a hard wire-protocol limit, not an encoding bug.
        WinRM-sourced text (applicationHost.config's raw body especially,
        which can run to hundreds of KB) can legitimately contain one, and
        when it does, asyncpg raises DataError deep inside a query-invoked
        autoflush, aborting the whole cycle's transaction with nothing
        committed - confirmed by reproducing the exact error class against a
        real Postgres locally. Recurses into dict/list so it also covers the
        JSON columns (AppPool.config_snapshot, Site.bindings), not just plain
        text columns."""
        if isinstance(value, str):
            return value.replace("\x00", "")
        if isinstance(value, dict):
            return {k: Orchestrator._pg_safe(v) for k, v in value.items()}
        if isinstance(value, list):
            return [Orchestrator._pg_safe(v) for v in value]
        return value

    @staticmethod
    def _as_text(value: Any) -> str:
        """Coerce a value destined for a text column into an actual string.

        Belt to the PowerShell braces: collect_node.ps1 now reads the config
        file with [System.IO.File]::ReadAllText so it sends a plain string,
        but it used to use Get-Content -Raw, which returns a PSObject-wrapped
        string whose note properties ConvertTo-Json then serialised - arriving
        here as {"value": "<?xml ...", "ReadCount": 1, "PSDrive": {...}}.
        asyncpg rejected that with 'expected str, got dict' and, because the
        INSERT shared the collection cycle's transaction, the node's sites and
        pools were rolled back with it.

        A remote script is not something this process controls the version of
        - an older node, a partially-updated estate, or a future change can
        all reintroduce the shape - so unwrapping it here means the worst case
        is an oddly-formatted snapshot body rather than a lost inventory.
        """
        if isinstance(value, str):
            return value
        if isinstance(value, dict):
            # The PowerShell-wrapped-string shape, with the text under "value".
            inner = value.get("value")
            if isinstance(inner, str):
                return inner
        if value is None:
            return ""
        return str(value)

    @staticmethod
    def _collection_warning(raw: dict[str, Any], *, inventory_expected: bool) -> str | None:
        """Human-readable summary of a partially-failed collection, or None
        when the collection was actually clean. Goes onto Node.last_error so
        the existing UI surfaces it without a schema change.

        `inventory_expected` must be told, not inferred. This previously read
        `"sites" in raw` to decide whether inventory had been asked for, on the
        assumption that the keys are absent on a metrics-only cycle. They are
        not: collect_node.ps1 initialises `sites` and `pools` as empty arrays in
        every reply it ever sends, so that test was true on every cycle. The
        moment liveness moved to running on all of them, a healthy node was
        stamped "reported no sites and no application pools" every twenty
        seconds - including in the twenty seconds after an inventory cycle had
        just collected them successfully.
        """
        parts: list[str] = []

        errors = raw.get("errors") or []
        if errors:
            stages = ", ".join(sorted({str(e.get("stage") or "?") for e in errors}))
            first = "; ".join(
                f"{e.get('stage')}: {str(e.get('message') or '').strip()[:200]}"
                for e in errors[:3]
            )
            parts.append(f"Collection stage errors ({stages}). {first}")

        # The script stops itself at its deadline and says what it dropped.
        # Without this the UI showed a partial collection as a complete one.
        skipped = raw.get("skipped") or []
        truncated = raw.get("truncated") or {}
        if skipped or truncated:
            detail = [f"{s}: skipped" for s in skipped if s not in truncated]
            detail += [f"{k}: {v}" for k, v in truncated.items()]
            parts.append(
                "Partial collection - the node ran out of its time budget ("
                + "; ".join(detail)
                + "). Raise collection.node_cycle_budget_seconds / inventory_cycle_budget_seconds."
            )

        if inventory_expected and not (raw.get("sites") or raw.get("pools")):
            parts.append(
                "Reachable but reported no sites and no application pools - the IIS PowerShell "
                "provider is most likely unavailable on this node. Install the IIS management "
                "scripting tools: Install-WindowsFeature Web-Scripting-Tools"
            )

        return " | ".join(parts) if parts else None

    async def _write_metrics(self, results: list[CollectionResult]) -> None:
        lines: list[str] = []
        for r in results:
            for p in r.points:
                line = p.to_line_protocol()
                if line:
                    lines.append(line)
        if lines:
            await influx.write(lines)

    # ------------------------------------------------------------------ #
    async def _persist_collection_health(
        self, session: AsyncSession, specs: list[dict[str, Any]], results: list[CollectionResult],
        *, heavy: bool,
    ) -> dict[str, int]:
        """Record how each node's collection went; return failure streaks.

        The streak lives in Postgres, not in memory, so a collector restart
        mid-outage does not reset it and the API can show it.
        """
        by_host = {r.hostname: r for r in results}
        nodes = (await session.execute(
            select(Node).where(Node.hostname.in_([s["hostname"] for s in specs]))
        )).scalars().all()
        streaks: dict[str, int] = {}
        now = datetime.now(timezone.utc).isoformat()
        for node in nodes:
            r = by_host.get(node.hostname)
            if r is None:
                continue
            prev = node.last_collection or {}
            streak = 0 if r.ok else int(prev.get("failure_streak") or 0) + 1
            # Every failure of the last 24h, so a node that drops out and
            # comes back says why, and whether it is only the inventory tick.
            day_ago = (datetime.now(timezone.utc) - timedelta(hours=24)).isoformat()
            failures = [f for f in (prev.get("failures") or []) if f.get("at", "") > day_ago]
            if not r.ok:
                failures = (failures + [{"at": now, "heavy": heavy, "error": (r.error or "")[:300]}])[-50:]
            streaks[node.hostname] = streak
            raw = r.raw or {}
            timings = {k: v for k, v in (raw.get("timings") or {}).items()
                       if k != "total" and isinstance(v, (int, float))}
            slowest = max(timings.items(), key=lambda kv: kv[1], default=(None, None))
            node.last_collection = {
                "at": now,
                "ok": r.ok,
                "heavy": heavy,
                "duration_ms": r.duration_ms,
                "budget_s": (settings.collection.inventory_cycle_budget_seconds if heavy
                             else settings.collection.node_cycle_budget_seconds),
                "error": (r.error or "")[:500] or None,
                "failure_streak": streak,
                "failures": failures,
                "last_ok_at": now if r.ok else prev.get("last_ok_at"),
                "slowest_stage": slowest[0],
                "slowest_ms": slowest[1],
                "timings": timings,
                "skipped": list(raw.get("skipped") or []),
                "truncated": dict(raw.get("truncated") or {}),
                "script_errors": [
                    {"stage": str(e.get("stage") or "?"), "message": str(e.get("message") or "")[:300]}
                    for e in (raw.get("errors") or [])[:8] if isinstance(e, dict)
                ],
                "script_error_count": len(raw.get("errors") or []),
                "counters": len(raw.get("counters") or {}),
            }
        return streaks

    async def _persist_liveness(
        self, session: AsyncSession, specs: list[dict[str, Any]], results: list[CollectionResult],
        *, heavy: bool
    ) -> None:
        """Record whether each node answered - on EVERY cycle, not just heavy ones.

        This used to live inside _persist_inventory, which only runs on the
        inventory cycle (one in fifteen at the shipped intervals). The
        consequence was a column that did not mean what it said: a node
        contacted successfully every 20 seconds still displayed "Last seen:
        Never" and state "Unknown" until an inventory cycle happened to
        succeed - and if those kept failing for an unrelated reason, it stayed
        that way indefinitely while the logs cheerfully reported
        reachable=1 on every pass. Observed exactly that way.

        Liveness is one small UPDATE per node, so running it every cycle costs
        almost nothing and buys three things: "last seen" means last contact,
        an unreachable node is noticed within one metrics interval instead of
        one inventory interval, and the NodeStateEvent trail that uptime is
        computed from gains 20-second resolution rather than five-minute.
        """
        by_host = {r.hostname: r for r in results}
        now = datetime.now(timezone.utc)

        for spec in specs:
            result = by_host.get(spec["hostname"])
            node = (await session.execute(
                select(Node).where(Node.hostname == spec["hostname"])
            )).scalar_one_or_none()
            if node is None:
                continue

            # Captured before any mutation below, so a transition can be
            # recorded regardless of which branch changes it. This is the
            # entire SLA/uptime mechanism - see NodeStateEvent's docstring.
            prev_state = node.state

            if not result or not result.ok:
                node.state = NodeState.unreachable
                node.last_error = self._pg_safe(result.error if result else "no result")
            else:
                node.state = NodeState.healthy
                node.last_seen = now
                warning = self._collection_warning(result.raw, inventory_expected=heavy)
                # An inventory cycle is the only one entitled to say there is
                # nothing wrong with the inventory, so only it may clear the
                # field. A metrics cycle can add what it genuinely saw (stage
                # errors) but must not wipe the last inventory verdict -
                # otherwise a real "no sites collected" problem would show for
                # twenty seconds out of every five minutes and look like a
                # flickering glitch rather than a standing fault.
                if heavy or warning:
                    node.last_error = self._pg_safe(warning)
                system = result.raw.get("system") or {}
                # Cheap, and it means the IIS/OS columns fill in on the first
                # cycle rather than waiting for an inventory pass.
                if system.get("os_caption"):
                    node.os_version = system.get("os_caption")
                if system.get("iis_version"):
                    node.iis_version = system.get("iis_version")
                # Inventory tick only; a metrics cycle has no security block
                # and must not erase the last one.
                if result.raw.get("security"):
                    node.security_facts = self._pg_safe(result.raw.get("security"))

            if node.state != prev_state:
                session.add(NodeStateEvent(node_id=node.id, state=node.state))
                # The same transition, on the timeline, where it can sit
                # alongside the pool recycle and the config change that came
                # with it. NodeStateEvent stays as the uptime ledger.
                await timeline.record(session, [timeline.state_change(
                    node_id=node.id, hostname=node.hostname, state=node.state.value,
                    occurred_at=now, reason=node.last_error,
                )])

    async def _persist_events(
        self, session: AsyncSession, specs: list[dict[str, Any]], results: list[CollectionResult]
    ) -> None:
        """Store the Windows events the node reported.

        Runs on every cycle, not just inventory ones, because that is how often
        they are collected - the script is asked for a ten-minute lookback each
        pass. Dedup by fingerprint is what makes that safe: the same event
        arriving thirty times writes one row.
        """
        by_host = {r.hostname: r for r in results}
        written = 0
        exceptions_counted = 0
        for spec in specs:
            result = by_host.get(spec["hostname"])
            if not result or not result.ok:
                continue
            node = (await session.execute(
                select(Node).where(Node.hostname == spec["hostname"])
            )).scalar_one_or_none()
            if node is None:
                continue
            written += await timeline.record(session, timeline.from_windows_events(
                node.id, node.hostname, result.raw.get("events") or []
            ))
            exceptions_counted += await app_exceptions.record(
                session, node.id, result.raw.get("events") or []
            )
        if written:
            log.info("timeline_events_recorded", count=written)
        if exceptions_counted:
            log.info("app_exceptions_recorded", count=exceptions_counted)

    async def _persist_slow_requests(
        self,
        session: AsyncSession,
        specs: list[dict[str, Any]],
        results: list[CollectionResult],
    ) -> None:
        """Keep the sampled in-flight requests instead of counting them.

        The collector has always read these out of RSCA - the URL, the verb,
        the pipeline stage, how long it has been running - and this method
        used not to exist: the requests were reduced to a count and a maximum,
        written to Influx, and thrown away. A count cannot tell anybody which
        page to open, so the whole point of collecting them was being lost at
        the last step.

        The same long-running request reappears on consecutive cycles, so an
        identical (pool, url, verb, client) seen inside the dedupe window
        updates the existing row's elapsed time rather than inserting a
        fifteenth copy of one slow report.
        """
        by_host = {r.hostname: r for r in results}
        now = datetime.now(timezone.utc)
        dedupe_since = now - timedelta(minutes=10)

        for spec in specs:
            result = by_host.get(spec["hostname"])
            if not result or not result.ok:
                continue
            requests = result.raw.get("requests") or []
            if not requests:
                continue
            node = (await session.execute(
                select(Node).where(Node.hostname == spec["hostname"])
            )).scalar_one_or_none()
            if node is None:
                continue

            recent = {
                (r.app_pool, r.url, r.verb, r.client_ip): r
                for r in (await session.execute(
                    select(SlowRequest)
                    .where(SlowRequest.node_id == node.id)
                    .where(SlowRequest.observed_at >= dedupe_since)
                )).scalars().all()
            }

            # Cap per node per cycle. A pool in meltdown can report hundreds of
            # in-flight requests, and the fiftieth adds nothing a human will
            # read - the counters already carry the magnitude.
            for r in sorted(requests, key=lambda x: int(x.get("elapsed_ms") or 0), reverse=True)[:50]:
                pool = self._pg_safe(r.get("app_pool"))
                url = self._pg_safe(r.get("url"))
                verb = self._pg_safe(r.get("verb"))
                client = self._pg_safe(r.get("client_ip"))
                elapsed = int(r.get("elapsed_ms") or 0)
                existing = recent.get((pool, url, verb, client))
                if existing is not None:
                    # Still running, and now for longer. The row should say how
                    # bad it got, not how bad it was when first noticed.
                    if elapsed > existing.elapsed_ms:
                        existing.elapsed_ms = elapsed
                        existing.pipeline_state = self._pg_safe(r.get("pipeline_state"))
                        existing.module = self._pg_safe(r.get("module"))
                        session.add(existing)
                    continue
                row = SlowRequest(
                    node_id=node.id,
                    observed_at=now,
                    app_pool=pool,
                    site=self._pg_safe(r.get("site")),
                    url=(url or "")[:2000] or None,
                    verb=(verb or "")[:16] or None,
                    client_ip=(client or "")[:64] or None,
                    elapsed_ms=elapsed,
                    pipeline_state=(self._pg_safe(r.get("pipeline_state")) or "")[:64] or None,
                    module=(self._pg_safe(r.get("module")) or "")[:128] or None,
                )
                session.add(row)
                recent[(pool, url, verb, client)] = row

    async def _persist_app_health(
        self,
        session: AsyncSession,
        specs: list[dict[str, Any]],
        results: list[CollectionResult],
    ) -> None:
        """Join the counters to the applications and diagnose each one.

        The join has to happen here because it needs the whole raw payload -
        the worker list to turn a counter instance into a pool, the site ids to
        build an ASP.NET application instance name - and the API never sees
        that. What the API sees is the answer.
        """
        by_host = {r.hostname: r for r in results}
        now = datetime.now(timezone.utc)

        for spec in specs:
            result = by_host.get(spec["hostname"])
            if not result or not result.ok:
                continue
            node = (await session.execute(
                select(Node).where(Node.hostname == spec["hostname"])
            )).scalar_one_or_none()
            if node is None:
                continue
            apps = (await session.execute(
                select(WebApplication).where(WebApplication.node_id == node.id)
            )).scalars().all()
            if not apps:
                continue  # nothing discovered yet; the heavy tick owns that

            raw = result.raw
            cores = int((raw.get("system") or {}).get("logical_processors") or 1)
            live = raw.get("requests") or []
            deps: dict[str, list[dict[str, Any]]] = {}
            for d in (await session.execute(
                select(AppDependency).where(AppDependency.node_id == node.id)
            )).scalars().all():
                deps.setdefault(d.app_pool, []).append({
                    "kind": d.kind, "target": d.target or d.address,
                    "address": d.address, "port": d.port, "loopback": d.loopback,
                })

            for app in apps:
                metrics = applications.metrics_for_application(
                    raw,
                    site=app.site_name,
                    site_id=app.site_id_iis,
                    path=app.path,
                    app_pool=app.app_pool,
                )
                pool_requests = [r for r in live
                                 if str(r.get("app_pool") or "") == (app.app_pool or "")]
                app.metrics = self._pg_safe(metrics)
                app.slowness = self._pg_safe(applications.diagnose(
                    metrics,
                    logical_processors=cores,
                    live_requests=pool_requests,
                    dependencies=deps.get(app.app_pool or "", []),
                ))
                app.metrics_at = now
                session.add(app)

    async def _persist_inventory(
        self, session: AsyncSession, specs: list[dict[str, Any]], results: list[CollectionResult]
    ) -> None:
        by_host = {r.hostname: r for r in results}

        for spec in specs:
            result = by_host.get(spec["hostname"])
            if not result or not result.ok:
                continue  # liveness already recorded why
            node = (await session.execute(
                select(Node).where(Node.hostname == spec["hostname"])
            )).scalar_one_or_none()
            if node is None:
                continue

            raw = result.raw
            # State, last_seen, last_error and the OS/IIS versions are set by
            # _persist_liveness on every cycle - this method owns only the
            # things an inventory cycle actually collects.

            # What the node actually sent back, every inventory cycle. Without
            # this line an empty inventory is indistinguishable in the logs
            # from an inventory that was never requested, and diagnosing "no
            # sites are showing" means guessing between the script, the
            # transport and this function. It is one line per node per five
            # minutes.
            log.info(
                "inventory_collected",
                host=spec["hostname"],
                sites=len(raw.get("sites") or []),
                pools=len(raw.get("pools") or []),
                certificates=len(raw.get("certificates") or []),
                workers=len(raw.get("worker") or []),
                config=bool((raw.get("config") or {}).get("sha256")),
                stage_errors=[str(e.get("stage")) for e in (raw.get("errors") or [])],
            )

            # --- sites --------------------------------------------------- #
            existing_sites = {
                s.name: s for s in (await session.execute(
                    select(Site).where(Site.node_id == node.id)
                )).scalars().all()
            }
            certs = {c["thumbprint"].lower(): c for c in (raw.get("certificates") or [])}
            for s in raw.get("sites") or []:
                site = existing_sites.get(s["name"]) or Site(node_id=node.id, name=s["name"])
                site.site_id_iis = s.get("id")
                site.state = s.get("state", "Unknown")
                site.physical_path = self._pg_safe(s.get("physical_path"))
                site.app_pool = s.get("app_pool")
                site.bindings = self._pg_safe(s.get("bindings") or [])
                for b in site.bindings:
                    ch = (b.get("cert_hash") or "").lower()
                    if ch and ch in certs:
                        site.cert_subject = self._pg_safe(certs[ch].get("subject"))
                        try:
                            site.cert_expiry = datetime.fromisoformat(
                                str(certs[ch]["not_after"]).replace("Z", "+00:00")
                            )
                        except (ValueError, KeyError, TypeError):
                            pass
                session.add(site)

            # --- pools --------------------------------------------------- #
            existing_pools = {
                p.name: p for p in (await session.execute(
                    select(AppPool).where(AppPool.node_id == node.id)
                )).scalars().all()
            }
            worker_by_pool: dict[str, list[int]] = {}
            for wp in raw.get("worker") or []:
                worker_by_pool.setdefault(str(wp.get("app_pool")), []).append(int(wp.get("pid") or 0))

            for p in raw.get("pools") or []:
                pool = existing_pools.get(p["name"]) or AppPool(node_id=node.id, name=p["name"])
                pool.state = p.get("state", "Unknown")
                pool.runtime_version = p.get("runtime_version")
                pool.pipeline_mode = p.get("pipeline_mode")
                pool.identity_type = p.get("identity_type")
                pool.enable32bit = bool(p.get("enable32bit"))
                pool.config_snapshot = self._pg_safe(p)
                pool.worker_pids = worker_by_pool.get(p["name"], [])
                session.add(pool)

            # --- certificates -------------------------------------------- #
            existing_certs = {
                c.thumbprint.lower(): c for c in (await session.execute(
                    select(Certificate).where(Certificate.node_id == node.id)
                )).scalars().all()
            }
            for c in raw.get("certificates") or []:
                thumb = str(c.get("thumbprint") or "").strip()
                if not thumb:
                    continue
                row = existing_certs.get(thumb.lower()) or Certificate(
                    node_id=node.id, thumbprint=thumb)
                row.subject = self._pg_safe(c.get("subject"))
                row.issuer = self._pg_safe(c.get("issuer"))
                row.not_before = self._parse_dt(c.get("not_before"))
                row.not_after = self._parse_dt(c.get("not_after"))
                row.self_signed = bool(c.get("self_signed"))
                row.signature = c.get("signature")
                row.key_size = c.get("key_size") if isinstance(c.get("key_size"), int) else None
                row.chain_ok = c.get("chain_ok")
                row.has_private_key = c.get("has_private_key")
                row.dns_names = self._pg_safe(c.get("dns_names") or [])
                row.chain_status = self._pg_safe(c.get("chain_status") or [])
                session.add(row)

            # --- applicationHost.config drift ---------------------------- #
            cfg = raw.get("config")
            if cfg and cfg.get("sha256"):
                latest = (await session.execute(
                    select(ConfigSnapshot)
                    .where(ConfigSnapshot.node_id == node.id)
                    .order_by(ConfigSnapshot.captured_at.desc())
                    .limit(1)
                )).scalar_one_or_none()
                if latest is None or latest.sha256 != cfg["sha256"]:
                    body = self._pg_safe(self._as_text(cfg.get("body", "")))
                    session.add(ConfigSnapshot(
                        node_id=node.id, sha256=str(cfg["sha256"]), body=body,
                    ))
                    # The first snapshot is a baseline, not a change: there is
                    # nothing to compare it against, and announcing "config
                    # changed" the moment a node is added would be noise.
                    if latest is not None:
                        report = drift.compare(latest.body or "", body or "")
                        if report.changes or report.parse_error:
                            await timeline.record(session, [timeline.config_change(
                                node_id=node.id, hostname=node.hostname,
                                occurred_at=datetime.now(timezone.utc),
                                summary=report.summary(),
                                changes=[c.as_dict() for c in report.changes],
                                sha=str(cfg["sha256"]),
                            )])

            # --- applications -------------------------------------------- #
            # A site is not an application. This is the row that makes "the
            # portal is slow" answerable, because it is the level people
            # deploy at, complain at, and own.
            existing_apps = {
                (a.site_name, a.path): a for a in (await session.execute(
                    select(WebApplication).where(WebApplication.node_id == node.id)
                )).scalars().all()
            }
            deploy_events: list[dict[str, Any]] = []
            declared_sql: dict[tuple[str, str, int], dict[str, Any]] = {}

            for a in raw.get("applications") or []:
                site_name = str(a.get("site") or "")
                path = str(a.get("path") or "/")
                if not site_name:
                    continue
                app = existing_apps.get((site_name, path)) or WebApplication(
                    node_id=node.id, site_name=site_name, path=path)
                previous_deploy = app.last_deploy_at
                facts = a.get("config") or {}

                app.site_id_iis = a.get("site_id")
                app.app_pool = a.get("app_pool")
                app.physical_path = self._pg_safe(a.get("physical_path"))
                app.path_exists = a.get("exists")
                app.runtime = self._pg_safe(facts.get("target_framework"))
                app.last_deploy_at = self._parse_dt(a.get("last_deploy_utc"))
                app.web_config_at = self._parse_dt(a.get("web_config_utc"))
                app.assembly_count = a.get("assembly_count")
                app.assemblies = self._pg_safe(a.get("assemblies") or [])
                app.connection_strings = self._pg_safe(facts.get("connection_strings") or [])
                app.config_facts = self._pg_safe(
                    {k: v for k, v in facts.items() if k != "connection_strings"}
                )
                session.add(app)

                # A publish since we last looked. Only when there WAS a
                # previous timestamp: the first sighting of an application is
                # not a deployment, and announcing one for every application
                # on the estate the day the monitor is installed would bury
                # the real ones.
                if (app.last_deploy_at and previous_deploy
                        and app.last_deploy_at > previous_deploy):
                    deploy_events.append(timeline.deployment(
                        node_id=node.id, hostname=node.hostname,
                        occurred_at=app.last_deploy_at,
                        site=site_name, path=path, app_pool=app.app_pool,
                        assemblies=app.assemblies or [],
                    ))

                # Connection strings name a database dependency whether or not
                # the pool happens to have a socket open to it right now, so
                # they seed the map alongside the live TCP edges.
                for cs in facts.get("connection_strings") or []:
                    server = str(cs.get("server") or "").strip()
                    if not server or not a.get("app_pool"):
                        continue
                    # 'sql01\INSTANCE,1433' and 'tcp:sql01,1433' both reduce
                    # to a host and a port.
                    hostpart = server.split("\\", 1)[0]
                    if hostpart.lower().startswith("tcp:"):
                        hostpart = hostpart[4:]
                    port = 1433
                    if "," in hostpart:
                        hostpart, _, port_text = hostpart.partition(",")
                        try:
                            port = int(port_text.strip())
                        except ValueError:
                            port = 1433
                    hostpart = hostpart.strip()
                    if not hostpart or hostpart.lower() in {"(local)", ".", "localhost"}:
                        hostpart = node.hostname
                    declared_sql[(str(a["app_pool"]), hostpart, port)] = {
                        "database": cs.get("database"),
                        "kind": "sql_server",
                    }

            if deploy_events:
                await timeline.record(session, deploy_events)

            # --- outbound dependencies ----------------------------------- #
            existing_deps = {
                (d.app_pool, d.address, d.port): d for d in (await session.execute(
                    select(AppDependency).where(AppDependency.node_id == node.id)
                )).scalars().all()
            }
            now = datetime.now(timezone.utc)
            for dep in raw.get("dependencies") or []:
                pool = str(dep.get("app_pool") or "")
                address = str(dep.get("address") or "")
                port = int(dep.get("port") or 0)
                if not pool or not address:
                    continue
                row = existing_deps.get((pool, address, port)) or AppDependency(
                    node_id=node.id, app_pool=pool, address=address, port=port,
                    first_seen=now,
                )
                row.target = self._pg_safe(dep.get("target"))
                row.kind = str(dep.get("kind") or "other")
                row.loopback = bool(dep.get("loopback"))
                row.connections = int(dep.get("connections") or 0)
                row.last_seen = now
                session.add(row)
                existing_deps[(pool, address, port)] = row

            for (pool, host_or_ip, port), meta in declared_sql.items():
                key = (pool, host_or_ip, port)
                row = existing_deps.get(key)
                if row is None:
                    row = AppDependency(
                        node_id=node.id, app_pool=pool, address=host_or_ip, port=port,
                        first_seen=now, connections=0,
                    )
                    row.target = host_or_ip
                    row.kind = meta["kind"]
                    row.last_seen = now
                    existing_deps[key] = row
                row.declared = True
                if meta.get("database"):
                    row.database = self._pg_safe(meta["database"])
                session.add(row)

            # --- access-log rollups --------------------------------------- #
            for entry in raw.get("logs") or []:
                site_name = str(entry.get("site") or "")
                window_start = self._parse_dt(entry.get("window_start"))
                if not site_name or window_start is None:
                    continue
                taken = entry.get("time_taken") or {}
                classes = entry.get("status_class") or {}
                summary = (await session.execute(
                    select(SiteLogWindow)
                    .where(SiteLogWindow.node_id == node.id)
                    .where(SiteLogWindow.site == site_name)
                    .where(SiteLogWindow.window_start == window_start)
                )).scalar_one_or_none() or SiteLogWindow(
                    node_id=node.id, site=site_name, window_start=window_start)
                summary.requests = int(entry.get("requests") or 0)
                summary.bytes_sent = int(entry.get("bytes_sent") or 0)
                summary.avg_ms = float(taken.get("avg") or 0.0)
                summary.p50_ms = float(taken.get("p50") or 0.0)
                summary.p95_ms = float(taken.get("p95") or 0.0)
                summary.p99_ms = float(taken.get("p99") or 0.0)
                summary.max_ms = float(taken.get("max") or 0.0)
                summary.status_2xx = int(classes.get("2xx") or 0)
                summary.status_3xx = int(classes.get("3xx") or 0)
                summary.status_4xx = int(classes.get("4xx") or 0)
                summary.status_5xx = int(classes.get("5xx") or 0)
                summary.substatus = self._pg_safe(entry.get("substatus") or [])
                summary.note = (self._pg_safe(entry.get("note")) or "")[:64] or None
                session.add(summary)

                # Slow, expensive and failing endpoints are three different
                # lists that overlap heavily; store the union once, keyed on
                # the URL, so one endpoint never becomes three rows.
                merged: dict[str, dict[str, Any]] = {}
                for bucket in ("slow_urls", "top_urls", "error_urls"):
                    for row_in in entry.get(bucket) or []:
                        url = str(row_in.get("url") or "")
                        if url:
                            merged[url] = row_in
                for url, row_in in merged.items():
                    stat = (await session.execute(
                        select(UrlStat)
                        .where(UrlStat.node_id == node.id)
                        .where(UrlStat.site == site_name)
                        .where(UrlStat.url == url[:1000])
                        .where(UrlStat.window_start == window_start)
                    )).scalar_one_or_none() or UrlStat(
                        node_id=node.id, site=site_name, url=url[:1000],
                        window_start=window_start)
                    stat.hits = int(row_in.get("hits") or 0)
                    stat.errors = int(row_in.get("errors") or 0)
                    stat.server_errors = int(row_in.get("server_errors") or 0)
                    stat.avg_ms = float(row_in.get("avg_ms") or 0.0)
                    stat.p95_ms = float(row_in.get("p95_ms") or 0.0)
                    stat.max_ms = float(row_in.get("max_ms") or 0.0)
                    stat.total_ms = float(row_in.get("total_ms") or 0.0)
                    session.add(stat)

        await self._purge_expired(session)

    async def _purge_expired(self, session: AsyncSession) -> None:
        """Bounded retention for the two high-volume tables.

        Sampled slow requests and per-URL rollups are written on every
        inventory tick for every site on every node. Left alone they grow
        without limit, and neither is interesting once the investigation that
        needed them is over - the long-term shape lives in InfluxDB, which has
        its own retention policy. This runs on the heavy tick only.
        """
        now = datetime.now(timezone.utc)
        await session.execute(
            delete(SlowRequest).where(
                SlowRequest.observed_at
                < now - timedelta(hours=settings.collection.slow_request_retention_hours)
            )
        )
        cutoff = now - timedelta(days=settings.collection.url_stat_retention_days)
        await session.execute(delete(UrlStat).where(UrlStat.window_start < cutoff))
        await session.execute(delete(SiteLogWindow).where(SiteLogWindow.window_start < cutoff))

    # ------------------------------------------------------------------ #
    async def _analyse(
        self, session: AsyncSession, specs: list[dict[str, Any]], results: list[CollectionResult],
        *, heavy: bool = False
    ) -> dict[str, dict[str, list[rules.RawFinding]]]:
        by_host = {r.hostname: r for r in results}
        per_cluster: dict[str, dict[str, list[rules.RawFinding]]] = {}
        asym_input: dict[str, dict[str, list[statistical.NodeMetric]]] = {}

        for spec in specs:
            host = spec["hostname"]
            cluster = spec["cluster_slug"]
            result = by_host.get(host)
            snap = rules.NodeSnapshot(
                hostname=host,
                cluster=cluster,
                raw=result.raw if result and result.ok else {},
                reachable=bool(result and result.ok),
                error=result.error if result else "no result",
                inventory_collected=heavy,
            )

            findings = rules.evaluate(snap)

            if snap.reachable:
                findings += self._forecast(host, snap)
                for metric, value in self._asymmetry_metrics(snap).items():
                    asym_input.setdefault(cluster, {}).setdefault(metric, []).append(
                        statistical.NodeMetric(hostname=host, value=value)
                    )

            per_cluster.setdefault(cluster, {})[host] = findings

        # Cross-node comparison needs the whole fleet, so it runs last.
        for cluster, metrics in asym_input.items():
            for metric, samples in metrics.items():
                for f in statistical.detect_asymmetry(cluster, metric, samples):
                    per_cluster[cluster].setdefault(f.entity_name or "", []).append(f)

        return per_cluster

    def _asymmetry_metrics(self, snap: rules.NodeSnapshot) -> dict[str, float]:
        """Reduce a node to the handful of numbers worth comparing to its peers."""
        out: dict[str, float] = {}

        cpu = rules._counter(snap, r"processor(_total)\% processor time")
        if cpu is not None:
            out["cpu_percent"] = cpu

        workers = [w for w in (snap.raw.get("worker") or []) if w.get("private_bytes")]
        if workers:
            out["worker_private_mb"] = max(float(w["private_bytes"]) for w in workers) / (1024 * 1024)

        queues = rules._counters_all(snap, "currentqueuesize")
        if queues:
            out["queue_depth"] = max(v for _, v in queues)

        gc = rules._counter(snap, "% time in gc")
        if gc is not None:
            out["time_in_gc"] = gc

        rps = rules._counter(snap, "requests / sec") or rules._counter(snap, "requests/sec")
        if rps is not None:
            out["requests_per_sec"] = rps

        contention = rules._counter(snap, "contention rate")
        if contention is not None:
            out["contention_rate"] = contention

        return out

    def _forecast(self, host: str, snap: rules.NodeSnapshot) -> list[rules.RawFinding]:
        """Feed the rolling history and project anything monotonic."""
        now = datetime.now(timezone.utc)
        findings: list[rules.RawFinding] = []

        for wp in snap.raw.get("worker") or []:
            pb = wp.get("private_bytes")
            if pb is None:
                continue
            pool = str(wp.get("app_pool") or "unknown")
            mb = float(pb) / (1024 * 1024)
            key = f"{host}:mem:{pool}"
            _remember(key, mb, now)

            series = _series(key)
            if series:
                findings += statistical.forecast_exhaustion(
                    hostname=host,
                    entity_name=pool,
                    metric_label_en=f"Worker memory for pool '{pool}'",
                    metric_label_ar=f"ذاكرة عملية العامل للمجمع '{pool}'",
                    series=series,
                    ceiling=float(settings.thresholds.memory_critical_mb),
                    unit="MB",
                    rule_id="forecast.worker_memory",
                )

            handles = wp.get("handles")
            if handles:
                hkey = f"{host}:handles:{pool}"
                _remember(hkey, float(handles), now)
                hseries = _series(hkey)
                if hseries:
                    findings += statistical.forecast_exhaustion(
                        hostname=host,
                        entity_name=pool,
                        metric_label_en=f"Handle count for pool '{pool}'",
                        metric_label_ar=f"عدد المقابض للمجمع '{pool}'",
                        series=hseries,
                        ceiling=10000.0,
                        unit="handles",
                        rule_id="forecast.handle_leak",
                    )

        for disk in (snap.raw.get("system") or {}).get("disks") or []:
            free = disk.get("free_gb")
            if free is None:
                continue
            key = f"{host}:disk:{disk.get('drive')}"
            # Forecasting *free* space downward is the same problem inverted;
            # track consumed instead so the projection is monotonically rising.
            consumed = float(disk.get("size_gb", 0)) - float(free)
            _remember(key, consumed, now)
            series = _series(key, window_minutes=180)
            if series:
                findings += statistical.forecast_exhaustion(
                    hostname=host,
                    entity_name=str(disk.get("drive")),
                    metric_label_en=f"Disk {disk.get('drive')} usage",
                    metric_label_ar=f"استهلاك القرص {disk.get('drive')}",
                    series=series,
                    ceiling=float(disk.get("size_gb", 0)) * 0.95,
                    unit="GB",
                    rule_id="forecast.disk_full",
                )

        return findings

    # ------------------------------------------------------------------ #
    async def _active_maintenance(self, session: AsyncSession) -> tuple[set[str], set[str]]:
        """Cluster slugs and node hostnames currently covered by a
        MaintenanceWindow. New incidents for these are suppressed rather than
        opened - see MaintenanceWindow's docstring in app/db/models.py."""
        now = datetime.now(timezone.utc)
        rows = (await session.execute(
            select(MaintenanceWindow).where(
                MaintenanceWindow.starts_at <= now, MaintenanceWindow.ends_at >= now
            )
        )).scalars().all()
        if not rows:
            return set(), set()

        cluster_ids = {r.cluster_id for r in rows if r.cluster_id}
        node_ids = {r.node_id for r in rows if r.node_id}
        clusters = set()
        hosts = set()
        if cluster_ids:
            clusters = {
                c.slug for c in (await session.execute(
                    select(Cluster).where(Cluster.id.in_(cluster_ids))
                )).scalars().all()
            }
        if node_ids:
            hosts = {
                n.hostname for n in (await session.execute(
                    select(Node).where(Node.id.in_(node_ids))
                )).scalars().all()
            }
        return clusters, hosts

    async def _raise_incidents(
        self,
        session: AsyncSession,
        per_cluster: dict[str, dict[str, list[rules.RawFinding]]],
        maintenance: tuple[set[str], set[str]] | None = None,
        *,
        heavy: bool = True,
    ) -> list[Incident]:
        opened: list[Incident] = []
        routes: list[dict[str, Any]] | None = None   # loaded on the first notification
        suppressed_clusters, suppressed_hosts = maintenance or (set(), set())

        # Fetched once, not once per cluster - the query isn't scoped to a
        # cluster anyway, it's filtered by correlation-key prefix below.
        open_rows = (await session.execute(
            select(Incident).where(Incident.status.in_(
                [IncidentStatus.open, IncidentStatus.suppressed]))
        )).scalars().all()
        now = datetime.now(timezone.utc)
        clear_delay = timedelta(seconds=max(0, settings.thresholds.incident_clear_delay_seconds))

        for cluster, per_node in per_cluster.items():
            incidents = correlation.correlate(cluster, per_node)
            seen_keys = {i.correlation_key for i in incidents}

            # Auto-resolve anything that stopped firing - but only where "not
            # firing" actually means something. On a metrics-only cycle the
            # inventory-derived rules had no input at all (collect_node.ps1 is
            # only asked for sites/pools/config every
            # inventory_interval_seconds), so their absence from seen_keys is
            # not evidence that the underlying condition cleared. Resolving on
            # that basis is what turned one permanently-true pool setting into
            # an endless open/resolve cycle - a fresh incident row, LLM
            # narrative and notification every heavy cycle,
            # while the dashboard read 0 open incidents at every instant
            # because the very next light cycle closed it again. Reproduced
            # end-to-end against a real Postgres: 3 heavy cycles over a server
            # whose configuration never changed produced 3 separate incidents,
            # all resolved.
            for row in open_rows:
                if not row.correlation_key.startswith(f"iis:{cluster}:"):
                    continue
                if row.correlation_key in seen_keys:
                    continue
                if not heavy and rules.needs_inventory(row.correlation_key):
                    continue
                # Hysteresis. Resolving the first time a rule misses a cycle
                # is what turned a metric hovering on its threshold into
                # hundreds of open-and-resolved incidents a day: each dip
                # below the line closed the incident, each rise above it
                # opened a brand new one, with a fresh LLM narrative and a
                # fresh notification every time. Nobody was ever looking at
                # the dashboard in the instant it was open, so the whole
                # sequence was invisible except as a resolved count nobody
                # could account for. The condition now has to stay clear for
                # incident_clear_delay_seconds before it counts as over.
                since = row.last_firing_at or row.opened_at
                if since is not None:
                    if since.tzinfo is None:
                        since = since.replace(tzinfo=timezone.utc)
                    if now - since < clear_delay:
                        continue
                row.status = IncidentStatus.resolved
                row.resolved_at = now

            for inc in incidents:
                # `suppressed` belongs in this lookup as much as open and
                # acknowledged. Without it, an incident raised inside a
                # maintenance window was never matched on the next cycle, so a
                # brand new suppressed row was written every twenty seconds
                # for as long as the window lasted.
                #
                # `.limit(1)` rather than scalar_one_or_none(): databases that
                # already accumulated duplicates from that bug would otherwise
                # raise MultipleResultsFound here and take the whole cycle
                # down, which is a harsh way to be told about old data.
                existing = (await session.execute(
                    select(Incident).where(
                        Incident.correlation_key == inc.correlation_key,
                        Incident.status.in_([
                            IncidentStatus.open,
                            IncidentStatus.acknowledged,
                            IncidentStatus.suppressed,
                        ]),
                    ).order_by(Incident.opened_at.desc()).limit(1)
                )).scalars().first()

                if existing:
                    existing.severity = Severity(inc.severity)
                    existing.updated_at = now
                    existing.last_firing_at = now
                    existing.affected_entities = inc.affected_entities
                    continue

                is_suppressed = cluster in suppressed_clusters or any(
                    e.get("type") == "node" and e.get("name") in suppressed_hosts
                    for e in inc.affected_entities
                )

                narrative = await self._narrate(session, inc)
                record = Incident(
                    correlation_key=inc.correlation_key,
                    severity=Severity(inc.severity),
                    status=IncidentStatus.suppressed if is_suppressed else IncidentStatus.open,
                    title_en=inc.title_en[:400],
                    title_ar=(inc.title_ar or "")[:400],
                    narrative_en=narrative.get("summary_en"),
                    narrative_ar=narrative.get("summary_ar"),
                    recommendations=narrative.get("recommendations", []),
                    affected_entities=inc.affected_entities,
                    predicted_breach_at=inc.predicted_breach_at,
                    confidence=inc.confidence,
                    last_firing_at=now,
                )
                session.add(record)
                await session.flush()

                for f in inc.findings:
                    session.add(Finding(
                        incident_id=record.id,
                        rule_id=f.rule_id,
                        detector=f.detector,
                        severity=Severity(f.severity),
                        entity_type=f.entity_type,
                        entity_name=f.entity_name,
                        title_en=f.title_en[:400],
                        title_ar=(f.title_ar or "")[:400],
                        evidence=f.evidence,
                        metric_value=f.metric_value,
                        threshold_value=f.threshold_value,
                    ))

                opened.append(record)

                # On the timeline too, so "what happened around 14:22" answers
                # with the incident alongside the recycle and the config change
                # rather than making the reader join three screens by eye.
                host = next((e.get("name") for e in inc.affected_entities
                             if e.get("type") == "node"), None)
                node_id = (await session.execute(
                    select(Node.id).where(Node.hostname == host)
                )).scalar_one_or_none() if host else None
                await timeline.record(session, [timeline.incident_event(
                    node_hostname=host, node_id=node_id, occurred_at=record.opened_at,
                    title=record.title_en, severity=record.severity.value,
                    correlation_key=record.correlation_key, opened=True,
                )])

                if not is_suppressed:
                    if routes is None:
                        routes = await self._alert_routes(session)
                    await notify.notify_incident({
                        "correlation_key": record.correlation_key,
                        "severity": record.severity.value,
                        "title_en": record.title_en,
                        "narrative_en": record.narrative_en,
                        "recommendations": record.recommendations,
                        "affected_entities": record.affected_entities,
                    }, routes)
                    await grafana_annotations.annotate(
                        text=record.title_en,
                        tags=["farmsight", "incident-open", record.severity.value, cluster],
                        time_ms=int(record.opened_at.timestamp() * 1000),
                    )

        return opened

    async def _alert_routes(self, session: AsyncSession) -> list[dict[str, Any]]:
        """Enabled alert routes with their targets decrypted. Read once per
        batch of new incidents, not per incident."""
        out = []
        for r in (await session.execute(select(AlertRoute).where(AlertRoute.enabled.is_(True)))).scalars().all():
            try:
                target = decrypt(r.target_encrypted)
            except ValueError:
                log.error("alert_route_undecryptable", route=r.name)
                continue
            out.append({"name": r.name, "cluster": r.cluster, "match": r.match,
                        "min_severity": r.min_severity, "channel": r.channel, "target": target})
        return out

    async def _narrate(self, session: AsyncSession,
                       inc: correlation.CorrelatedIncident) -> dict[str, Any]:
        """Write the incident's explanation, with what happened last time.

        Past incidents are retrieved so the narrative can say "this looks like
        X, which was fixed by Y" rather than starting from zero every time.
        There is no separate index to maintain: the incidents table already
        holds the rules, the entities and the resolution notes, so the record
        and the memory are the same object.
        """
        context: dict[str, Any] = {}
        host = next((e.get("name") for e in inc.affected_entities
                     if e.get("type") == "node"), None)
        past = await memory.similar_by_key(
            session, inc.correlation_key,
            [f.rule_id for f in inc.findings], host, limit=3,
        )
        if past:
            context["similar_past_incidents"] = [m.as_dict() for m in past]
        return await narrative_service.describe(inc, context)


orchestrator = Orchestrator()
