"""
Agentless collection over WinRM.

The only collection path. It was originally scoped as the 70% that could be
reached without installing anything, with a local agent planned for the rest -
live ETW sessions, EventPipe counters, dump capture. That agent was dropped:
everything on the product's roadmap turned out to be reachable remotely, and
shipping a binary to every web server to gain nothing is a cost with no return.

What genuinely needs a local process is call-stack level debugging - why a
thread is blocked, not that it is. That is a developer question, and if it ever
becomes an operational one the ingest path can come back.

Everything downstream consumes the normalised MetricPoint stream.
"""
from __future__ import annotations

import asyncio
import json
import re
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import structlog

from app.core.config import settings

log = structlog.get_logger(__name__)

SCRIPT_PATH = Path(__file__).resolve().parent.parent / "scripts" / "collect_node.ps1"


def _extract_json(stdout: str | None) -> dict[str, Any] | None:
    """Recover the result document from whatever else came back with it.

    `json.loads(stdout)` assumes the remote host emitted the document and
    nothing else, and a locked-down Windows box is not that tidy. A UTF-8 BOM,
    a profile script that prints a banner, a PowerShell warning written to the
    output stream, a transcription notice from a logging policy - any of them
    turn a perfectly good collection into a parse error, and the operator sees
    a node that cannot be added for reasons nobody can see.

    So: try the whole string first, and fall back to the outermost {...} in
    it. Returns None only when there is genuinely no document to be had.
    """
    if not stdout:
        return None
    text = stdout.strip().lstrip("\ufeff")
    if not text:
        return None
    try:
        parsed = json.loads(text)
        return parsed if isinstance(parsed, dict) else None
    except (ValueError, TypeError):
        pass
    start, end = text.find("{"), text.rfind("}")
    if start == -1 or end <= start:
        return None
    try:
        parsed = json.loads(text[start:end + 1])
        return parsed if isinstance(parsed, dict) else None
    except (ValueError, TypeError):
        return None

# category(instance)\counter
_COUNTER_RE = re.compile(r"^(?P<category>[^\\(]+)(?:\((?P<instance>[^)]*)\))?\\(?P<counter>.+)$")


@dataclass
class MetricPoint:
    """Normalised sample, as written to InfluxDB."""
    measurement: str
    tags: dict[str, str]
    fields: dict[str, float]
    timestamp: datetime

    def to_line_protocol(self) -> str:
        def esc(v: str) -> str:
            return str(v).replace(",", r"\,").replace(" ", r"\ ").replace("=", r"\=")

        tag_str = ",".join(f"{esc(k)}={esc(v)}" for k, v in sorted(self.tags.items()) if v not in (None, ""))
        field_str = ",".join(f"{k}={float(v)}" for k, v in self.fields.items() if v is not None)
        if not field_str:
            return ""
        prefix = f"{self.measurement},{tag_str}" if tag_str else self.measurement
        ns = int(self.timestamp.timestamp() * 1_000_000_000)
        return f"{prefix} {field_str} {ns}"


@dataclass
class CollectionResult:
    hostname: str
    ok: bool
    duration_ms: int
    raw: dict[str, Any] = field(default_factory=dict)
    points: list[MetricPoint] = field(default_factory=list)
    error: str | None = None


class WinRMCollector:
    """One long-lived pypsrp session per node, reused across cycles.

    Re-establishing a WinRM session every 20s is the single biggest cause of
    remote-collection overhead, so sessions are cached and only rebuilt on
    failure.
    """

    def __init__(self) -> None:
        self._pool: dict[str, Any] = {}
        self._locks: dict[str, asyncio.Lock] = {}
        self._inflight: dict[str, asyncio.Future] = {}
        self._script = SCRIPT_PATH.read_text(encoding="utf-8")

    # ----------------------------------------------------------------- #
    def _lock(self, host: str) -> asyncio.Lock:
        if host not in self._locks:
            self._locks[host] = asyncio.Lock()
        return self._locks[host]

    def _build_client(self, node: dict[str, Any]):
        from pypsrp.client import Client

        return Client(
            node["hostname"],
            username=node["username"],
            password=node["password"],
            ssl=node.get("winrm_use_ssl", False),
            port=node.get("winrm_port", 5985),
            auth=node.get("winrm_auth", "ntlm"),
            cert_validation=node.get("cert_validation", False),
            connection_timeout=settings.collection.winrm_timeout_seconds,
            operation_timeout=settings.collection.winrm_operation_timeout_seconds,
            # Never left to the library's default again. pypsrp defaults this
            # to 30s, which was below the operation timeout, so the socket gave
            # up before the node was due to answer and the retried request came
            # back as an empty HTTP 400.
            read_timeout=settings.collection.winrm_read_timeout_seconds,
            # Per node, because "auto" is right everywhere except on a node
            # whose FIPS policy blocks the RC4 sealing NTLM encrypts the body
            # with. There the server answers an empty HTTP 400 - no error text,
            # no log entry - and the only setting that connects is "never",
            # which needs AllowUnencrypted=true. winrm_probe finds that out; it
            # is not something anyone should have to guess.
            encryption=node.get("winrm_encryption") or "auto",
            # requests honours HTTP_PROXY from the environment unless told not
            # to. An internal WinRM call routed through a corporate proxy comes
            # back as an empty HTTP 400 that looks exactly like the node
            # rejecting us, and on an estate where the container image carries
            # proxy variables this fails every node at once for a reason that
            # is nowhere in the error.
            no_proxy=True,
            # pypsrp defaults to 0: one refused connect or a 503 from a busy
            # WinRM service failed the whole cycle and opened an incident.
            reconnection_retries=2,
            reconnection_backoff=1.0,
        )

    @property
    def script_text(self) -> str:
        """The collection script exactly as it goes on the wire.

        The transport probe sends this rather than filler bytes of the same
        length: a node was observed accepting 65 KB of repeated "A" and
        refusing the 65 KB script, so length alone proves nothing.
        """
        return self._script

    @property
    def script_bytes(self) -> int:
        """Size of the collection script as it goes on the wire.

        The transport probe needs this: a node can authenticate and run short
        commands perfectly and still refuse the real workload, because the
        whole script travels inside one SOAP envelope and a hardened
        MaxEnvelopeSizekb truncates it. Knowing the number is what turns that
        into a testable question.
        """
        return len(self._script.encode("utf-8"))

    def _abandoned_done(self, hostname: str, fut: asyncio.Future) -> None:
        """A timed-out call finally returned; its session is suspect, drop it."""
        if not fut.cancelled():
            fut.exception()  # retrieved, so asyncio does not log it as lost
        self._inflight.pop(hostname, None)
        self.invalidate(hostname)

    def invalidate(self, hostname: str) -> None:
        client = self._pool.pop(hostname, None)
        if client is not None:
            try:
                client.close()
            except Exception:  # noqa: BLE001 - teardown is best effort
                pass

    # ----------------------------------------------------------------- #
    async def collect(
        self,
        node: dict[str, Any],
        *,
        include_inventory: bool = False,
        include_config: bool = False,
        include_eventlog: bool = False,
        include_logs: bool = False,
        # "Can I reach this node and see its IIS?" - the question the add form
        # asks. Answered by the system facts and the site/pool list, and not
        # at all by twelve hundred performance counters, which on a large node
        # would spend the entire budget before the inventory is reached.
        quick: bool = False,
    ) -> CollectionResult:
        host = node["hostname"]
        started = time.perf_counter()
        # The slow tick is a different job from the fast one and gets its own
        # budget; sharing one number meant a node whose inventory legitimately
        # takes minutes was killed at 40 seconds every single cycle.
        # An interactive caller (test connection, diagnose) sets its own,
        # much shorter budget; the scheduled cycles take the default for the
        # kind of tick they are.
        budget = node.get("_budget_seconds") or (
            settings.collection.inventory_cycle_budget_seconds
            if include_inventory
            else settings.collection.node_cycle_budget_seconds
        )

        node = {**node, "_budget_seconds": budget}

        async with self._lock(host):
            # A thread cannot be cancelled: a timed-out call keeps running on
            # the node until its script deadline or read timeout. Starting
            # another on top stacked shells on the node until it hit
            # MaxShellsPerUser and refused everything - so wait it out instead.
            previous = self._inflight.get(host)
            if previous is not None and not previous.done():
                return CollectionResult(
                    hostname=host, ok=False, duration_ms=0,
                    error="previous collection on this node is still running (it exceeded its budget)",
                )
            work = asyncio.ensure_future(asyncio.to_thread(
                self._run_sync, node, include_inventory, include_config,
                include_eventlog, include_logs, quick,
            ))
            try:
                raw = await asyncio.wait_for(asyncio.shield(work), timeout=budget)
            except asyncio.TimeoutError:
                self._inflight[host] = work
                work.add_done_callback(lambda f: self._abandoned_done(host, f))
                log.warning("winrm_collect_timeout", host=host, budget_s=budget,
                            inventory=include_inventory)
                return CollectionResult(
                    hostname=host,
                    ok=False,
                    duration_ms=int((time.perf_counter() - started) * 1000),
                    error=f"collection exceeded {budget}s budget",
                )
            except Exception as exc:  # noqa: BLE001 - surface any transport error to the UI
                self.invalidate(host)
                # The timeouts are logged with the failure, not just at
                # startup: the whole difficulty of the empty-400 fault was that
                # the error text says nothing and the settings that caused it
                # were nowhere near it in the file.
                log.warning(
                    "winrm_collect_failed", host=host, error=str(exc),
                    error_type=type(exc).__name__,
                    duration_ms=int((time.perf_counter() - started) * 1000),
                    auth=node.get("winrm_auth"), port=node.get("winrm_port"),
                    ssl=node.get("winrm_use_ssl"),
                    operation_timeout_s=settings.collection.winrm_operation_timeout_seconds,
                    read_timeout_s=settings.collection.winrm_read_timeout_seconds,
                    inventory=include_inventory,
                )
                return CollectionResult(
                    hostname=host,
                    ok=False,
                    duration_ms=int((time.perf_counter() - started) * 1000),
                    error=str(exc),
                )

        duration_ms = int((time.perf_counter() - started) * 1000)
        points = self.normalise(host, raw, node)

        # Where the time actually went, from the node itself. A slow node is
        # otherwise a single number with no way in: this names the stage, so
        # "collection is slow on production" becomes "inventory_sites_pools
        # costs 9 minutes on a box with 111 pools" without anyone running
        # anything by hand.
        timings = raw.get("timings") or {}
        slowest = max(
            ((k, v) for k, v in timings.items() if k != "total" and isinstance(v, (int, float))),
            key=lambda kv: kv[1], default=(None, 0),
        )
        log_at = log.warning if duration_ms > budget * 500 else log.debug
        log_at(
            "winrm_collect_ok", host=host, duration_ms=duration_ms,
            inventory=include_inventory, budget_s=budget,
            slowest_stage=slowest[0], slowest_ms=slowest[1],
            # Partial data must never look like complete data in a log.
            skipped=raw.get("skipped") or [],
            truncated=raw.get("truncated") or {},
            sites=len(raw.get("sites") or []), pools=len(raw.get("pools") or []),
            counters=len(raw.get("counters") or {}),
            script_errors=len(raw.get("errors") or []),
            timings=timings,
        )
        return CollectionResult(hostname=host, ok=True, duration_ms=duration_ms, raw=raw, points=points)

    def _run_sync(
        self,
        node: dict[str, Any],
        include_inventory: bool,
        include_config: bool,
        include_eventlog: bool,
        include_logs: bool = False,
        quick: bool = False,
    ) -> dict[str, Any]:
        host = node["hostname"]
        client = self._pool.get(host)
        if client is None:
            client = self._build_client(node)
            self._pool[host] = client

        args = []
        if include_inventory:
            args.append("-IncludeInventory")
        if include_config:
            args.append("-IncludeConfig")
        if include_eventlog:
            args.append("-IncludeEventLog")
        if include_logs:
            args.append("-IncludeLogs")
            args += [
                "-LogLookbackMinutes", str(settings.collection.log_lookback_minutes),
                "-LogSampleLines", str(settings.collection.log_sample_lines),
            ]
        args += ["-LiveRequestThresholdMs", str(node.get("live_request_threshold_ms", 1000))]
        if quick:
            # Everything that scales with the SIZE of the node rather than
            # proving anything about reaching it. On a node with 111 pools the
            # difference is minutes against seconds, and a test that takes
            # minutes is a test that fails.
            args += ["-SkipCounters", "-SkipLiveRequests",
                     "-PreferAppcmd", "-SkipApplications"]

        # Let the script stop itself before the transport does. A WinRM
        # timeout throws away the whole cycle; a script that runs out of time
        # returns the counters it did manage and names what it skipped, and
        # the difference on a large node is between some data every tick and
        # no data ever.
        budget = node.get("_budget_seconds") or settings.collection.node_cycle_budget_seconds
        max_seconds = max(15, int(budget) - settings.collection.script_deadline_headroom_seconds)
        args += [
            "-MaxSeconds", str(max_seconds),
            "-MaxWorkerProcesses", str(settings.collection.max_worker_processes_sampled),
            "-CounterBatchSize", str(settings.collection.counter_batch_size),
        ]

        # Wrapping the param()-ed script in a scriptblock lets us pass switches
        # without writing a temp file to the remote host - which matters when
        # the service account is deliberately denied write access.
        # Dot-sourced, not `&`-invoked. The script's helpers use $script:
        # scope (deadline, result, stage clock), and under `& {}` that scope is
        # the runspace's, not the block's - so every $script: read was null:
        # the -MaxSeconds deadline never fired and no stage timing was ever
        # recorded. A fresh runspace per call means nothing leaks between runs.
        script = f". {{{self._script}}} {' '.join(args)}"
        attempt_started = time.monotonic()
        try:
            stdout, streams, had_errors = client.execute_ps(script)
        except Exception as exc:
            # The pooled session's keep-alive socket is often dead by the next
            # tick - a firewall or load balancer between us and the node drops
            # idle TCP well inside 20 seconds - and urllib3 never retries a
            # POST on it. One retry on a fresh session, only when the failure
            # was fast (a slow failure would blow the budget twice) and never
            # on a 401, which would count toward AD account lockout.
            if not _is_transient(exc) or time.monotonic() - attempt_started > budget / 3:
                raise
            log.info("winrm_retry_fresh_session", host=host,
                     error=str(exc)[:200], error_type=type(exc).__name__)
            self.invalidate(host)
            client = self._pool[host] = self._build_client(node)
            stdout, streams, had_errors = client.execute_ps(script)
        # An entry in the error stream is a FINDING, not a failure.
        #
        # This used to raise, and that single line is why a hardened node
        # could not be added at all. The script guards every stage in
        # try/catch and always emits its JSON document, but PowerShell still
        # records non-terminating errors - a registry key the service account
        # may not read, a performance-counter category it is not a member of,
        # a directory it is denied - in the error stream. On an estate where
        # the monitoring account is deliberately not a local administrator,
        # that stream is never empty, so a complete and perfectly usable
        # result was thrown away and reported as "remote script error".
        #
        # The right test is whether a document came back. If it did, the node
        # is telling us what it could and could not read, and both belong in
        # the result. Only a genuinely absent or unparseable document is a
        # failure, and then the error stream is the best explanation available.
        raw = _extract_json(stdout)
        if raw is None:
            detail = "; ".join(str(e) for e in (streams.error or [])[:3]) if had_errors else ""
            if detail:
                raise RuntimeError(f"remote script produced no usable output: {detail}")
            if not stdout or not stdout.strip():
                raise RuntimeError("remote script returned no output")
            raise RuntimeError(f"remote script output was not JSON: {stdout.strip()[:200]}")

        if had_errors and streams.error:
            errors = raw.setdefault("errors", [])
            if not isinstance(errors, list):
                errors = raw["errors"] = []
            # Bounded: a node denying a hundred things must not turn one
            # collection into a hundred-entry document every twenty seconds.
            for entry in streams.error[:10]:
                errors.append({"stage": "powershell", "message": str(entry)[:400]})
            if len(streams.error) > 10:
                errors.append({"stage": "powershell",
                               "message": f"and {len(streams.error) - 10} further error records"})
        return raw

    async def run_action(self, node: dict[str, Any], script: str) -> str:
        """Run one short administrative command and return its output.

        A fresh session, never the pooled one: an action must not wait behind
        a collection already in flight, nor leave that session in a state the
        next cycle trips over."""
        def go() -> str:
            client = self._build_client(node)
            try:
                stdout, streams, had_errors = client.execute_ps(script)
                if had_errors and streams.error:
                    raise RuntimeError("; ".join(str(e) for e in streams.error[:3]))
                return (stdout or "").strip()
            finally:
                try:
                    client.close()
                except Exception:  # noqa: BLE001 - teardown is best effort
                    pass
        return await asyncio.to_thread(go)

    # ----------------------------------------------------------------- #
    # Normalisation: raw PowerShell JSON -> MetricPoint stream
    # ----------------------------------------------------------------- #
    def normalise(self, host: str, raw: dict[str, Any], node: dict[str, Any]) -> list[MetricPoint]:
        ts = _parse_time(raw.get("collected_at")) or datetime.now(timezone.utc)
        cluster = node.get("cluster_slug", "standalone")
        base_tags = {"host": host, "cluster": cluster}
        points: list[MetricPoint] = []

        # --- perf counters ------------------------------------------------ #
        for path, sample in (raw.get("counters") or {}).items():
            parsed = _COUNTER_RE.match(path)
            if not parsed:
                continue
            category = parsed.group("category").strip()
            instance = (sample.get("instance") or parsed.group("instance") or "").strip()
            counter = parsed.group("counter").strip()

            measurement = _MEASUREMENT_MAP.get(category.lower())
            if measurement is None:
                continue
            tags = dict(base_tags)
            if instance:
                tags["instance"] = instance
                # w3wp instances carry the pool name; resolve it so the UI can
                # group by app pool rather than by PID.
                pool = _pool_for_instance(instance, raw)
                if pool:
                    tags["app_pool"] = pool
            points.append(
                MetricPoint(
                    measurement=measurement,
                    tags=tags,
                    fields={_field_name(counter): float(sample.get("value") or 0.0)},
                    timestamp=ts,
                )
            )

        # --- worker processes --------------------------------------------- #
        for wp in raw.get("worker") or []:
            fields = {
                "private_bytes": _f(wp.get("private_bytes")),
                "working_set": _f(wp.get("working_set")),
                "handles": _f(wp.get("handles")),
                "threads": _f(wp.get("threads")),
            }
            fields = {k: v for k, v in fields.items() if v is not None}
            if not fields:
                continue
            points.append(
                MetricPoint(
                    measurement="iis_worker",
                    tags={**base_tags, "app_pool": str(wp.get("app_pool") or "unknown"), "pid": str(wp.get("pid"))},
                    fields=fields,
                    timestamp=ts,
                )
            )

        # --- live request pressure ---------------------------------------- #
        requests = raw.get("requests") or []
        if requests:
            by_pool: dict[str, list[int]] = {}
            for r in requests:
                by_pool.setdefault(str(r.get("app_pool") or "unknown"), []).append(int(r.get("elapsed_ms") or 0))
            for pool, elapsed in by_pool.items():
                points.append(
                    MetricPoint(
                        measurement="iis_live_requests",
                        tags={**base_tags, "app_pool": pool},
                        fields={
                            "slow_count": float(len(elapsed)),
                            "max_elapsed_ms": float(max(elapsed)),
                            "avg_elapsed_ms": float(sum(elapsed) / len(elapsed)),
                        },
                        timestamp=ts,
                    )
                )

        # --- host system --------------------------------------------------- #
        system = raw.get("system") or {}
        if system:
            points.append(
                MetricPoint(
                    measurement="iis_system",
                    tags=base_tags,
                    fields={
                        k: v for k, v in {
                            "uptime_seconds": _f(system.get("uptime_seconds")),
                            "total_memory_mb": _f(system.get("total_memory_mb")),
                            "free_memory_mb": _f(system.get("free_memory_mb")),
                            "logical_processors": _f(system.get("logical_processors")),
                        }.items() if v is not None
                    },
                    timestamp=ts,
                )
            )
            for disk in system.get("disks") or []:
                points.append(
                    MetricPoint(
                        measurement="iis_disk",
                        tags={**base_tags, "drive": str(disk.get("drive"))},
                        fields={
                            "free_gb": _f(disk.get("free_gb")) or 0.0,
                            "size_gb": _f(disk.get("size_gb")) or 0.0,
                            "percent_free": _f(disk.get("percent_free")) or 0.0,
                        },
                        timestamp=ts,
                    )
                )

        # --- access-log rollups -------------------------------------------- #
        # Per-site latency percentiles and status mix, plus the top endpoints
        # by total time cost. The per-URL series is what makes "the portal got
        # slower at 14:00" answerable as "/orders/{id}/lines went from 400 ms
        # to 3.2 s at 14:00" without anyone having to log on to a server.
        for entry in raw.get("logs") or []:
            site = str(entry.get("site") or "unknown")
            taken = entry.get("time_taken") or {}
            classes = entry.get("status_class") or {}
            fields = {
                "requests": _f(entry.get("requests")) or 0.0,
                "bytes_sent": _f(entry.get("bytes_sent")) or 0.0,
                "avg_ms": _f(taken.get("avg")),
                "p50_ms": _f(taken.get("p50")),
                "p90_ms": _f(taken.get("p90")),
                "p95_ms": _f(taken.get("p95")),
                "p99_ms": _f(taken.get("p99")),
                "max_ms": _f(taken.get("max")),
                "status_2xx": _f(classes.get("2xx")),
                "status_3xx": _f(classes.get("3xx")),
                "status_4xx": _f(classes.get("4xx")),
                "status_5xx": _f(classes.get("5xx")),
            }
            fields = {k: v for k, v in fields.items() if v is not None}
            points.append(
                MetricPoint(
                    measurement="iis_site_log",
                    tags={**base_tags, "site": site},
                    fields=fields,
                    timestamp=ts,
                )
            )
            # Only the top endpoints go to Influx. Writing a series per URL on
            # a site with ten thousand distinct paths would turn the metric
            # store into a cardinality problem, and the long tail is not what
            # anyone looks at.
            for row in (entry.get("top_urls") or [])[:10]:
                points.append(
                    MetricPoint(
                        measurement="iis_url",
                        tags={**base_tags, "site": site, "url": str(row.get("url") or "")},
                        fields={
                            k: v for k, v in {
                                "hits": _f(row.get("hits")),
                                "errors": _f(row.get("errors")),
                                "server_errors": _f(row.get("server_errors")),
                                "avg_ms": _f(row.get("avg_ms")),
                                "p95_ms": _f(row.get("p95_ms")),
                                "max_ms": _f(row.get("max_ms")),
                                "total_ms": _f(row.get("total_ms")),
                            }.items() if v is not None
                        },
                        timestamp=ts,
                    )
                )

        # --- outbound dependencies ------------------------------------------ #
        for dep in raw.get("dependencies") or []:
            points.append(
                MetricPoint(
                    measurement="iis_dependency",
                    tags={
                        **base_tags,
                        "app_pool": str(dep.get("app_pool") or "unknown"),
                        "target": str(dep.get("target") or dep.get("address") or "unknown"),
                        "port": str(dep.get("port") or 0),
                        "kind": str(dep.get("kind") or "other"),
                    },
                    fields={"connections": _f(dep.get("connections")) or 0.0},
                    timestamp=ts,
                )
            )

        # --- http.sys rejections ------------------------------------------ #
        httperr = raw.get("httperr") or {}
        for reason, count in (httperr.get("reasons") or {}).items():
            points.append(
                MetricPoint(
                    measurement="iis_httperr",
                    tags={**base_tags, "reason": str(reason)},
                    fields={"count": float(count)},
                    timestamp=ts,
                )
            )

        # --- collector self-telemetry -------------------------------------- #
        points.append(
            MetricPoint(
                measurement="iis_collector",
                tags={**base_tags, "mode": node.get("collection_mode", "agentless")},
                fields={"errors": float(len(raw.get("errors") or [])), "ok": 1.0},
                timestamp=ts,
            )
        )
        return points


# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #
_MEASUREMENT_MAP = {
    "http service request queues": "http_queue",
    "w3svc_w3wp": "iis_w3wp",
    "web service": "iis_site",
    "asp.net applications": "aspnet_app",
    "asp.net": "aspnet",
    ".net clr memory": "clr_memory",
    ".net clr locksandthreads": "clr_threads",
    ".net clr exceptions": "clr_exceptions",
    ".net data provider for sqlserver": "sql_client",
    "process": "process",
    "processor": "cpu",
    "memory": "memory",
    "system": "system",
    "tcpv4": "tcp",
    # Storage and network latency: the two causes of application slowness
    # that are invisible from inside the application.
    "logicaldisk": "disk_perf",
    "network interface": "net_if",
}


def _is_transient(exc: BaseException) -> bool:
    """Transport faults a fresh session can fix. Auth failures, read timeouts
    and WSMan faults (quota, access denied) are not.

    A WinRMTransportError only reaches here when the body was NOT a WSMan
    fault - pypsrp turns real faults into WSManFaultError and logs "Failed to
    parse WSManFault message" for the rest: an empty 400/500, an HTTP.sys 503
    while WinRM restarts, a proxy's HTML page. None of those is something the
    node said about our request, so one retry on a fresh session is safe. 401
    never gets here (AuthenticationError), so no AD lockout risk."""
    import requests
    from pypsrp.exceptions import WinRMTransportError

    if isinstance(exc, requests.exceptions.ReadTimeout):
        return False
    if isinstance(exc, (requests.exceptions.ConnectionError, requests.exceptions.ChunkedEncodingError)):
        return True
    return isinstance(exc, WinRMTransportError)


def _field_name(counter: str) -> str:
    name = counter.lower()
    for ch in (" ", "/", "-", "%", "#", ".", "(", ")"):
        name = name.replace(ch, "_")
    while "__" in name:
        name = name.replace("__", "_")
    return name.strip("_") or "value"


def _pool_for_instance(instance: str, raw: dict[str, Any]) -> str | None:
    """Map a counter instance back to the application pool that owns it.

    Three shapes turn up, and only the first two carry enough to resolve:

      1234_PoolName   W3SVC_W3WP - pid and pool, straight from IIS
      w3wp_1234       .NET counters with ProcessNameFormat=1 - pid, resolvable
                      against the worker list
      w3wp, w3wp#2    .NET counters at the Windows default - neither pid nor
                      pool, and the ordinal is assigned by start order, so it
                      cannot be resolved at all

    The third case is why per-application exception counts need a registry
    change on multi-pool servers. Guessing from the ordinal would attribute one
    application's exceptions to another, which is worse than reporting nothing:
    the number would look authoritative and be wrong.
    """
    if "_" in instance:
        head, _, tail = instance.partition("_")
        # 1234_PoolName
        if head.isdigit() and tail:
            return tail
        # w3wp_1234 (ProcessNameFormat=1)
        if tail.isdigit():
            for wp in raw.get("worker") or []:
                if str(wp.get("pid")) == tail:
                    return str(wp.get("app_pool"))
    for wp in raw.get("worker") or []:
        pid = str(wp.get("pid") or "")
        if pid and pid in instance:
            return str(wp.get("app_pool"))
    return None


def _parse_time(value: Any) -> datetime | None:
    if not value:
        return None
    try:
        dt = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except (ValueError, TypeError):
        return None


def _f(value: Any) -> float | None:
    if value is None:
        return None
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


collector = WinRMCollector()
