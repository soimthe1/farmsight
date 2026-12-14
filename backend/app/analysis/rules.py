"""
Tier 1: deterministic rules.

Every rule is a pure function over a NodeSnapshot returning zero or more
RawFinding objects. No model is involved. This is deliberate: detection must be
reproducible and defensible in a review, and a rule that fires must be
explainable by pointing at a number and a threshold.

The LLM only ever sees the findings these rules produce.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable

from app.core.config import settings

T = settings.thresholds


@dataclass
class NodeSnapshot:
    """Everything one rule pass needs about a single node."""
    hostname: str
    cluster: str
    raw: dict[str, Any]
    counters: dict[str, float] = field(default_factory=dict)
    reachable: bool = True
    error: str | None = None
    # Whether this cycle actually asked the node for its inventory. Must be
    # stated, not inferred from the payload: collect_node.ps1 initialises
    # `sites` and `pools` as empty arrays on every reply it sends, so "the key
    # is missing" is never true and any rule testing for it fires on every
    # metrics cycle.
    inventory_collected: bool = False


@dataclass
class RawFinding:
    rule_id: str
    severity: str                     # info | warning | critical
    title_en: str
    title_ar: str
    entity_type: str = "node"         # node | site | pool | cluster
    entity_name: str | None = None
    detector: str = "rule"
    evidence: dict[str, Any] = field(default_factory=dict)
    metric_value: float | None = None
    threshold_value: float | None = None
    predicted_breach_at: datetime | None = None
    confidence: float | None = None


RuleFn = Callable[[NodeSnapshot], list[RawFinding]]
REGISTRY: list[RuleFn] = []


def rule(fn: RuleFn) -> RuleFn:
    REGISTRY.append(fn)
    return fn


def _counter(snap: NodeSnapshot, needle: str, instance: str | None = None) -> float | None:
    """Fuzzy counter lookup. Counter paths vary slightly across Windows builds,
    so match on a normalised substring rather than an exact path."""
    needle = needle.lower()
    for path, sample in (snap.raw.get("counters") or {}).items():
        if needle not in path.lower():
            continue
        if instance and instance.lower() not in str(sample.get("instance", "")).lower():
            continue
        try:
            return float(sample.get("value"))
        except (TypeError, ValueError):
            continue
    return None


def _counters_all(snap: NodeSnapshot, needle: str) -> list[tuple[str, float]]:
    out: list[tuple[str, float]] = []
    needle = needle.lower()
    for path, sample in (snap.raw.get("counters") or {}).items():
        if needle in path.lower():
            try:
                out.append((str(sample.get("instance") or ""), float(sample.get("value"))))
            except (TypeError, ValueError):
                continue
    return out


# --------------------------------------------------------------------------- #
# Availability
# --------------------------------------------------------------------------- #
@rule
def r_node_unreachable(snap: NodeSnapshot) -> list[RawFinding]:
    if snap.reachable:
        return []
    return [
        RawFinding(
            rule_id="node.unreachable",
            severity="critical",
            title_en=f"Node {snap.hostname} is not responding to collection",
            title_ar=f"العقدة {snap.hostname} لا تستجيب لعملية الجمع",
            evidence={"error": snap.error, "transport": "winrm"},
        )
    ]


@rule
def r_stopped_pools(snap: NodeSnapshot) -> list[RawFinding]:
    out = []
    for pool in snap.raw.get("pools") or []:
        state = str(pool.get("state", "")).lower()
        if state and state not in {"started", "starting"}:
            out.append(
                RawFinding(
                    rule_id="pool.not_started",
                    severity="critical",
                    entity_type="pool",
                    entity_name=pool.get("name"),
                    title_en=f"Application pool '{pool.get('name')}' is {pool.get('state')}",
                    title_ar=f"مجمع التطبيقات '{pool.get('name')}' في حالة {pool.get('state')}",
                    evidence={"state": pool.get("state"), "start_mode": pool.get("start_mode")},
                )
            )
    return out


@rule
def r_stopped_sites(snap: NodeSnapshot) -> list[RawFinding]:
    out = []
    for site in snap.raw.get("sites") or []:
        state = str(site.get("state", "")).lower()
        if state and state != "started":
            out.append(
                RawFinding(
                    rule_id="site.not_started",
                    severity="critical",
                    entity_type="site",
                    entity_name=site.get("name"),
                    title_en=f"Site '{site.get('name')}' is {site.get('state')}",
                    title_ar=f"الموقع '{site.get('name')}' في حالة {site.get('state')}",
                    evidence={"state": site.get("state"), "app_pool": site.get("app_pool")},
                )
            )
    return out


# --------------------------------------------------------------------------- #
# Request pressure
# --------------------------------------------------------------------------- #
@rule
def r_http_queue_depth(snap: NodeSnapshot) -> list[RawFinding]:
    out = []
    for instance, value in _counters_all(snap, "currentqueuesize"):
        if value >= T.queue_length_critical:
            sev = "critical"
        elif value >= T.queue_length_warn:
            sev = "warning"
        else:
            continue
        out.append(
            RawFinding(
                rule_id="http.queue_depth",
                severity=sev,
                entity_type="pool",
                entity_name=instance or None,
                title_en=f"HTTP request queue depth {int(value)} on '{instance or 'default'}'",
                title_ar=f"عمق قائمة انتظار الطلبات {int(value)} في '{instance or 'الافتراضي'}'",
                metric_value=value,
                threshold_value=float(T.queue_length_warn),
                evidence={
                    "queue": instance,
                    "current_depth": value,
                    "layer": "http.sys",
                    "note": "Queued at the kernel driver, before any worker process sees the request.",
                },
            )
        )
    return out


@rule
def r_rejected_requests(snap: NodeSnapshot) -> list[RawFinding]:
    out = []
    for instance, value in _counters_all(snap, "rejectedrequests"):
        if value <= 0:
            continue
        out.append(
            RawFinding(
                rule_id="http.rejected",
                severity="critical",
                entity_type="pool",
                entity_name=instance or None,
                title_en=f"http.sys rejected {int(value)} requests on '{instance or 'default'}'",
                title_ar=f"رفض http.sys عدد {int(value)} طلب في '{instance or 'الافتراضي'}'",
                metric_value=value,
                threshold_value=0.0,
                evidence={
                    "queue": instance,
                    "rejected": value,
                    "note": "These never reached IIS and are invisible in W3C logs.",
                },
            )
        )
    return out


@rule
def r_aspnet_queue(snap: NodeSnapshot) -> list[RawFinding]:
    queued = _counter(snap, r"asp.net\requests queued")
    if queued is None or queued < T.queue_length_warn:
        return []
    wait = _counter(snap, "request wait time") or 0.0
    return [
        RawFinding(
            rule_id="aspnet.queue",
            severity="critical" if queued >= T.queue_length_critical else "warning",
            title_en=f"{int(queued)} requests queued in ASP.NET",
            title_ar=f"{int(queued)} طلب في قائمة انتظار ASP.NET",
            metric_value=queued,
            threshold_value=float(T.queue_length_warn),
            evidence={"requests_queued": queued, "request_wait_time_ms": wait},
        )
    ]


@rule
def r_slow_live_requests(snap: NodeSnapshot) -> list[RawFinding]:
    reqs = snap.raw.get("requests") or []
    if len(reqs) < 5:
        return []
    by_pool: dict[str, list[dict]] = {}
    for r in reqs:
        by_pool.setdefault(str(r.get("app_pool") or "unknown"), []).append(r)

    out = []
    for pool, items in by_pool.items():
        if len(items) < 5:
            continue
        slowest = sorted(items, key=lambda x: int(x.get("elapsed_ms") or 0), reverse=True)[:5]
        # If most slow requests are stuck in the same pipeline stage, that stage
        # is the story - surface it rather than a generic "things are slow".
        stages: dict[str, int] = {}
        for r in items:
            stages[str(r.get("pipeline_state") or "unknown")] = stages.get(str(r.get("pipeline_state") or "unknown"), 0) + 1
        dominant_stage, dominant_count = max(stages.items(), key=lambda kv: kv[1])

        out.append(
            RawFinding(
                rule_id="request.slow_concentration",
                severity="warning",
                entity_type="pool",
                entity_name=pool,
                title_en=f"{len(items)} slow in-flight requests in pool '{pool}'",
                title_ar=f"{len(items)} طلب بطيء قيد التنفيذ في المجمع '{pool}'",
                metric_value=float(len(items)),
                evidence={
                    "slow_request_count": len(items),
                    "dominant_pipeline_stage": dominant_stage,
                    "dominant_stage_share": round(dominant_count / len(items), 2),
                    "slowest": [
                        {
                            "url": r.get("url"),
                            "verb": r.get("verb"),
                            "elapsed_ms": r.get("elapsed_ms"),
                            "module": r.get("module"),
                            "stage": r.get("pipeline_state"),
                        }
                        for r in slowest
                    ],
                },
            )
        )
    return out


# --------------------------------------------------------------------------- #
# Resource pressure
# --------------------------------------------------------------------------- #
@rule
def r_cpu(snap: NodeSnapshot) -> list[RawFinding]:
    cpu = _counter(snap, r"processor(_total)\% processor time")
    if cpu is None:
        return []
    if cpu >= T.cpu_critical:
        sev = "critical"
    elif cpu >= T.cpu_warn:
        sev = "warning"
    else:
        return []
    # Attribute to the heaviest worker so the finding is actionable.
    workers = sorted(_counters_all(snap, r"process(w3wp"), key=lambda kv: kv[1], reverse=True)
    return [
        RawFinding(
            rule_id="host.cpu",
            severity=sev,
            title_en=f"Host CPU at {cpu:.0f}%",
            title_ar=f"استخدام المعالج {cpu:.0f}%",
            metric_value=cpu,
            threshold_value=float(T.cpu_warn),
            evidence={"cpu_percent": cpu, "top_workers": workers[:3]},
        )
    ]


@rule
def r_worker_memory(snap: NodeSnapshot) -> list[RawFinding]:
    out = []
    for wp in snap.raw.get("worker") or []:
        pb = wp.get("private_bytes")
        if pb is None:
            continue
        mb = float(pb) / (1024 * 1024)
        if mb >= T.memory_critical_mb:
            sev = "critical"
        elif mb >= T.memory_warn_mb:
            sev = "warning"
        else:
            continue
        out.append(
            RawFinding(
                rule_id="worker.memory",
                severity=sev,
                entity_type="pool",
                entity_name=wp.get("app_pool"),
                title_en=f"Worker for '{wp.get('app_pool')}' holding {mb:,.0f} MB private bytes",
                title_ar=f"عملية العامل للمجمع '{wp.get('app_pool')}' تستهلك {mb:,.0f} ميجابايت",
                metric_value=mb,
                threshold_value=float(T.memory_warn_mb),
                evidence={
                    "pid": wp.get("pid"),
                    "private_bytes_mb": round(mb, 1),
                    "handles": wp.get("handles"),
                    "threads": wp.get("threads"),
                    "started": wp.get("start_time"),
                },
            )
        )
    return out


@rule
def r_gc_pressure(snap: NodeSnapshot) -> list[RawFinding]:
    time_in_gc = _counter(snap, "% time in gc")
    if time_in_gc is None or time_in_gc < 20:
        return []
    loh = _counter(snap, "large object heap size")
    return [
        RawFinding(
            rule_id="clr.gc_pressure",
            severity="critical" if time_in_gc >= 40 else "warning",
            title_en=f"CLR spending {time_in_gc:.0f}% of time in garbage collection",
            title_ar=f"وقت جمع المهملات في CLR يبلغ {time_in_gc:.0f}%",
            metric_value=time_in_gc,
            threshold_value=20.0,
            evidence={
                "percent_time_in_gc": time_in_gc,
                "large_object_heap_bytes": loh,
                "note": "Sustained values above 20% usually mean allocation rate, not heap size, is the problem.",
            },
        )
    ]


@rule
def r_thread_starvation(snap: NodeSnapshot) -> list[RawFinding]:
    """Contention rate rising together with lock queue length is the classic
    precursor to thread pool starvation - typically minutes of warning."""
    contention = _counter(snap, "contention rate")
    queue_len = _counter(snap, r"clr locksandthreads(.*)\current queue length") or _counter(snap, "current queue length")
    if contention is None or queue_len is None:
        return []
    if contention < 20 or queue_len < 5:
        return []
    return [
        RawFinding(
            rule_id="clr.thread_starvation",
            severity="critical" if queue_len >= 20 else "warning",
            title_en="Lock contention and thread queue are both elevated",
            title_ar="ارتفاع في التنازع على الأقفال وطول طابور الخيوط",
            metric_value=queue_len,
            threshold_value=5.0,
            evidence={
                "contention_rate_per_sec": contention,
                "lock_queue_length": queue_len,
                "note": "Leading indicator of thread pool starvation. Look for sync-over-async in request paths.",
            },
            confidence=0.7,
        )
    ]


@rule
def r_disk_space(snap: NodeSnapshot) -> list[RawFinding]:
    out = []
    for disk in (snap.raw.get("system") or {}).get("disks") or []:
        pct = float(disk.get("percent_free") or 100)
        if pct >= 15:
            continue
        out.append(
            RawFinding(
                rule_id="host.disk_space",
                severity="critical" if pct < 5 else "warning",
                title_en=f"Drive {disk.get('drive')} is {pct:.1f}% free",
                title_ar=f"القرص {disk.get('drive')} متبقٍ منه {pct:.1f}%",
                metric_value=pct,
                threshold_value=15.0,
                evidence={
                    "drive": disk.get("drive"),
                    "free_gb": disk.get("free_gb"),
                    "size_gb": disk.get("size_gb"),
                    "note": "IIS log directories are the usual cause on web tiers.",
                },
            )
        )
    return out


# --------------------------------------------------------------------------- #
# Reliability signals
# --------------------------------------------------------------------------- #
@rule
def r_pool_crashes(snap: NodeSnapshot) -> list[RawFinding]:
    """WAS event IDs that indicate a pool died or tripped rapid-fail."""
    interesting = {
        5009: ("terminated unexpectedly", "critical"),
        5011: ("worker process failed to start", "critical"),
        5002: ("rapid-fail protection triggered", "critical"),
        5010: ("failed to shut down in time", "warning"),
        5074: ("worker process ping failed", "warning"),
        5117: ("recycled on schedule", "info"),
        5186: ("recycled after reaching a limit", "info"),
    }
    counts: dict[int, int] = {}
    samples: dict[int, str] = {}
    for e in snap.raw.get("events") or []:
        eid = int(e.get("id") or 0)
        if eid in interesting:
            counts[eid] = counts.get(eid, 0) + 1
            samples.setdefault(eid, str(e.get("message") or "")[:400])

    out = []
    for eid, count in counts.items():
        desc, sev = interesting[eid]
        out.append(
            RawFinding(
                rule_id=f"was.event_{eid}",
                severity=sev,
                title_en=f"Application pool {desc} ({count}x, event {eid})",
                title_ar=f"مجمع التطبيقات: {desc} ({count} مرة، الحدث {eid})",
                metric_value=float(count),
                evidence={"event_id": eid, "occurrences": count, "sample_message": samples.get(eid)},
            )
        )
    return out


@rule
def r_httperr_reasons(snap: NodeSnapshot) -> list[RawFinding]:
    reasons = (snap.raw.get("httperr") or {}).get("reasons") or {}
    severe = {
        "QueueFull": ("critical", "Request queue was full - requests dropped at http.sys"),
        "AppOffline": ("critical", "App_offline.htm present or application unavailable"),
        "Timer_ConnectionIdle": ("info", "Idle connections closed - usually benign"),
        "Timer_MinBytesPerSecond": ("warning", "Client too slow, or response streaming stalled"),
        "Connection_Abandoned_By_AppPool": ("critical", "Worker process died mid-request"),
        "Connection_Dropped": ("warning", "Connection dropped before response completed"),
        "BadRequest": ("info", "Malformed requests"),
    }
    out = []
    for reason, count in reasons.items():
        if reason not in severe or int(count) < 3:
            continue
        sev, explanation = severe[reason]
        if sev == "info":
            continue
        out.append(
            RawFinding(
                rule_id=f"httperr.{reason.lower()}",
                severity=sev,
                title_en=f"HTTPERR: {reason} x{count}",
                title_ar=f"سجل أخطاء HTTP: {reason} × {count}",
                metric_value=float(count),
                evidence={"reason": reason, "count": count, "explanation": explanation},
            )
        )
    return out


@rule
def r_cert_expiry(snap: NodeSnapshot) -> list[RawFinding]:
    out = []
    for cert in snap.raw.get("certificates") or []:
        days = int(cert.get("days_left", 9999))
        if days > T.cert_expiry_warn_days:
            continue
        breach = None
        try:
            breach = datetime.fromisoformat(str(cert.get("not_after")).replace("Z", "+00:00"))
        except (ValueError, TypeError):
            pass
        out.append(
            RawFinding(
                rule_id="cert.expiring",
                severity="critical" if days <= 7 else "warning",
                detector="forecast",
                title_en=f"TLS certificate expires in {days} days",
                title_ar=f"شهادة TLS تنتهي خلال {days} يوم",
                metric_value=float(days),
                threshold_value=float(T.cert_expiry_warn_days),
                predicted_breach_at=breach,
                confidence=1.0,
                evidence={
                    "subject": cert.get("subject"),
                    "issuer": cert.get("issuer"),
                    "thumbprint": cert.get("thumbprint"),
                    "not_after": cert.get("not_after"),
                },
            )
        )
    return out


# --------------------------------------------------------------------------- #
# Configuration linting - predictable problems, found before they bite
# --------------------------------------------------------------------------- #
@rule
def r_config_lint(snap: NodeSnapshot) -> list[RawFinding]:
    out = []
    for pool in snap.raw.get("pools") or []:
        name = pool.get("name")

        # Pools discovered through collect_node.ps1's appcmd.exe fallback (used
        # when the WebAdministration module isn't installed) carry only name,
        # state and pipeline mode - none of the recycling/failure/processModel
        # detail these checks read. Linting them would report every default as
        # a misconfiguration, because "absent" and "disabled" look identical
        # through .get(). Skip rather than guess.
        if str(pool.get("source") or "") == "appcmd":
            continue

        if int(pool.get("idle_timeout_min") or 0) > 0 and str(pool.get("start_mode", "")).lower() != "alwaysrunning":
            out.append(
                RawFinding(
                    rule_id="config.idle_timeout",
                    severity="info",
                    detector="config",
                    entity_type="pool",
                    entity_name=name,
                    title_en=f"Pool '{name}' idles out after {pool.get('idle_timeout_min')} min",
                    title_ar=f"المجمع '{name}' يتوقف بعد {pool.get('idle_timeout_min')} دقيقة من الخمول",
                    evidence={
                        "idle_timeout_minutes": pool.get("idle_timeout_min"),
                        "start_mode": pool.get("start_mode"),
                        "impact": "First request after idle pays full application startup cost.",
                    },
                )
            )

        if not pool.get("rapid_fail", True):
            out.append(
                RawFinding(
                    rule_id="config.rapid_fail_disabled",
                    severity="warning",
                    detector="config",
                    entity_type="pool",
                    entity_name=name,
                    title_en=f"Rapid-fail protection is disabled on '{name}'",
                    title_ar=f"حماية الفشل السريع معطلة في '{name}'",
                    evidence={"impact": "A crash-looping worker will keep restarting without ever surfacing."},
                )
            )

        recycle_min = int(pool.get("recycle_minutes") or 0)
        if recycle_min and recycle_min <= 60:
            out.append(
                RawFinding(
                    rule_id="config.aggressive_recycle",
                    severity="warning",
                    detector="config",
                    entity_type="pool",
                    entity_name=name,
                    title_en=f"Pool '{name}' recycles every {recycle_min} min",
                    title_ar=f"المجمع '{name}' يُعاد تدويره كل {recycle_min} دقيقة",
                    metric_value=float(recycle_min),
                    evidence={
                        "recycle_minutes": recycle_min,
                        "impact": "Frequent recycling masks leaks and drops in-flight requests unless overlap is enabled.",
                    },
                )
            )

        if int(pool.get("max_processes") or 1) > 1:
            out.append(
                RawFinding(
                    rule_id="config.web_garden",
                    severity="info",
                    detector="config",
                    entity_type="pool",
                    entity_name=name,
                    title_en=f"Pool '{name}' runs as a web garden ({pool.get('max_processes')} processes)",
                    title_ar=f"المجمع '{name}' يعمل كحديقة ويب ({pool.get('max_processes')} عمليات)",
                    evidence={
                        "max_processes": pool.get("max_processes"),
                        "impact": "In-process session state and local caches will not be shared across workers.",
                    },
                )
            )
    return out


# --------------------------------------------------------------------------- #
# Collection health
# --------------------------------------------------------------------------- #
@rule
def r_collection_degraded(snap: NodeSnapshot) -> list[RawFinding]:
    """A node that answers WinRM but whose collection script hit errors inside
    individual stages.

    This exists because the failure mode it covers is otherwise completely
    silent: collect_node.ps1 runs with $ErrorActionPreference = 'SilentlyContinue'
    and records per-stage problems into its own `errors` array rather than
    failing the run, so the transport succeeds, the node is marked healthy,
    and the operator sees a node that looks fine and simply has no data. The
    most common real cause is the WebAdministration module / IIS scripting
    tools not being installed (IIS itself being installed is not enough), which
    takes out sites, pools and worker processes in one go while leaving perf
    counters working - i.e. graphs keep moving and every inventory panel stays
    empty."""
    errors = snap.raw.get("errors") or []
    if not snap.reachable or not errors:
        return []
    stages = sorted({str(e.get("stage") or "?") for e in errors})
    detail = "; ".join(
        f"{e.get('stage')}: {str(e.get('message') or '')[:200]}" for e in errors[:5]
    )
    return [
        RawFinding(
            rule_id="collection.stage_errors",
            severity="warning",
            title_en=f"Collection on {snap.hostname} succeeded with errors in: {', '.join(stages)}",
            title_ar=f"نجح الجمع على {snap.hostname} مع أخطاء في: {', '.join(stages)}",
            evidence={"stages": stages, "errors": errors[:10], "detail": detail},
        )
    ]


@rule
def r_no_inventory(snap: NodeSnapshot) -> list[RawFinding]:
    """Reachable, no script errors, and still zero sites and zero pools.

    An IIS host with no sites and no application pools at all is not a normal
    steady state - even a freshly installed IIS has 'Default Web Site' and
    'DefaultAppPool'. So this almost always means the inventory stage returned
    nothing rather than that there is nothing to return, and without this rule
    that difference is invisible: the fleet just looks quiet.

    Only meaningful on a cycle that actually asked for inventory. That used to
    be inferred from whether `sites`/`pools` were present in the payload, on
    the belief that a metrics-only cycle omits them. It does not - the
    collection script always initialises both as empty arrays - so the check
    passed on every cycle and this rule fired every twenty seconds against
    perfectly healthy nodes, opening an incident that the next inventory cycle
    resolved. The orchestrator now states it outright."""
    if not snap.reachable:
        return []
    if not snap.inventory_collected:
        return []  # metrics-only cycle: it was never asked, so it cannot answer
    if (snap.raw.get("sites") or []) or (snap.raw.get("pools") or []):
        return []
    return [
        RawFinding(
            rule_id="collection.no_inventory",
            severity="warning",
            title_en=f"{snap.hostname} is reachable but reported no sites and no application pools",
            title_ar=f"{snap.hostname} متاحة لكنها لم تُبلّغ عن أي مواقع أو مجمعات تطبيقات",
            evidence={
                "likely_cause": "The IIS PowerShell provider (IIS:\\ drive) was unavailable, so the "
                                "inventory stage silently returned nothing. Install the IIS "
                                "management scripting tools on the node: "
                                "Install-WindowsFeature Web-Scripting-Tools",
                "checked": ["IIS:\\Sites", "IIS:\\AppPools", "appcmd.exe fallback"],
            },
        )
    ]


# --------------------------------------------------------------------------- #
# Rules whose input only exists on an inventory ("heavy") cycle.
#
# collect_node.ps1 is invoked with -IncludeInventory / -IncludeConfig only
# every collection.inventory_interval_seconds, so on the ~14 metrics-only
# cycles in between, raw has no "pools"/"sites"/"certificates" keys and these
# rules cannot fire. That absence means "not evaluated", NOT "no longer true",
# and the orchestrator's auto-resolve sweep has to know the difference - see
# _raise_incidents(). Treating them the same way is what previously turned a
# single unchanging pool setting into one opened-and-resolved incident every
# five minutes, forever.
#
# MAINTENANCE: any new rule that reads snap.raw["pools"], ["sites"] or
# ["certificates"] must have its rule_id added here, or it will churn the same
# way.
# --------------------------------------------------------------------------- #
INVENTORY_DEPENDENT_RULES = frozenset({
    "pool.not_started",             # r_stopped_pools        - raw["pools"]
    "site.not_started",             # r_stopped_sites        - raw["sites"]
    "cert.expiring",                # r_cert_expiry          - raw["certificates"]
    "config.idle_timeout",          # r_config_lint          - raw["pools"]
    "config.rapid_fail_disabled",   # r_config_lint          - raw["pools"]
    "config.aggressive_recycle",    # r_config_lint          - raw["pools"]
    "config.web_garden",            # r_config_lint          - raw["pools"]
    "collection.no_inventory",      # r_no_inventory         - raw["sites"]/["pools"]
    "app.exception_logging_broken", # r_exception_logging_broken - raw["security"]
    # Applications and access-log rollups ride the same slow tick as the rest
    # of the inventory, so they are absent on every metrics-only cycle for
    # exactly the same reason and would churn in exactly the same way.
    "app.debug_compilation",        # r_app_debug_compilation - raw["applications"]
    "app.error_rate",               # r_app_error_rate        - raw["logs"]
    "app.slow_endpoint",            # r_app_slow_endpoint     - raw["logs"]
})


def rule_id_from_key(correlation_key: str) -> str:
    """The rule id is always the last colon-separated segment of a correlation
    key - `iis:{cluster}:{host}:{entity}:{rule_id}` for per-node incidents and
    `iis:{cluster}:*:{rule_id}` for cluster-wide ones (see
    analysis/correlation.py). Rule ids themselves use dots, never colons, so
    this split is unambiguous."""
    return correlation_key.rsplit(":", 1)[-1]


def needs_inventory(correlation_key: str) -> bool:
    return rule_id_from_key(correlation_key) in INVENTORY_DEPENDENT_RULES


# --------------------------------------------------------------------------- #
def evaluate(snap: NodeSnapshot) -> list[RawFinding]:
    findings: list[RawFinding] = []
    for fn in REGISTRY:
        try:
            findings.extend(fn(snap))
        except Exception as exc:  # noqa: BLE001 - one bad rule must not stop the pass
            findings.append(
                RawFinding(
                    rule_id="engine.rule_error",
                    severity="info",
                    title_en=f"Rule {fn.__name__} failed to evaluate",
                    title_ar=f"فشل تقييم القاعدة {fn.__name__}",
                    evidence={"rule": fn.__name__, "error": str(exc)},
                )
            )
    return findings


# --------------------------------------------------------------------------- #
# Applications
#
# These rules close the loop on the data the collector gathers about
# applications rather than servers. Everything they read - the access-log
# rollup, the web.config facts, the per-application counters - was already
# being collected and was only ever shown on a screen somebody had to think to
# open. A rule turns it into something that finds the reader instead.
# --------------------------------------------------------------------------- #
@rule
def r_app_debug_compilation(snap: NodeSnapshot) -> list[RawFinding]:
    """debug="true" left on in production.

    The single most common reason an application is slower in production than
    the same code was in test, and it is a one-line fix. It disables request
    timeouts, prevents batch compilation and stops the optimising JIT - and it
    is invisible unless somebody opens the file, which is why it survives for
    years on estates that are otherwise well run.
    """
    out: list[RawFinding] = []
    for app in snap.raw.get("applications") or []:
        facts = app.get("config") or {}
        if not facts.get("debug_compilation"):
            continue
        name = _application_name(app)
        out.append(RawFinding(
            rule_id="app.debug_compilation",
            severity="critical",
            title_en=f"{name} is running with debug compilation enabled",
            title_ar=f"{name} يعمل مع تفعيل التصريف في وضع التصحيح",
            entity_type="site",
            entity_name=name,
            evidence={
                "path": app.get("physical_path"),
                "app_pool": app.get("app_pool"),
                "setting": 'system.web/compilation@debug="true"',
                "effect": "No request timeout, no batch compilation, unoptimised JIT.",
            },
        ))
    return out


@rule
def r_app_error_rate(snap: NodeSnapshot) -> list[RawFinding]:
    """Server errors as a proportion of requests, from the access log.

    Counters give an error RATE per second, which says nothing on its own: ten
    errors a second is catastrophic on a quiet site and unremarkable on a busy
    one. The access log has the denominator, so this is the first rule in the
    product that can talk about a percentage of requests.
    """
    out: list[RawFinding] = []
    for entry in snap.raw.get("logs") or []:
        total = int(entry.get("requests") or 0)
        if total < 50:
            continue  # too few requests for a proportion to mean anything
        server_errors = int((entry.get("status_class") or {}).get("5xx") or 0)
        ratio = server_errors / total
        if ratio < T.error_rate_warn:
            continue
        worst = (entry.get("error_urls") or [{}])[0]
        site = str(entry.get("site") or "")
        out.append(RawFinding(
            rule_id="app.error_rate",
            severity="critical" if ratio >= T.error_rate_warn * 4 else "warning",
            title_en=(f"{ratio * 100:.1f}% of requests to {site} are failing "
                      f"({server_errors} of {total})"),
            title_ar=f"{ratio * 100:.1f}٪ من الطلبات إلى {site} تفشل ({server_errors} من {total})",
            entity_type="site",
            entity_name=site,
            metric_value=round(ratio, 4),
            threshold_value=T.error_rate_warn,
            evidence={
                "requests": total,
                "server_errors": server_errors,
                "worst_endpoint": worst.get("url"),
                "worst_endpoint_errors": worst.get("errors"),
                "substatus": (entry.get("substatus") or [])[:4],
            },
        ))
    return out


@rule
def r_app_slow_endpoint(snap: NodeSnapshot) -> list[RawFinding]:
    """A named endpoint is slow, rather than "the site" being slow.

    An average response time across a whole site is the least useful number in
    web operations: one endpoint at nine seconds and forty at forty
    milliseconds averages to something that looks fine and helps nobody. This
    rule fires on the 95th percentile of a specific URL, with enough hits
    behind it to be a pattern rather than a cold start - so the finding names
    the page to open.
    """
    out: list[RawFinding] = []
    threshold = float(getattr(T, "endpoint_p95_warn_ms", 3000.0))
    for entry in snap.raw.get("logs") or []:
        site = str(entry.get("site") or "")
        for row in (entry.get("slow_urls") or [])[:3]:
            p95 = float(row.get("p95_ms") or 0.0)
            hits = int(row.get("hits") or 0)
            if p95 < threshold or hits < 10:
                continue
            url = str(row.get("url") or "")
            out.append(RawFinding(
                rule_id="app.slow_endpoint",
                severity="critical" if p95 >= threshold * 3 else "warning",
                title_en=f"{url} on {site} is taking {p95 / 1000:.1f}s at the 95th percentile",
                title_ar=f"{url} في {site} يستغرق {p95 / 1000:.1f} ثانية عند المئين ٩٥",
                entity_type="site",
                entity_name=site,
                metric_value=round(p95, 1),
                threshold_value=threshold,
                evidence={
                    "url": url,
                    "hits": hits,
                    "avg_ms": row.get("avg_ms"),
                    "max_ms": row.get("max_ms"),
                    "errors": row.get("errors"),
                    # Total time is what makes this worth someone's morning:
                    # a slow endpoint nobody calls is a curiosity.
                    "total_ms": row.get("total_ms"),
                },
            ))
    return out


@rule
def r_app_sql_connection_churn(snap: NodeSnapshot) -> list[RawFinding]:
    """New physical SQL connections per second, per application pool.

    A pooled application opens a handful of connections and keeps them. A
    steady stream of hard connects means pooling is being bypassed or reset,
    and the database sees it as churn - login storms, thread-pool pressure on
    the SQL instance - long before the web tier sees it as slowness. This is
    among the most valuable things the counters give up for free, and nothing
    was reading it.
    """
    out: list[RawFinding] = []
    threshold = float(getattr(T, "sql_hard_connects_warn", 5.0))
    for instance, value in _counters_all(snap, "hardconnectspersecond"):
        if value < threshold:
            continue
        pool = _pool_for_counter_instance(instance, snap)
        out.append(RawFinding(
            rule_id="app.sql_connection_churn",
            severity="warning",
            title_en=(f"{pool or 'A worker process'} is opening {value:.0f} new SQL "
                      f"connections a second"),
            title_ar=f"{pool or 'إحدى عمليات العمل'} تفتح {value:.0f} اتصال SQL جديد في الثانية",
            entity_type="pool" if pool else "node",
            entity_name=pool,
            metric_value=round(value, 2),
            threshold_value=threshold,
            evidence={
                "instance": instance,
                "meaning": ("Connection pooling is being bypassed or reset - a connection "
                            "string that varies per request, per-user credentials, or "
                            "connections not being disposed."),
            },
        ))
    return out


@rule
def r_exception_logging_broken(snap: NodeSnapshot) -> list[RawFinding]:
    """ASP.NET cannot write its error events, so unhandled exceptions on this
    server are invisible: the Exceptions page would read "none" because the
    evidence is never written, not because nothing fails. Seen as event 1301
    from the EventLogProvider (typically error 0x80070057)."""
    fails = (snap.raw.get("security") or {}).get("aspnet_eventlog_failures") or []
    if not fails:
        return []
    apps = sorted({f.get("app") or "/" for f in fails})
    return [RawFinding(
        rule_id="app.exception_logging_broken",
        severity="warning",
        title_en=f"ASP.NET cannot log exceptions on {snap.hostname}; exception tracking is blind there",
        title_ar=f"لا يستطيع ASP.NET تسجيل الاستثناءات على {snap.hostname}؛ تتبع الاستثناءات لا يرى شيئًا هناك",
        entity_type="host",
        entity_name="aspnet-eventlog",
        metric_value=float(len(fails)),
        threshold_value=1.0,
        evidence={
            "event_id": 1301, "applications": apps, "error": fails[0].get("error"),
            "last_seen": fails[0].get("time"),
            "fix": "Check that the 'ASP.NET 4.0.30319.0' event source is registered "
                   r"(HKLM\SYSTEM\CurrentControlSet\Services\EventLog\Application) and that the "
                   "Application log is not full; if the source is damaged, repair the ASP.NET 4.8 "
                   "Windows feature, then recycle the pools.",
        },
    )]


@rule
def r_app_exception_burst(snap: NodeSnapshot) -> list[RawFinding]:
    """Many unhandled exceptions of one type in one application, right now.

    Read from ASP.NET event 1309 in this cycle's event-log lookback, so it is
    a rate rather than a running total - an old bug that throws twice a day
    stays in the Exceptions list and out of the incident feed, while the same
    bug throwing forty times in ten minutes after a deployment is raised.
    """
    from app.analysis.exceptions import bursts  # local: keeps rule import light

    threshold = int(getattr(T, "exception_burst_warn", 10))
    out: list[RawFinding] = []
    for b in bursts(snap.raw.get("events") or [], threshold):
        app = b.get("app_path") or "/"
        short_type = b["exception_type"].rsplit(".", 1)[-1]
        out.append(RawFinding(
            rule_id="app.exception_burst",
            severity="critical" if b["count"] >= threshold * 5 else "warning",
            title_en=f"{b['count']} unhandled {short_type} in {app} on {snap.hostname}",
            title_ar=f"{b['count']} استثناء غير معالج من نوع {short_type} في {app} على {snap.hostname}",
            entity_type="site",
            entity_name=f"{app}:{short_type}"[:255],
            metric_value=float(b["count"]),
            threshold_value=float(threshold),
            evidence={
                "exception_type": b["exception_type"],
                "message": (b.get("message") or "")[:500],
                "app_path": app,
                "app_pool": b.get("app_pool"),
                "request_url": b.get("request_url"),
                "top_frame": b.get("top_frame"),
                "window_minutes": 10,
            },
        ))
    return out


def _application_name(app: dict[str, Any]) -> str:
    site = str(app.get("site") or "")
    path = str(app.get("path") or "/")
    return site if path in ("", "/") else f"{site}{path}"


def _pool_for_counter_instance(instance: str, snap: NodeSnapshot) -> str | None:
    """Resolve a .NET counter instance to its pool, or admit that it cannot be.

    Returns None for the `w3wp` / `w3wp#2` shapes, where the ordinal carries no
    process id. A finding that named the wrong application would be worse than
    one that names none.
    """
    workers = snap.raw.get("worker") or []
    if "_" in instance:
        head, _, tail = instance.partition("_")
        if head.isdigit() and tail:
            return tail
        if tail.isdigit():
            for wp in workers:
                if str(wp.get("pid")) == tail:
                    return str(wp.get("app_pool"))
    for wp in workers:
        pid = str(wp.get("pid") or "")
        if pid and pid in instance:
            return str(wp.get("app_pool"))
    return None
