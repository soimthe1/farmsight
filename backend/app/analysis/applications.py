"""Per-application analysis: what each application costs, and why it is slow.

Everything here is a pure function over plain dictionaries. Nothing touches
the database, InfluxDB or the network, which is what makes the attribution
logic testable against fixtures rather than against a sick production server
at two in the morning.

Why this module exists
----------------------
A performance counter answers "how slow", never "why". The estate already
collects eleven counters that each rule out a different cause of slowness,
and until now they were written to InfluxDB and read by nobody: a human still
had to know that 'Requests In Application Queue' rising while CPU sits at 12%
means thread starvation and not a slow database. That knowledge is what this
module encodes.

The causes are deliberately mutually exclusive at the top level. A request is
slow because it is waiting for a thread, or burning CPU, or blocked in GC, or
blocked on a lock, or waiting on something off this box - and each of those
has a different fix, a different owner, and a different next step. Reporting
all five at once is the same as reporting none.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

# --------------------------------------------------------------------------- #
# Thresholds.
#
# These are not tuned to this estate and are not meant to be: they are the
# long-standing IIS/.NET operational rules of thumb, which is what makes them
# defensible to somebody who has run these servers for fifteen years. Anything
# genuinely site-specific belongs in the statistical tier, which learns a
# baseline instead of asserting one.
# --------------------------------------------------------------------------- #
SLOW_REQUEST_MS = 1000.0        # a request a person would notice
HTTP_QUEUE_WARN = 20.0          # requests waiting at http.sys
HTTP_QUEUE_AGE_MS = 1000.0      # oldest item in the kernel queue
ASPNET_QUEUE_WARN = 1.0         # ASP.NET queues at zero on a healthy app
ASPNET_WAIT_MS = 500.0          # time spent in the queue before executing
CPU_SATURATED = 85.0            # percent of the whole box
GC_WARN = 20.0                  # percent of time in GC; >20 is the classic line
GC_CRITICAL = 40.0
CONTENTION_WARN = 50.0          # lock contentions per second
CLR_QUEUE_WARN = 5.0            # threads waiting on a managed lock
SQL_HARD_CONNECT_WARN = 5.0     # pooled apps hard-connect ~never
DISK_LATENCY_WARN_S = 0.025     # 25 ms a read is slow for anything serving web
MEMORY_LOW_MB = 512.0
EXCEPTION_RATE_WARN = 10.0      # thrown exceptions/sec; not all are errors
ERROR_RATE_WARN = 0.05          # 5% of requests returning 5xx


@dataclass
class Cause:
    """One candidate explanation for slowness, with the evidence for it."""
    code: str
    score: float
    title_en: str
    title_ar: str
    evidence: list[str] = field(default_factory=list)
    remedy_en: str = ""
    remedy_ar: str = ""

    def as_dict(self) -> dict[str, Any]:
        return {
            "code": self.code,
            "score": round(self.score, 2),
            "title_en": self.title_en,
            "title_ar": self.title_ar,
            "evidence": self.evidence,
            "remedy_en": self.remedy_en,
            "remedy_ar": self.remedy_ar,
        }


# Root-most first. When two causes score identically the one closer to the
# root wins, because the others are usually its symptoms: a pegged CPU
# produces an ASP.NET queue, which produces an http.sys queue, and reporting
# the kernel queue as the cause would send somebody to tune the wrong thing.
# Causes that describe the server rather than the application. See the
# discount applied in diagnose() for why they are held to a higher bar.
HOST_SCOPED = {"memory", "disk"}
HOST_SCOPE_DISCOUNT = 0.75

# The highest score each cause is allowed to reach.
#
# Without this, four different causes saturate at 1.0 during a real outage -
# when a pool is in trouble the kernel queue, the ASP.NET queue, the CPU and
# whatever is actually wrong all peg at once - and the ranking collapses into
# the precedence list alone, which buries a 44%-time-in-GC reading under a
# deep http.sys queue. A queue is a symptom far more often than it is a cause,
# so it is not permitted to outrank a measurement that names a mechanism.
CEILING = {
    "memory": 1.0,
    "disk": 1.0,
    "gc": 1.0,
    "contention": 1.0,
    "sql": 1.0,
    "downstream": 0.95,
    "cpu": 0.95,
    "queue.aspnet": 0.90,
    "queue.http": 0.85,
    "code": 0.80,
}

PRECEDENCE = [
    "memory",
    "disk",
    "gc",
    "contention",
    "sql",
    "downstream",
    "cpu",
    "queue.aspnet",
    "queue.http",
    "code",
]


def _num(value: Any, default: float = 0.0) -> float:
    try:
        if value is None:
            return default
        return float(value)
    except (TypeError, ValueError):
        return default


def diagnose(
    metrics: dict[str, Any],
    *,
    logical_processors: int = 1,
    live_requests: list[dict[str, Any]] | None = None,
    dependencies: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Name the dominant cause of slowness for one application pool.

    `metrics` is a flat dictionary of the counters the collector already
    gathers, named as the collector normalises them. Any key may be absent -
    a 2008 R2 box without the SQL client counters installed should degrade to
    a smaller set of candidate causes, not to an exception.

    Returns a dictionary rather than an object because it goes straight out
    over the API and into the UI, and a shape that survives json.dumps is one
    less translation layer to keep in step.
    """
    live_requests = live_requests or []
    dependencies = dependencies or []
    cores = max(1, int(logical_processors or 1))

    exec_ms = _num(metrics.get("request_execution_time"))
    http_queue = _num(metrics.get("http_queue_length"))
    http_queue_age = _num(metrics.get("http_queue_age_ms"))
    app_queue = _num(metrics.get("requests_in_application_queue"))
    aspnet_queued = _num(metrics.get("aspnet_requests_queued"))
    wait_ms = _num(metrics.get("aspnet_request_wait_ms"))
    executing = _num(metrics.get("requests_executing"))
    timed_out = _num(metrics.get("requests_timed_out"))
    cpu_process = _num(metrics.get("process_cpu_percent"))
    cpu_host = _num(metrics.get("host_cpu_percent"))
    gc_percent = _num(metrics.get("time_in_gc"))
    contention = _num(metrics.get("contention_rate"))
    clr_queue = _num(metrics.get("clr_queue_length"))
    hard_connects = _num(metrics.get("sql_hard_connects_per_sec"))
    sql_active = _num(metrics.get("sql_active_connections"))
    sql_pooled = _num(metrics.get("sql_pooled_connections"))
    disk_read_s = _num(metrics.get("disk_read_seconds"))
    disk_write_s = _num(metrics.get("disk_write_seconds"))
    available_mb = _num(metrics.get("available_mb"), default=-1.0)
    page_faults = _num(metrics.get("page_faults_per_sec"))
    exceptions = _num(metrics.get("exceptions_per_sec"))
    p95_ms = _num(metrics.get("p95_ms"))
    error_rate = _num(metrics.get("error_rate"))
    latency_ms = max(exec_ms, p95_ms)

    # Process CPU is reported per core by Windows: a process pinning two cores
    # of a four-core box reads as 200%. Normalising to a share of the whole
    # machine is the only way to compare it with the host figure or with an
    # application on a differently sized server.
    cpu_share = cpu_process / cores if cpu_process else 0.0

    causes: list[Cause] = []

    # --- memory ----------------------------------------------------------- #
    if 0 <= available_mb < MEMORY_LOW_MB:
        causes.append(Cause(
            code="memory",
            score=min(1.0, (MEMORY_LOW_MB - available_mb) / MEMORY_LOW_MB + 0.4),
            title_en="The server is short of memory",
            title_ar="الخادم يعاني من نقص في الذاكرة",
            evidence=[
                f"{available_mb:.0f} MB available on the host "
                f"(below the {MEMORY_LOW_MB:.0f} MB floor)",
            ] + ([f"{page_faults:.0f} page faults/sec in the worker process"]
                 if page_faults > 1000 else []),
            remedy_en=(
                "Everything on this server is competing for memory, so the application "
                "is waiting on the pager rather than on itself. Find what grew - a "
                "leaking pool, another role co-located on the box - before tuning the "
                "application."
            ),
            remedy_ar=(
                "كل ما يعمل على هذا الخادم يتنافس على الذاكرة، لذا فإن التطبيق ينتظر "
                "الذاكرة الافتراضية وليس نفسه. ابحث عن سبب النمو قبل ضبط التطبيق."
            ),
        ))

    # --- storage ---------------------------------------------------------- #
    worst_disk = max(disk_read_s, disk_write_s)
    if worst_disk > DISK_LATENCY_WARN_S:
        causes.append(Cause(
            code="disk",
            score=min(1.0, 0.4 + worst_disk / (DISK_LATENCY_WARN_S * 4)),
            title_en="Storage is responding slowly",
            title_ar="التخزين يستجيب ببطء",
            evidence=[
                f"{worst_disk * 1000:.0f} ms average disk latency "
                f"(over the {DISK_LATENCY_WARN_S * 1000:.0f} ms line)",
            ],
            remedy_en=(
                "The application is waiting on the disk under its content, its logs or "
                "its session state. This is a storage or SAN question, not an "
                "application one - the same slowness would appear for anything else "
                "hosted on that volume."
            ),
            remedy_ar=(
                "التطبيق ينتظر القرص. هذه مسألة تخزين وليست مسألة تطبيق - وسيظهر نفس "
                "البطء لأي شيء آخر مستضاف على وحدة التخزين نفسها."
            ),
        ))

    # --- garbage collection ------------------------------------------------ #
    if gc_percent > GC_WARN:
        causes.append(Cause(
            code="gc",
            score=min(1.0, 0.45 + (gc_percent - GC_WARN) / 60.0),
            title_en="The application is spending its time collecting garbage",
            title_ar="التطبيق يقضي وقته في تجميع المهملات",
            evidence=[
                f"{gc_percent:.0f}% of process time is spent in GC "
                f"(healthy is under {GC_WARN:.0f}%)",
            ],
            remedy_en=(
                "Managed threads are suspended while a collection runs, so every "
                "request pauses regardless of what it is doing. This is an allocation "
                "problem in the code - usually large object churn or a cache that is "
                "not one - and no amount of pool tuning will fix it."
            ),
            remedy_ar=(
                "يتم تعليق الخيوط المُدارة أثناء التجميع، لذا تتوقف كل طلب مؤقتًا. هذه "
                "مشكلة تخصيص ذاكرة في الشيفرة ولن يصلحها ضبط التجمّع."
            ),
        ))

    # --- lock contention --------------------------------------------------- #
    if contention > CONTENTION_WARN or clr_queue > CLR_QUEUE_WARN:
        causes.append(Cause(
            code="contention",
            # 50/sec is where contention becomes worth naming; severe cases run
            # in the high hundreds to thousands, so the scale runs to ~550/sec
            # rather than saturating at the warning line and outranking
            # everything else the moment it fires.
            score=min(1.0, 0.45 + contention / (CONTENTION_WARN * 20) + clr_queue / 40.0),
            title_en="Threads are blocking each other on locks",
            title_ar="الخيوط تتعارض على الأقفال",
            evidence=[
                f"{contention:.0f} lock contentions/sec",
                f"{clr_queue:.0f} threads waiting on a managed lock",
            ],
            remedy_en=(
                "Requests are queuing behind each other inside the application rather "
                "than waiting on anything external. Adding worker processes will not "
                "help if the lock is per-process, and will make it worse if the lock "
                "protects something shared."
            ),
            remedy_ar=(
                "الطلبات تنتظر بعضها داخل التطبيق وليس على مورد خارجي. زيادة عمليات "
                "العمل لن تساعد إذا كان القفل داخل العملية نفسها."
            ),
        ))

    # --- SQL --------------------------------------------------------------- #
    sql_targets = [d for d in dependencies if str(d.get("kind")) in {"sql_server", "oracle", "postgres", "mysql"}]
    if hard_connects > SQL_HARD_CONNECT_WARN:
        names = ", ".join(sorted({str(d.get("target") or d.get("address")) for d in sql_targets})[:3])
        causes.append(Cause(
            code="sql",
            score=min(1.0, 0.45 + hard_connects / (SQL_HARD_CONNECT_WARN * 8)),
            title_en="The application is opening new database connections constantly",
            title_ar="التطبيق يفتح اتصالات قاعدة بيانات جديدة باستمرار",
            evidence=[
                f"{hard_connects:.1f} new physical SQL connections/sec - a pooled "
                f"application opens a handful and keeps them",
                f"{sql_active:.0f} active, {sql_pooled:.0f} pooled",
            ] + ([f"talking to {names}"] if names else []),
            remedy_en=(
                "Connection pooling is being bypassed or reset - a connection string "
                "that varies per request, credentials switched per user, or connections "
                "not being disposed. Each hard connect costs a handshake and, on a "
                "domain, a Kerberos round trip; the database sees this as churn long "
                "before the web tier sees it as slowness."
            ),
            remedy_ar=(
                "يتم تجاوز تجميع الاتصالات أو إعادة تعيينه. كل اتصال فعلي جديد يكلف "
                "مصافحة كاملة، وقاعدة البيانات ترى ذلك قبل أن تراه طبقة الويب."
            ),
        ))

    # --- waiting on something off this box --------------------------------- #
    # The signature is specific and worth stating plainly: requests are
    # executing (so they have threads), they are taking a long time, and the
    # process is not busy. Nothing on this server is the bottleneck.
    waiting = [r for r in live_requests
               if str(r.get("pipeline_state") or "").lower() in
               {"executerequesthandler", "executehandler"}]
    external = [d for d in dependencies if not d.get("loopback")]
    # An idle process and a slow request are consistent with an external wait,
    # but they are not evidence of one. Saying "it is waiting on something
    # outside this server" when nothing is known to BE outside this server
    # sends somebody to look at a dependency list that does not exist, so the
    # claim requires either an in-flight request sitting in the handler or at
    # least one discovered outbound dependency. Without those it falls through
    # to the honest answer: the application's own code.
    if (latency_ms > SLOW_REQUEST_MS and cpu_share < 40.0 and gc_percent < GC_WARN
            and executing > 0 and (waiting or external)):
        targets = sorted({str(d.get("target") or d.get("address")) for d in external})[:4]
        causes.append(Cause(
            code="downstream",
            score=min(1.0, 0.4 + latency_ms / 10000.0 + (0.15 if waiting else 0.0)),
            title_en="Requests are waiting on something outside this server",
            title_ar="الطلبات تنتظر شيئًا خارج هذا الخادم",
            evidence=[
                f"{latency_ms:.0f} ms per request while the worker process uses only "
                f"{cpu_share:.0f}% of the machine",
            ] + ([f"{len(waiting)} in-flight requests are in the handler, not queued"]
                 if waiting else [])
              + ([f"this pool currently talks to: {', '.join(targets)}"] if targets else []),
            remedy_en=(
                "The application has a thread and is using it to wait. Work down the "
                "dependency list - a database, a directory, a web service - rather "
                "than tuning the pool, which has nothing to do."
            ),
            remedy_ar=(
                "التطبيق لديه خيط تنفيذ ويستخدمه في الانتظار. تتبّع قائمة الاعتماديات "
                "بدلاً من ضبط تجمّع التطبيقات الذي لا عمل لديه."
            ),
        ))

    # --- CPU --------------------------------------------------------------- #
    if cpu_share > CPU_SATURATED or cpu_host > CPU_SATURATED:
        causes.append(Cause(
            code="cpu",
            score=min(1.0, 0.45 + max(cpu_share, cpu_host) / 150.0),
            title_en="The application is CPU bound",
            title_ar="التطبيق مقيّد بالمعالج",
            evidence=[
                f"worker process at {cpu_share:.0f}% of a {cores}-core machine",
                f"host at {cpu_host:.0f}%",
            ],
            remedy_en=(
                "There is no spare processor time, so every additional request makes "
                "every other request slower. Either the work per request has grown or "
                "the traffic has; the request table says which."
            ),
            remedy_ar=(
                "لا يوجد وقت معالج فائض، لذا كل طلب إضافي يبطئ بقية الطلبات. إما أن "
                "العمل لكل طلب قد زاد أو أن حركة المرور زادت."
            ),
        ))

    # --- ASP.NET queue / thread starvation ---------------------------------- #
    if app_queue >= ASPNET_QUEUE_WARN or aspnet_queued >= ASPNET_QUEUE_WARN or wait_ms > ASPNET_WAIT_MS:
        causes.append(Cause(
            code="queue.aspnet",
            score=min(1.0, 0.4 + max(app_queue, aspnet_queued) / 50.0 + wait_ms / 5000.0),
            title_en="Requests are queuing for a thread inside ASP.NET",
            title_ar="الطلبات تنتظر خيط تنفيذ داخل ASP.NET",
            evidence=[
                (f"{app_queue:.0f} requests queued for this application"
                 if app_queue >= ASPNET_QUEUE_WARN
                 else f"{aspnet_queued:.0f} requests queued across ASP.NET on this "
                      f"server (machine-wide counter)"),
                f"{wait_ms:.0f} ms average wait before a request starts executing",
            ] + ([f"{timed_out:.0f} requests have timed out"] if timed_out > 0 else []),
            remedy_en=(
                "Requests arrive and wait, which means every thread is already busy - "
                "usually blocked on synchronous I/O rather than computing. Raising the "
                "thread limit buys time; making the blocking calls asynchronous is the "
                "fix."
            ),
            remedy_ar=(
                "تصل الطلبات وتنتظر، ما يعني أن كل الخيوط مشغولة - غالبًا محجوزة على "
                "إدخال/إخراج متزامن. رفع حد الخيوط يكسب وقتًا، والحل هو جعل الاستدعاءات "
                "غير متزامنة."
            ),
        ))

    # --- kernel queue -------------------------------------------------------- #
    if http_queue > HTTP_QUEUE_WARN or http_queue_age > HTTP_QUEUE_AGE_MS:
        causes.append(Cause(
            code="queue.http",
            score=min(1.0, 0.35 + http_queue / 200.0 + http_queue_age / 10000.0),
            title_en="Requests are backing up before they reach the application",
            title_ar="الطلبات تتراكم قبل أن تصل إلى التطبيق",
            evidence=[
                f"{http_queue:.0f} requests in the http.sys queue",
                f"oldest has been waiting {http_queue_age:.0f} ms",
            ],
            remedy_en=(
                "The kernel has accepted these requests and the worker process has not "
                "taken them. A pool that is stopped, recycling, or in rapid-fail "
                "protection looks exactly like this - check the pool state before "
                "assuming load."
            ),
            remedy_ar=(
                "قبِلت النواة هذه الطلبات ولم تستلمها عملية العمل. تجمّع متوقف أو قيد "
                "إعادة التشغيل يبدو تمامًا هكذا - تحقق من حالة التجمّع قبل افتراض الحمل."
            ),
        ))

    # --- nothing systemic: it is the application itself ---------------------- #
    if latency_ms > SLOW_REQUEST_MS and not causes:
        causes.append(Cause(
            code="code",
            score=0.35 + min(0.4, latency_ms / 20000.0),
            title_en="The application itself is slow",
            title_ar="التطبيق نفسه بطيء",
            evidence=[
                f"{latency_ms:.0f} ms per request with no queueing, no GC pressure, "
                f"no lock contention and no CPU saturation",
            ] + ([f"{exceptions:.0f} exceptions/sec being thrown"]
                 if exceptions > EXCEPTION_RATE_WARN else [])
              + ([f"{error_rate * 100:.1f}% of requests are failing"]
                 if error_rate > ERROR_RATE_WARN else []),
            remedy_en=(
                "Every infrastructure explanation has been ruled out by a counter, so "
                "the time is being spent in the application's own work. Start from the "
                "slowest endpoints - they are listed with this application."
            ),
            remedy_ar=(
                "تم استبعاد كل التفسيرات المتعلقة بالبنية التحتية، لذا يُقضى الوقت داخل "
                "عمل التطبيق نفسه. ابدأ من أبطأ نقاط النهاية المدرجة مع هذا التطبيق."
            ),
        ))

    # Host-scoped causes are discounted against application-scoped ones.
    #
    # Available memory, disk latency and host CPU are properties of the SERVER;
    # GC, lock contention, exception rate and the application's own queue are
    # properties of THIS APPLICATION. When both fire, the application-scoped
    # evidence is the better attribution, because the host-scoped signal is
    # equally true of every other application on the box and cannot, on its
    # own, explain why this one is the slow one. The discount is small: a
    # genuinely catastrophic disk still outranks mild GC pressure, which is
    # also correct.
    for cause in causes:
        if cause.code in HOST_SCOPED:
            cause.score *= HOST_SCOPE_DISCOUNT

    for cause in causes:
        cause.score = min(cause.score, CEILING.get(cause.code, 1.0))

    causes.sort(key=lambda c: (-c.score, PRECEDENCE.index(c.code)))
    primary = causes[0] if causes else None
    return {
        "slow": latency_ms > SLOW_REQUEST_MS or bool(causes),
        "latency_ms": round(latency_ms, 1),
        "primary_cause": primary.as_dict() if primary else None,
        # The top three for the card; the full list so nothing detected is
        # silently dropped when half a dozen things go wrong at once.
        "contributing": [c.as_dict() for c in causes[1:4]],
        "all_causes": [c.as_dict() for c in causes],
    }


# --------------------------------------------------------------------------- #
# What each application costs, and how heavily it is used
# --------------------------------------------------------------------------- #
def rank(applications: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Score applications by their share of the servers they run on.

    "Total cost" is expressed as a share of the estate's web tier, not as
    money: CPU seconds, resident memory and request-processing time are what
    an application actually consumes, and a percentage of those is a number
    that can be defended in a meeting. Inventing a currency figure from them
    would require a rate card this monitor does not have and should not guess.

    Input rows carry whatever is known; anything missing simply scores zero
    for that dimension rather than dropping the application off the list.
    """
    rows = [dict(a) for a in applications]
    totals = {
        "cpu": sum(_num(a.get("cpu_percent")) for a in rows) or 1.0,
        "memory": sum(_num(a.get("memory_mb")) for a in rows) or 1.0,
        "requests": sum(_num(a.get("requests")) for a in rows) or 1.0,
        "time": sum(_num(a.get("total_ms")) for a in rows) or 1.0,
    }
    for a in rows:
        cpu_share = _num(a.get("cpu_percent")) / totals["cpu"] * 100.0
        mem_share = _num(a.get("memory_mb")) / totals["memory"] * 100.0
        req_share = _num(a.get("requests")) / totals["requests"] * 100.0
        time_share = _num(a.get("total_ms")) / totals["time"] * 100.0
        a["cpu_share"] = round(cpu_share, 1)
        a["memory_share"] = round(mem_share, 1)
        a["request_share"] = round(req_share, 1)
        a["time_share"] = round(time_share, 1)
        # Weighted toward the two dimensions that are genuinely scarce on a
        # web tier. Request count alone would rank a static-content site above
        # the application that is actually holding the server down.
        a["cost_score"] = round(
            0.4 * cpu_share + 0.3 * mem_share + 0.3 * time_share, 1
        )
        requests = _num(a.get("requests"))
        a["error_rate"] = round(_num(a.get("errors")) / requests, 4) if requests else 0.0
    rows.sort(key=lambda a: a["cost_score"], reverse=True)
    return rows


# --------------------------------------------------------------------------- #
# Deployment practice
# --------------------------------------------------------------------------- #
_PRACTICE_CHECKS: list[tuple[str, str, str, str, str]] = [
    # key, severity, title_en, title_ar, detail_en
    ("debug_compilation", "critical",
     "Debug compilation is enabled in production",
     "تم تفعيل التصريف في وضع التصحيح في بيئة الإنتاج",
     "debug=\"true\" disables request timeouts, prevents batch compilation and stops "
     "ASP.NET from using the optimising JIT. It is the single most common reason a "
     "production application is slower than the same code on a developer's machine."),
    ("custom_errors_off", "warning",
     "Detailed error pages are being served to clients",
     "يتم عرض صفحات الأخطاء التفصيلية للعملاء",
     "customErrors mode=\"Off\" returns the stack trace, the source file path and the "
     "framework version to anyone who can trigger an error."),
    ("trace_enabled", "warning",
     "ASP.NET tracing is left on",
     "تم ترك تتبع ASP.NET مفعلاً",
     "Tracing keeps the last requests in memory and exposes them on trace.axd. It is a "
     "debugging aid that costs memory and leaks request contents."),
    ("session_inproc", "info",
     "Session state is held in the worker process",
     "حالة الجلسة محفوظة داخل عملية العمل",
     "InProc session state is lost on every recycle and is not shared between farm "
     "members, so users are signed out by ordinary maintenance and by any load "
     "balancer that does not pin them."),
    ("no_execution_timeout", "info",
     "Request execution timeout is effectively disabled",
     "مهلة تنفيذ الطلب معطلة فعليًا",
     "A very long executionTimeout lets one stuck request hold a thread indefinitely, "
     "which is how a single slow dependency turns into a queued application."),
    ("stdout_logging", "warning",
     "ASP.NET Core stdout logging is enabled",
     "تم تفعيل تسجيل stdout لـ ASP.NET Core",
     "stdoutLogEnabled writes every line the process emits to disk with no rotation. It "
     "is meant for diagnosing a failed start, not for running."),
]


def practice_issues(config_facts: dict[str, Any]) -> list[dict[str, Any]]:
    """Deployment practice problems visible in an application's web.config.

    Each of these is a setting somebody meant to change before go-live and
    did not. They are cheap to read, unambiguous, and every one of them has a
    measurable production cost - which is what separates them from style
    opinions the monitor has no business having.
    """
    facts = config_facts or {}
    flags = {
        "debug_compilation": bool(facts.get("debug_compilation")),
        "custom_errors_off": str(facts.get("custom_errors") or "").lower() == "off",
        "trace_enabled": bool(facts.get("trace_enabled")),
        "session_inproc": str(facts.get("session_state") or "").lower() == "inproc",
        # The ASP.NET default is 110 seconds. Anything past an hour is not a
        # timeout, it is the absence of one.
        "no_execution_timeout": _num(facts.get("execution_timeout")) >= 3600,
        "stdout_logging": bool(facts.get("aspnetcore_stdout")),
    }
    out: list[dict[str, Any]] = []
    for key, severity, title_en, title_ar, detail in _PRACTICE_CHECKS:
        if flags.get(key):
            out.append({
                "code": key,
                "severity": severity,
                "title_en": title_en,
                "title_ar": title_ar,
                "detail_en": detail,
            })
    return out


# --------------------------------------------------------------------------- #
# Did this deployment break anything?
# --------------------------------------------------------------------------- #
_COMPARED = [
    # key, label, direction (1 = higher is worse), relative threshold
    ("p95_ms", "95th percentile response time", 1, 0.25),
    ("avg_ms", "average response time", 1, 0.25),
    ("error_rate", "error rate", 1, 0.5),
    ("exceptions_per_sec", "exceptions thrown", 1, 0.5),
    ("cpu_percent", "CPU use", 1, 0.3),
    ("memory_mb", "memory use", 1, 0.3),
    ("sql_hard_connects_per_sec", "new SQL connections", 1, 0.5),
    ("requests", "request volume", 0, 0.3),
]


def deployment_impact(before: dict[str, Any], after: dict[str, Any]) -> dict[str, Any]:
    """Compare an application's behaviour either side of a deployment.

    This exists because "did the release break anything" is the question every
    change review asks and nobody can answer without a baseline. The answer is
    deliberately conservative: a metric has to move by a meaningful proportion
    AND by a meaningful absolute amount before it is reported, because a 95th
    percentile that rose from 4 ms to 6 ms is a 50% regression and is not news.

    Request volume is compared but never counted as a regression - traffic
    changing is information, not a fault.
    """
    changes: list[dict[str, Any]] = []
    regressions = 0
    improvements = 0

    for key, label, worse_when_higher, rel_threshold in _COMPARED:
        b = _num(before.get(key), default=-1.0)
        a = _num(after.get(key), default=-1.0)
        if b < 0 or a < 0:
            continue
        delta = a - b
        if b == 0:
            pct = 100.0 if a > 0 else 0.0
        else:
            pct = delta / b * 100.0
        # Absolute floors: below these a proportional change is noise.
        floor = {
            "p95_ms": 50.0, "avg_ms": 25.0, "error_rate": 0.01,
            "exceptions_per_sec": 1.0, "cpu_percent": 5.0, "memory_mb": 100.0,
            "sql_hard_connects_per_sec": 1.0, "requests": 20.0,
        }.get(key, 0.0)
        significant = abs(delta) >= floor and abs(pct) >= rel_threshold * 100.0
        direction = "worse" if (delta > 0) == bool(worse_when_higher) else "better"
        if not worse_when_higher:
            direction = "changed"
        if significant and direction == "worse":
            regressions += 1
        if significant and direction == "better":
            improvements += 1
        changes.append({
            "key": key,
            "label": label,
            "before": round(b, 3),
            "after": round(a, 3),
            "delta": round(delta, 3),
            "percent": round(pct, 1),
            "significant": significant,
            "direction": direction,
        })

    if regressions:
        verdict = "regressed"
        summary_en = (
            f"{regressions} measure{'s' if regressions > 1 else ''} got materially "
            f"worse after this deployment."
        )
        summary_ar = f"تدهورت {regressions} من المؤشرات بشكل ملموس بعد هذا النشر."
    elif improvements:
        verdict = "improved"
        summary_en = "Nothing regressed, and some measures improved."
        summary_ar = "لم يتدهور شيء، وتحسّنت بعض المؤشرات."
    else:
        verdict = "unchanged"
        summary_en = "Nothing moved materially either way."
        summary_ar = "لم يتغير شيء بشكل ملموس في أي اتجاه."

    return {
        "verdict": verdict,
        "regressions": regressions,
        "improvements": improvements,
        "summary_en": summary_en,
        "summary_ar": summary_ar,
        "changes": sorted(changes, key=lambda c: (not c["significant"], -abs(c["percent"]))),
    }


# --------------------------------------------------------------------------- #
# Turning the raw counter payload into per-application metrics
#
# This is the piece that was missing. The collector gathers forty-odd counters
# per node and writes them all to InfluxDB; what it never did was work out
# which of them belong to WHICH application, because the four counter
# categories that matter are indexed four different ways:
#
#   ASP.NET Applications(_LM_W3SVC_1_ROOT_shop)   site id + application path
#   Web Service(Default Web Site)                 site name
#   HTTP Service Request Queues(PortalPool)       application pool name
#   .NET CLR Memory(w3wp_4120) / Process(w3wp#1)  worker process
#
# Joining those four indexes is the difference between "this server is slow"
# and "the shop application under the portal site is slow". It is done here,
# as a pure function over the payload, so the join can be tested against a
# fixture instead of against a production outage.
# --------------------------------------------------------------------------- #
def aspnet_instance(site_id: int | None, path: str) -> str | None:
    """The ASP.NET Applications counter instance for one application.

    IIS names them `_LM_W3SVC_<site id>_ROOT` for a site's root application and
    appends the application path with slashes turned into underscores for the
    rest. Without the site id there is nothing to build from, which is exactly
    why the collector records it.
    """
    if not site_id:
        return None
    base = f"_LM_W3SVC_{int(site_id)}_ROOT"
    clean = (path or "/").strip("/")
    if not clean:
        return base
    return base + "_" + clean.replace("/", "_")


def _pool_of_instance(instance: str, workers: list[dict[str, Any]]) -> str | None:
    """Resolve a worker-process counter instance to its application pool.

    `1234_PoolName` and `w3wp_1234` both resolve. Plain `w3wp` and `w3wp#2` do
    not: the ordinal is assigned by process start order and means nothing, so
    attributing them would put one application's exceptions on another's
    record. Returning None is the honest answer, and the UI says why.
    """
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


def _walk(raw: dict[str, Any]):
    """Yield (category, instance, counter, value) for every sample."""
    for path, sample in (raw.get("counters") or {}).items():
        text = str(path)
        category, _, rest = text.partition("\\")
        instance = str(sample.get("instance") or "")
        if "(" in category:
            category, _, tail = category.partition("(")
            if not instance:
                instance = tail.rstrip(")")
        try:
            value = float(sample.get("value"))
        except (TypeError, ValueError):
            continue
        yield category.strip().lower(), instance, rest.strip().lower(), value


def metrics_for_application(
    raw: dict[str, Any],
    *,
    site: str,
    site_id: int | None,
    path: str = "/",
    app_pool: str | None = None,
) -> dict[str, Any]:
    """Every counter that bears on one application, in one flat dictionary.

    Shaped for `diagnose()`. Absent counters are simply absent - on a server
    without the SQL client counters installed the SQL keys never appear, and
    diagnose() drops that candidate cause rather than reading a missing
    counter as a zero and declaring the connection pool healthy.
    """
    workers = raw.get("worker") or []
    pool_pids = {str(w.get("pid")) for w in workers
                 if app_pool and str(w.get("app_pool")) == app_pool}
    app_instance = (aspnet_instance(site_id, path) or "").lower()
    site_key = (site or "").lower()
    pool_key = (app_pool or "").lower()

    out: dict[str, Any] = {}
    # Values that must be summed across a web garden's worker processes, and
    # values where the worst process is what matters.
    summed: dict[str, float] = {}
    maxed: dict[str, float] = {}
    disk_read: list[float] = []
    disk_write: list[float] = []
    worker_instances: set[str] = set()

    for category, instance, counter, value in _walk(raw):
        inst_l = instance.lower()

        if category == "asp.net applications" and inst_l == app_instance:
            if "request execution time" in counter:
                out["request_execution_time"] = value
            elif "requests in application queue" in counter:
                out["requests_in_application_queue"] = value
            elif "requests executing" in counter:
                out["requests_executing"] = value
            elif "requests timed out" in counter:
                out["requests_timed_out"] = value
            elif "requests failed" in counter:
                out["requests_failed"] = value
            elif "requests not found" in counter:
                out["requests_not_found"] = value
            elif "requests not authorized" in counter:
                out["requests_not_authorized"] = value
            elif "pipeline instance count" in counter:
                out["pipeline_instances"] = value
            elif "errors total" in counter:
                out["errors_per_sec"] = value
            elif "cache total hit ratio" in counter:
                out["cache_hit_ratio"] = value
            elif "requests/sec" in counter or "requests / sec" in counter:
                out["requests_per_sec"] = value

        elif category == "asp.net" and not instance:
            if "requests queued" in counter:
                out["aspnet_requests_queued"] = value
            elif "request wait time" in counter:
                out["aspnet_request_wait_ms"] = value
            elif "requests rejected" in counter:
                out["aspnet_requests_rejected"] = value
            elif "worker process restarts" in counter:
                out["worker_process_restarts"] = value

        elif category == "web service" and inst_l == site_key:
            if "current connections" in counter:
                out["site_connections"] = value
            elif "bytes total" in counter:
                out["site_bytes_per_sec"] = value
            elif "total method requests" in counter:
                out["site_requests_per_sec"] = value

        elif category == "http service request queues" and pool_key and inst_l == pool_key:
            if "currentqueuesize" in counter:
                out["http_queue_length"] = value
            elif "maxqueueitemage" in counter:
                out["http_queue_age_ms"] = value
            elif "rejectedrequests" in counter:
                out["http_rejected"] = value
            elif "arrivalrate" in counter:
                out["http_arrival_rate"] = value

        elif category == "processor" and inst_l in {"_total", ""}:
            if "% processor time" in counter:
                out["host_cpu_percent"] = value

        elif category == "memory" and not instance:
            if "available mbytes" in counter:
                out["available_mb"] = value
            elif "committed bytes in use" in counter:
                out["host_committed_percent"] = value

        elif category == "logicaldisk" and inst_l not in {"_total", ""}:
            if "avg. disk sec/read" in counter:
                disk_read.append(value)
            elif "avg. disk sec/write" in counter:
                disk_write.append(value)

        elif category in {"process", ".net clr memory", ".net clr locksandthreads",
                          ".net clr exceptions", ".net data provider for sqlserver"}:
            if not app_pool:
                continue
            owner = _pool_of_instance(instance, workers)
            if owner is None:
                # An unattributable w3wp instance. Counted once so the UI can
                # explain the gap rather than silently under-reporting.
                if instance.lower().startswith("w3wp"):
                    worker_instances.add(instance)
                continue
            if owner != app_pool:
                continue
            if category == "process":
                if "% processor time" in counter:
                    summed["process_cpu_percent"] = summed.get("process_cpu_percent", 0.0) + value
                elif "private bytes" in counter:
                    summed["private_bytes"] = summed.get("private_bytes", 0.0) + value
                elif "handle count" in counter:
                    summed["handles"] = summed.get("handles", 0.0) + value
                elif "thread count" in counter:
                    summed["threads"] = summed.get("threads", 0.0) + value
                elif "page faults" in counter:
                    summed["page_faults_per_sec"] = summed.get("page_faults_per_sec", 0.0) + value
                elif "io data bytes" in counter:
                    summed["io_bytes_per_sec"] = summed.get("io_bytes_per_sec", 0.0) + value
            elif category == ".net clr memory":
                if "% time in gc" in counter:
                    maxed["time_in_gc"] = max(maxed.get("time_in_gc", 0.0), value)
                elif "gen 2 collections" in counter:
                    summed["gen2_collections"] = summed.get("gen2_collections", 0.0) + value
                elif "large object heap" in counter:
                    summed["loh_bytes"] = summed.get("loh_bytes", 0.0) + value
                elif "bytes in all heaps" in counter:
                    summed["heap_bytes"] = summed.get("heap_bytes", 0.0) + value
                elif "allocated bytes" in counter:
                    summed["allocated_bytes_per_sec"] = summed.get("allocated_bytes_per_sec", 0.0) + value
            elif category == ".net clr locksandthreads":
                if "contention rate" in counter:
                    summed["contention_rate"] = summed.get("contention_rate", 0.0) + value
                elif "current queue length" in counter:
                    maxed["clr_queue_length"] = max(maxed.get("clr_queue_length", 0.0), value)
                elif "logical threads" in counter:
                    summed["logical_threads"] = summed.get("logical_threads", 0.0) + value
            elif category == ".net clr exceptions":
                if "exceps thrown" in counter:
                    summed["exceptions_per_sec"] = summed.get("exceptions_per_sec", 0.0) + value
            elif category == ".net data provider for sqlserver":
                if "numberofactiveconnections" in counter:
                    summed["sql_active_connections"] = summed.get("sql_active_connections", 0.0) + value
                elif "numberofpooledconnections" in counter:
                    summed["sql_pooled_connections"] = summed.get("sql_pooled_connections", 0.0) + value
                elif "numberofnonpooledconnections" in counter:
                    summed["sql_nonpooled_connections"] = summed.get("sql_nonpooled_connections", 0.0) + value
                elif "hardconnectspersecond" in counter:
                    summed["sql_hard_connects_per_sec"] = summed.get("sql_hard_connects_per_sec", 0.0) + value
                elif "numberofreclaimedconnections" in counter:
                    summed["sql_reclaimed_connections"] = summed.get("sql_reclaimed_connections", 0.0) + value

    out.update(summed)
    out.update(maxed)
    if disk_read:
        out["disk_read_seconds"] = max(disk_read)
    if disk_write:
        out["disk_write_seconds"] = max(disk_write)
    if "private_bytes" in out:
        out["memory_mb"] = round(out["private_bytes"] / (1024 * 1024), 1)
    cores = int((raw.get("system") or {}).get("logical_processors") or 0)
    if cores:
        out["cores"] = float(cores)
    if "process_cpu_percent" in out:
        out["cpu_percent"] = out["process_cpu_percent"]
        # Windows reports process CPU per core, so a process pinning two cores
        # of a four-core box reads as 200%. Both numbers are kept: the raw one
        # because that is what Perfmon shows and somebody will compare, and the
        # share of the whole machine because that is the one a person can
        # reason about without first asking how many cores the server has.
        if cores:
            out["cpu_machine_percent"] = round(out["process_cpu_percent"] / cores, 1)
    if worker_instances and "process_cpu_percent" not in out:
        # ProcessNameFormat is at the Windows default, so .NET counters cannot
        # be tied to a pool. Said out loud rather than shown as zeros - see
        # the note the collector records in system.clr_process_name_format.
        out["unattributable_worker_instances"] = sorted(worker_instances)
    return out
