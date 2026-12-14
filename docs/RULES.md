# Detection reference

Every rule is in `backend/app/analysis/rules.py`. Thresholds live in
`config/config.yaml` under `thresholds`.

## Availability

| Rule | Fires when | Severity |
|---|---|---|
| `node.unreachable` | WinRM collection failed | critical |
| `pool.not_started` | App pool not in Started/Starting | critical |
| `site.not_started` | Site not Started | critical |

## Request pressure

| Rule | Fires when | Why it matters |
|---|---|---|
| `http.queue_depth` | http.sys queue ≥ threshold | Queued in the kernel driver, before any worker sees it |
| `http.rejected` | Any rejected request | Never reached IIS — invisible in W3C logs |
| `aspnet.queue` | ASP.NET requests queued ≥ threshold | Thread pool cannot keep up |
| `request.slow_concentration` | ≥5 slow in-flight requests in one pool | Reports the dominant pipeline stage, not just "slow" |

## Resources

| Rule | Fires when |
|---|---|
| `host.cpu` | CPU ≥ warn/critical, attributed to the heaviest worker |
| `worker.memory` | Private bytes ≥ warn/critical per worker |
| `clr.gc_pressure` | Time in GC ≥ 20% (usually allocation rate, not heap size) |
| `clr.thread_starvation` | Contention rate **and** lock queue both elevated — leading indicator, minutes of warning |
| `host.disk_space` | < 15% free (IIS logs are the usual culprit) |

## Reliability

| Rule | Source |
|---|---|
| `was.event_5009` | Worker terminated unexpectedly |
| `was.event_5011` | Worker failed to start |
| `was.event_5002` | Rapid-fail protection tripped |
| `httperr.queuefull` | Requests dropped at http.sys |
| `httperr.connection_abandoned_by_apppool` | Worker died mid-request |
| `app.exception_burst` | ≥ `thresholds.exception_burst_warn` (10) ASP.NET event-1309 exceptions of one type in one application in the 10-minute event-log lookback; critical at 5× |
| `app.exception_logging_broken` | ASP.NET cannot write its error events (event 1301 from the EventLogProvider, typically 0x80070057), so exceptions on that server are invisible; warning, with the repair steps in the evidence |
| `synthetic.down` | An HTTP check failed `synthetic.failures_before_alert` (2) runs in a row (wrong status, missing text, timeout, TLS/DNS/connect error). Correlated under the `synthetic` pseudo-cluster; skipped while the check's cluster is in a maintenance window |
| `synthetic.slow` | An HTTP check succeeded but took longer than its `latency_warn_ms` |

## Configuration review

Predictable problems, found before they bite:

| Rule | Impact |
|---|---|
| `config.idle_timeout` | First request after idle pays full startup cost |
| `config.rapid_fail_disabled` | Crash-looping worker restarts forever without surfacing |
| `config.aggressive_recycle` | Frequent recycling masks leaks and drops in-flight requests |
| `config.web_garden` | In-process session state and local caches not shared across workers |

## Statistical

| Rule | Method |
|---|---|
| `asymmetry.*` | Median + MAD across cluster peers, ≥ `asymmetry_sigma` |
| `forecast.worker_memory` | OLS to `memory_critical_mb`, r² ≥ 0.85 |
| `forecast.handle_leak` | OLS to 10,000 handles |
| `forecast.disk_full` | OLS on consumed space to 95% capacity |
| `cert.expiring` | Deterministic countdown |

## Tuning

Start with defaults for a week and watch what fires. The two most commonly
adjusted:

- `asymmetry_sigma` (default 3.0) — lower catches drift earlier, at the cost of
  noise on heterogeneous clusters. If your nodes are not identically sized,
  raise it or split them into separate clusters.
- `memory_warn_mb` — depends entirely on your applications. Set it above normal
  steady-state, not above the crash point.

## Adding a rule

```python
@rule
def r_my_check(snap: NodeSnapshot) -> list[RawFinding]:
    value = _counter(snap, "my counter name")
    if value is None or value < 100:
        return []
    return [RawFinding(
        rule_id="my.check",
        severity="warning",
        title_en="...",
        title_ar="...",
        metric_value=value,
        threshold_value=100.0,
        evidence={"note": "Structured evidence — this is what the model sees."},
    )]
```

Register by decorating with `@rule`. Put context in `evidence`, not in the
title: the narrative layer reads evidence, and a rich evidence dict is what
turns a threshold breach into a useful explanation.
