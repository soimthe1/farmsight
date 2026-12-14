# FarmSight IIS lab (Windows containers)

Three real Windows Server Core + IIS containers, with WinRM enabled for a
local account, so FarmSight's actual collection path (WinRM ->
`collect_node.ps1` -> `WebAdministration` module -> perf counters -> WAS
events) can be exercised end to end without a VM or a real application.

This validates mechanics, not realism: no VM, no domain, no real workload.
What it proves is that the collector can authenticate, run the collection
script, parse the result, and that each detection rule fires the way it's
supposed to when you deliberately create the condition it looks for. That's
the surface that has never actually run against a live IIS host in this
project - everything else was verified by static checks (`py_compile`,
import smoke tests, `app.openapi()`), which say nothing about whether the
PowerShell/WinRM/WMI path actually works on a real Windows box.

## Prerequisites

- **A Windows Docker host.** This is a hard requirement, not a preference -
  Windows containers only run under a Windows container runtime (Docker
  Desktop switched to "Windows containers" mode, or Docker Engine on Windows
  Server with the Containers feature). They will not run on the Linux Docker
  host that's presumably running FarmSight's own Postgres/Influx/
  Grafana stack - that's a separate Docker daemon entirely.
- The `windowsservercore-ltsc2022` tag in the `Dockerfile` needs to roughly
  match your Windows host's build for the default (cheap) process isolation.
  Check with `docker version` and change the tag if needed, or run with
  `docker compose ... up -d --scale ...` replaced by adding
  `isolation: hyperv` under each service if you'd rather not chase build
  matches - that needs Hyper-V enabled on the host, and nested virtualization
  if the host itself is a VM.

## Build and run

```powershell
cd docker\iis-lab
docker compose -f docker-compose.iis-lab.yml build
docker compose -f docker-compose.iis-lab.yml up -d
docker compose -f docker-compose.iis-lab.yml ps      # wait for "healthy"
```

If a container won't go healthy, check its logs first - the entrypoint logs
every step (`docker logs farmsight-lab-node-1`):

```powershell
docker logs farmsight-lab-node-1
docker exec farmsight-lab-node-1 powershell -Command "Get-Service WinRM, W3SVC"
```

## Register the nodes in farmsight

Setup -> add node, one per container, using the Windows Docker host's IP
(not `localhost`, unless FarmSight's backend is running on that same
machine) and the published port for that node:

| Container | WinRM port | HTTP port | LabSite port |
|---|---|---|---|
| farmsight-lab-node-1 | 15985 | 18080 | 18081 |
| farmsight-lab-node-2 | 25985 | 28080 | 28081 |
| farmsight-lab-node-3 | 35985 | 38080 | 38081 |

Credential: username `farmsight`, password `FarmSightLab!2026` (or whatever you
overrode `WINRM_USER`/`WINRM_PASSWORD` to at build time), auth type `ntlm`
(the FarmSight default - matches these containers, no changes needed).

Group all three under one Cluster to exercise the peer-comparison
(`DeviationStrip`) and the new cluster uptime/SLA feature - that logic only
needs multiple nodes tagged to one cluster, it doesn't care whether there's
a real load balancer in front of them.

Run **Test connection**, then **Collect now**, and confirm the Overview and
Nodes pages populate before moving on to fault injection.

## Generate load and trigger each detection tier

Run `load-and-faults.ps1` from the Windows Docker host (not inside a
container). See the script's header for the full action list; the ones worth
running through deliberately, and what each should produce in the app:

- `load` - synthetic HTTP traffic, so requests/sec and queue depth are
  nonzero instead of flat zero (useful before anything else, so later faults
  show up against a realistic baseline rather than an idle one).
- `stop-pool` / `restore-pool` - tier 1 (`r_stopped_pools`), plus the new
  notification dispatch and Grafana annotation on the non-suppressed open.
- `disk-pressure` / `clear-disk-pressure` - tier 1 (`r_disk_space`),
  triggers below 15% free.
- `cpu-burn` - tier 1 (`r_cpu`) and, if sustained long enough across several
  collection cycles, tier 2's OLS exhaustion forecaster.
- `expiring-cert` - tier 1 (`r_cert_expiry`), 5-day expiry against the
  default 30-day warn threshold.
- `aggressive-recycle` / `web-garden` / `rapid-fail-disable` /
  `reset-pool-config` - tier 1 config lint rules
  (`config.aggressive_recycle`, `config.web_garden`,
  `config.rapid_fail_disabled`).
- `crash-pool` - forcibly kills the worker process to produce WAS event 5009
  (`r_pool_crashes`); run it a few times within a couple of minutes to also
  trip rapid-fail protection (event 5002).

After a few of these have opened incidents: resolve one with notes, then
reproduce the same fault on a different node and check that the incident
detail's "similar past incidents" panel actually surfaces it, and that
asking the assistant about the new incident cites the earlier resolution.
That exercises the entire new AI Intelligence layer (narrative, memory loop,
assistant), not just the deterministic detection underneath it.

## Known limitations of this lab, honestly

- **No domain.** These are standalone/workgroup containers. LDAP/AD auth for
  FarmSight's own login is unrelated to this and untested either way;
  this lab only exercises WinRM/collection auth, which is local-account NTLM
  here (works fine without a domain), not FarmSight's own user auth.
- **Perf counters under container isolation can differ subtly from bare
  metal or a full VM.** If a rule fires with a surprising value, sanity-check
  it against Task Manager/`Get-Counter` inside the container before assuming
  it's a bug in the collector.
- **This does not replace a real IIS host before production.** It proves the
  collection and detection mechanics work against a real (if synthetic) IIS
  target. It does not tell you anything about your actual production
  applications' behavior, real traffic patterns, or anything specific to
  your production Windows Server build/patch level. Treat it as removing the
  largest known unknown, not as a full pre-production sign-off.
