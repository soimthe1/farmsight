# FarmSight reference

Everything an operator or contributor needs after the [README](../README.md): how the parts fit, what is collected,
how sign-in, security and configuration work, the commands, the API and the layout. The reasoning behind each
technique is in [`UNDER_THE_HOOD.md`](../UNDER_THE_HOOD.md); every detection rule and its threshold in
[`RULES.md`](RULES.md); the design argument in [`ARCHITECTURE.md`](ARCHITECTURE.md).

## Architecture

```
Browser ──> web (nginx :80) ──/api──> api (FastAPI :8000) ──┐
                     └──/grafana──> Grafana (optional)       ├──> PostgreSQL
IIS servers <──WinRM── collector (worker) ──────────────────┤
                                                             └──> InfluxDB 3
```

| Service | Image | Role |
|---|---|---|
| `api` | `farmsight/api:1.0.0` | HTTP API on port 8000 (`entrypoint.sh api`) |
| `collector` | `farmsight/api:1.0.0` | Collection, analysis, HTTP checks and report scheduling (`entrypoint.sh collector`, runs `app.worker`) |
| `web` | `farmsight/web:1.0.0` | nginx serving the console and proxying `/api` and `/grafana` |
| `grafana` | `grafana/grafana:11.4.0` | Development compose only |

- **PostgreSQL** holds topology, encrypted credentials, incidents, findings, applications, certificates, checks, SLOs,
  exceptions, timeline and the audit log. It is the source of truth.
- **InfluxDB 3** holds time-series metrics only.
- Both are external services; neither compose file starts them. The quick start starts its own PostgreSQL and
  simulates metrics in process.
- On start-up `api` and `collector` both run `init_db()` under a PostgreSQL advisory lock: missing tables, nullable
  columns and enum values are added; any other schema difference is logged, not applied. Alembic
  (`backend/alembic/`) handles the rest.

**One cycle.** Every 20 seconds (`collection.metrics_interval_seconds`) the collector runs
`backend/app/scripts/collect_node.ps1` on each server over one pooled WinRM session, at most
`collection.max_parallel_nodes` at a time, each inside its own time budget. Every 5 minutes it also takes the heavier
inventory. The results are normalised, written to InfluxDB, checked by the rules and statistics, correlated into
incidents and, when a model is configured, explained by it. Then notifications, alert routes and Grafana annotations go
out for new incidents outside maintenance windows.

## Make it yours

| What | Where |
|---|---|
| Name, logo, favicon, colours, background mark | `branding/brand.local/` (git-ignored) wins over `branding/brand.example/`. See [its README](../branding/brand.example/README.md). |
| Your own settings (directory, hosts, model server) | `config/local/config.yaml` and `config/local/config.prod.yaml` (git-ignored, merged last, same keys as the public files) |
| Secrets | `.env` (development) and `.env.prod` (production), from the `*.example` templates |
| Words that must never be published | `config/local/release-words.txt`, one regex per line, read by `scripts/release_check.py` |
| Private documents | `docs/local/` (git-ignored) |

## What is collected

One PowerShell script per server per cycle, read-only:

| Area | Data |
|---|---|
| Inventory | Sites, bindings, application pools and their settings, applications, worker processes (`w3wp`) |
| Live load | In-flight requests with their pipeline stage, HTTP.sys queues, ASP.NET queues, CLR thread pool and GC |
| Resources | CPU, memory per worker process, handles, disk space |
| Events | WAS and W3SVC events, Application log (ASP.NET 1309 and 1026, ANCM), HTTPERR log |
| Traffic | W3C site logs: status codes and latency per site and URL |
| Configuration | `applicationHost.config` hash and body (drift), `web.config` facts, SCHANNEL protocol and cipher settings |
| Certificates | Expiry, key size, signature algorithm, chain, SAN list |
| Platform | Windows build, .NET Framework release, installed .NET runtimes (support lifecycle) |

**Requirements on each IIS server.** WinRM enabled, and a domain account in the local *Remote Management Users*,
*Performance Monitor Users*, *Performance Log Users* and *Event Log Readers* groups with read access to the IIS
configuration and the `root\WebAdministration` WMI namespace. The exact commands are in
[`FIRST_DEPLOYMENT.md`](../FIRST_DEPLOYMENT.md) (step 3.4). Optional: IIS management scripting tools
(`Install-WindowsFeature Web-Scripting-Tools`); without them the script falls back to `appcmd.exe`.

## Detection

In tiers, all deterministic ([`RULES.md`](RULES.md)):

1. **Rules** (`backend/app/analysis/rules.py`): unreachable servers, stopped pools and sites, queues, rejected
   requests, slow requests attributed to the stage they are stuck in, CPU, worker memory, GC pressure, thread
   starvation, disk, pool crashes, HTTPERR reasons, certificates, risky pool configuration, exception bursts.
2. **Statistics** (`statistical.py`): a server out of family with its peers (median and MAD), and exhaustion forecasts
   for metrics that run out monotonically (linear fit, r² of at least 0.85).
3. **Correlation** (`correlation.py`): findings become incidents through an explicit cause-and-effect map, and the same
   problem on 60 % or more of a farm becomes one farm-wide incident.
4. **Explanation** (`backend/app/llm/`): optional. A summary, probable cause and ranked steps in English and Arabic,
   validated, with a deterministic fallback.

Also: HTTP checks join the same pipeline as a pseudo-cluster `synthetic`; SLOs and error budgets come from check
results or site logs; exception groups from the Application log; past incidents are matched by the rules that fired
and the entities they fired on (`analysis/memory.py`).

## Sign-in and roles

- Every request needs a signed-in user; there is no guest access. Users sign in with their Active Directory account
  (LDAP bind, `ldap:` section); `DOMAIN\name`, `name@domain` and `name` are the same user.
- The account named in `FARMSIGHT_SECURITY_ADMIN_USER` is the administrator; every other directory user is a viewer.
  Only the administrator can change setup and act on servers; every signed-in user can acknowledge and resolve
  incidents.
- The session is a signed token (HS256) in an HttpOnly, SameSite=Lax cookie, valid for `security.jwt_ttl_minutes`
  (default 480). Any 401 returns the console to the sign-in page.

## Reports and audit log

- **Printable reports**: executive, availability, security and lifecycle (`GET /api/v1/exports/{kind}`), as HTML with a
  print stylesheet; the browser saves them as PDF. English or Arabic.
- **Weekly e-mail** of the same reports through your own SMTP relay (`reports.email_weekly`, `reports.email_weekday`).
- **Period reports**: incident volume, severity, top rules and resolution time, aggregated in code and optionally
  narrated by the model (`reports.enabled`, `window_hours`, `schedule_hour_utc`).
- **Audit log** (table `audit_log`): sign-ins (also failed), every change to credentials, servers, clusters, checks,
  SLOs, alert routes and maintenance windows, incident acknowledge and resolve, report generation and every
  remediation action.

## Security

| Concern | How |
|---|---|
| Servers | Read-only collection. Remediation (start, stop, recycle a pool; start, stop a site) is admin-only, the name must exist in the collected inventory, the call is audited, and `remediation.enabled: false` turns it off |
| AI | Read-only and advisory: it never sets a severity, opens an incident or runs or proposes an action |
| Secrets | Environment only; the loader refuses secret-looking keys in YAML |
| Stored WinRM passwords | Fernet-encrypted with a key derived from `FARMSIGHT_SECURITY_JWT_SECRET`; never returned by the API. Changing that secret makes them undecryptable: set it before adding servers |
| Start-up guard | Outside `app.environment: dev` the API refuses to start with a placeholder JWT secret |
| Network | No telemetry, no update checks, no CDN; fonts bundled; Grafana's own phone-home switched off |
| Publishing | `scripts/release_check.py` and `.githooks/pre-push` refuse private paths, addresses, secrets and your own forbidden words |

Reporting a vulnerability: [`SECURITY.md`](../SECURITY.md).

## Configuration

| File | Holds |
|---|---|
| `config/config.yaml` | Every non-secret setting with neutral defaults |
| `config/config.prod.yaml` | The same keys with production values; merged when `APP_ENV=prod` (set by `docker-compose.prod.yaml`) |
| `config/local/config.yaml`, `config/local/config.prod.yaml` | Your own values, git-ignored, merged after the matching public file |
| `.env` / `.env.prod` | Secrets only (templates `.env.example`, `.env.prod.example`) |

Sections: `app`, `security`, `ldap`, `postgres`, `influx`, `ai`, `llm`, `collection`, `logging`, `thresholds`,
`grafana`, `notifications`, `reports`, `remediation`, `synthetic`, `retention`. Unknown keys stop start-up with the key
named. Environment variables never override YAML; a leftover non-secret `FARMSIGHT_*` variable is reported as ignored.

| Secret | Purpose |
|---|---|
| `FARMSIGHT_SECURITY_JWT_SECRET` | Session signing; also the key for stored WinRM credentials |
| `FARMSIGHT_SECURITY_ADMIN_USER` | The one administrator: an AD account name, no password |
| `FARMSIGHT_POSTGRES_PASSWORD` | PostgreSQL password |
| `FARMSIGHT_INFLUX_TOKEN` | InfluxDB token |
| `FARMSIGHT_NOTIFICATIONS_SMTP_PASSWORD` | SMTP password |
| `FARMSIGHT_GRAFANA_API_TOKEN` | Grafana API token for annotations |
| `LLM_API_KEY` | Only when an `ai` profile sets `api_key_env: LLM_API_KEY` |

**AI.** `backend/app/llm/ai_providers.py` reads the profiles under `ai:`: `default` (chat: explanations, assistant,
reports), `embed` (inherits `default`, only the model differs) and `media` (off). Providers: `ollama`, and `openai`
for OpenAI, vLLM or any OpenAI-compatible server (`base_url` ending in `/v1`, key via `api_key_env`).
`suppress_thinking: true` asks reasoning models not to think; reasoning blocks are always stripped. `llm:` holds
`enabled`, `temperature`, `max_tokens` and `json_mode`. With no model, every surface falls back to deterministic text.

## Commands

`.\scripts\dev.ps1 <command>` (Windows, PowerShell):

| Command | Does |
|---|---|
| `setup` | Create `backend\.venv` (Python 3.11), install backend and frontend packages, create `.env` from `.env.example`, enable the pre-push hook |
| `start` | Run the API (:8000), the collector and Vite (:5173), wait until healthy, open the browser. Options: `-NoCollector`, `-ApiPort`, `-WebPort`, `-NoKill`, `-SeparateWindows`, `-SkipBrowser` |
| `stop` / `status` / `logs` | Stop the dev servers / show what runs on the dev ports / follow the API and collector logs |
| `test` | Backend compile and import check, frontend type check and production build |
| `build` | Build both production images and save them to `dist\farmsight-<timestamp>.tar` |
| `firewall -WebPort N` | (Administrator) one inbound firewall rule for the console port |

Database migrations: `.\scripts\migrate.ps1` (upgrade to head; stamps a `create_all` database first), `-Status`,
`-New "description"`, `-Prod` (uses `config.prod.yaml` and `.env.prod`).

WinRM diagnosis inside a running deployment, with the stored node and credential:

```powershell
Get-Content .\scripts\diagnose_node.py | docker compose -f docker-compose.prod.yaml exec -T api python - HOSTNAME
```

## Images

| Compose file | Use |
|---|---|
| `docker-compose.quickstart.yaml` | Demo: its own PostgreSQL, a fictional farm, sign-in `demo` / `demo`, nothing contacted outside the containers |
| `docker-compose.yaml` | Development: builds both images, starts Grafana, joins the external network `farmsight-shared` where PostgreSQL and InfluxDB are reachable |
| `docker-compose.prod.yaml` | Production: prebuilt images from `dist\farmsight-<timestamp>.tar`, `APP_ENV=prod`, `.env.prod` |

The web port is `FARMSIGHT_WEB_PORT` (default 8080). Production steps: [`FIRST_DEPLOYMENT.md`](../FIRST_DEPLOYMENT.md).

## API

All routes are under `/api/v1` and need a session, except sign-in, `GET /settings/public` and the brand files.
`GET /healthz` is the container health check.

| Area | Routes |
|---|---|
| Auth | `POST /auth/login`, `POST /auth/logout`, `GET /auth/me` |
| Setup | `/credentials`, `/credentials/test`, `/nodes`, `/nodes/test`, `/nodes/diagnose`, `/nodes/auth-methods`, `/clusters`, `/maintenance-windows`, `/alert-routes` |
| Monitoring | `/overview`, `/overview/health`, `/nodes/{id}/detail`, `/nodes/{id}/activity`, `/nodes/{id}/drift`, `/nodes/{id}/pools/{pool}`, `/nodes/{id}/slow-requests`, `/clusters/{id}/comparison`, `/clusters/{id}/uptime`, `/metrics/timeseries`, `/topology`, `/certificates`, `/applications`, `/applications/{id}` |
| Incidents | `/incidents`, `/incidents/trend`, `/incidents/{id}/acknowledge`, `/incidents/{id}/resolve`, `/incidents/{id}/similar`, `/incidents/{id}/timeline`, `/timeline` |
| Assurance | `/checks`, `/checks/{id}/results`, `/slos`, `/exceptions`, `/security/posture`, `/lifecycle`, `/exports/{executive,availability,security,lifecycle}` |
| Actions | `POST /nodes/{id}/actions` (admin) |
| Other | `POST /collect/now`, `POST /assistant/ask`, `/reports`, `POST /reports/generate`, `/system/health`, `/settings/public`, `/brand`, `/brand/{logo,favicon,theme,art}` |

The live OpenAPI description is at `/api/docs` on a running API.

## Project layout

| Path | Purpose |
|---|---|
| `backend/app/api/` | Routes, schemas, reliability routes, diagnostics |
| `backend/app/collectors/` | WinRM collector and the collection orchestrator |
| `backend/app/scripts/collect_node.ps1` | The collection script run on each server |
| `backend/app/analysis/` | Rules, statistics, correlation, checks, SLOs, exceptions, security, lifecycle, drift, certificates, topology, timeline, incident memory |
| `backend/app/llm/` | AI providers, client, explanations, assistant, period reports |
| `backend/app/core/` | Configuration, sign-in, encryption, brand, reports, notifications, retention, WinRM hints and probes |
| `backend/app/db/` | Models and start-up schema handling |
| `backend/app/storage/` | InfluxDB and Grafana clients |
| `backend/app/demo.py` | Quick-start mode: fictional farm, simulated metrics, `demo` sign-in (refuses `APP_ENV=prod`) |
| `backend/alembic/` | Migrations |
| `backend/tests/` | Tests that need no server, database or network |
| `frontend/` | React 18 + TypeScript + Vite console and its nginx template |
| `branding/` | Public brand (`brand.example`); your own in `brand.local` |
| `config/` | Public settings; your own in `config/local` |
| `grafana/` | Provisioned InfluxDB data source and overview dashboard |
| `docker/iis-lab/` | Disposable Windows IIS containers with a fault-injection script |
| `scripts/` | `dev.ps1`, `migrate.ps1`, `diagnose_node.py`, `screenshots.py`, `release_check.py` |

## Tests

- `backend/tests/`: sign-in and roles, the problems list, checks, SLOs, exceptions, security posture, reports and
  WinRM resilience. They need no server, database or network: `python backend/tests/test_auth.py`, and the same for
  each file.
- `.\scripts\dev.ps1 test`: compile and import check, type check and production build.
- `docker/iis-lab/`: Windows Server Core IIS containers with WinRM and a script that triggers each rule on demand
  (needs a Windows container host).
- `python scripts/screenshots.py [url]`: drives the quick start in a headless browser and writes the README images.
