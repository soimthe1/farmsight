<div align="center">

<img src="branding/brand.example/logo.svg" width="88" alt="FarmSight logo">

# FarmSight

**Agentless monitoring for Microsoft IIS web farms. It compares every server with its peers, explains what is wrong
in plain English or Arabic, and installs nothing on your servers.**

An open-source, self-hosted **IIS monitoring and incident analysis platform** for load-balanced web farms: application
pools, `w3wp` worker processes, HTTP.sys queues, the CLR thread pool, WAS and HTTPERR events, ASP.NET exceptions,
certificates and TLS, read over WinRM. Peer comparison, forecasting, HTTP checks with SLOs, security posture and
printable reports, fully **air-gapped**, with an optional local LLM (Ollama, vLLM or any OpenAI-compatible server).

![License](https://img.shields.io/badge/license-Apache--2.0-94650F)
![Agentless](https://img.shields.io/badge/agentless-WinRM-E4B45E)
![Python](https://img.shields.io/badge/python-3.11-E4B45E)
![React](https://img.shields.io/badge/react-TypeScript-E4B45E)
![Air-gapped](https://img.shields.io/badge/air--gapped-ready-22c55e)
![Languages](https://img.shields.io/badge/UI-English%20%7C%20Arabic-22c55e)

[Why](#why-it-exists) · [What sets it apart](#what-sets-it-apart) · [How it works](#how-it-works) ·
[What you get](#what-an-iis-team-gets) · [You stay in charge](#you-stay-in-charge) · [Tour](#a-tour) ·
[Quick start](#quick-start) · [Reference](docs/REFERENCE.md)

<img src="docs/images/overview.png" alt="FarmSight overview: farm health, open incidents and incident trend" width="900">

</div>

---

## Why it exists

An IIS farm fails one server at a time. One node leaks memory, starves its thread pool or loses a certificate binding,
and the load balancer keeps sending it a share of the traffic. Each server's own graphs look plausible; the problem is
that one of them no longer looks like the others.

Generic server monitoring shows each server alone. Application performance tools need an agent inside every
application. Cloud monitoring needs the data to leave the network. FarmSight reads IIS itself, over the WinRM access
Windows already has, and puts every server next to its peers so the one out of family stands out.

## What sets it apart

| | Out of the box | FarmSight |
|---|---|---|
| **Perfmon and dashboards** | Raw counters you chart and interpret yourself | A rule, a meaning and a next step for each signal; nothing to build |
| **APM agents** | Deep code-level traces, an agent in every application or server | No agent, nothing installed; IIS internals over WinRM with a read-only account |
| **Cloud monitoring** | Broad, polished, hosted | Self-hosted and air-gapped: no data leaves the network |
| **Commercial server suites** | Mature, broad, licensed per server or sensor | Open source, farm-aware peer comparison, English and Arabic, rebrand in one folder |

## How it works

```mermaid
flowchart LR
    A[(IIS servers)] -- WinRM, read-only account --> B[One script per server<br/>counters, pools, requests,<br/>events, logs, certificates]
    B --> C[Rules and statistics<br/>thresholds, peer comparison,<br/>forecasts]
    C --> D[Incidents<br/>correlated, with cause<br/>and next steps]
    D --> E[Explanation<br/>local LLM, optional]
    E --> F([Console · reports · alerts<br/>a person decides])
```

**Rules decide, the model only words.** Every incident, severity and number comes from deterministic code; the AI may
explain a finished incident, and when no model is reachable the same facts appear as clear template text.

## What an IIS team gets

| | |
|---|---|
| **Every server against its peers** | Each metric across the farm on one strip with the peer median; the server out of family is the one standing above the line |
| **Incidents, not alerts** | Findings from many servers folded into one incident with a probable cause and ranked next steps, in English or Arabic |
| **Ahead of time** | Days until worker memory, handles, disk or a certificate run out, shown only when the trend is real |
| **Availability** | HTTP checks, SLOs and error budgets with burn rate, from checks or the site logs |
| **Exceptions** | ASP.NET errors from the event logs grouped by type, application and stack frame across servers |
| **Security and lifecycle** | TLS protocols and ciphers, pool identities, headers and certificates scored, each failure with its PowerShell fix; Windows and .NET end-of-support dates |
| **Ask AI** | A local model answers questions about the farm and explains incidents; it can never act |

| Every server against its peers | Incidents with cause and next steps |
|---|---|
| <img src="docs/images/clusters.png" alt="Node comparison: one server far above the peer median"> | <img src="docs/images/incidents.png" alt="Incidents with probable cause and ranked steps"> |
| **Exceptions grouped across servers** | **Security posture with fixes** |
| <img src="docs/images/exceptions.png" alt="Grouped ASP.NET exceptions"> | <img src="docs/images/security.png" alt="Security score with PowerShell fixes"> |

## You stay in charge

| Concern | How it is handled |
|---|---|
| Changing servers | **Read-only by default.** Only the administrator can start, stop or recycle a pool or site; names must exist in the inventory, every action is audited, and one setting turns actions off. The AI can never act |
| Installing software | **Nothing.** WinRM and a domain account in four local groups |
| Who may do what | Active Directory sign-in for everyone, no guest access; one named administrator, everyone else read-only; an **audit log** of sign-ins and changes |
| Planned work | Maintenance windows keep incidents visible but quiet |
| Managers and auditors | Executive, availability, security and lifecycle **reports**; print or save as PDF, optional weekly e-mail through your own relay |
| Alerts | Routes per farm or application to Teams, a webhook or e-mail, from a chosen severity |
| Secrets | Only in `.env`; WinRM passwords encrypted at rest and never sent back to the browser |
| Air gap | No telemetry, no cloud calls, bundled fonts, your own model server or none |
| Data kept | 90 days by default |

## A tour

The quick start brings a fictional shop farm of three servers, one of them in trouble, and a one-server intranet.

1. **Overview**: farm health, open incidents, the last 24 hours, what is predicted.
2. **Clusters → Node comparison**: `web03` stands far above its peers on CPU.
3. **Incidents**: open one for the cause, the evidence and the steps; resolve it with a note for next time.
4. **Availability** and **Exceptions**: the checks behind the SLOs, and the errors behind the failures.
5. **Security** and **Certificates**: the weak intranet server, the certificate that expires in nine days.
6. **Reports**: the week for your manager, as a PDF.

| Availability and SLOs | Arabic, right to left |
|---|---|
| <img src="docs/images/availability.png" alt="HTTP checks, SLOs and error budgets"> | <img src="docs/images/overview-arabic.png" alt="Overview in Arabic"> |

## Engineering highlights

- **Deterministic core, optional AI.** Rules, median-and-MAD peer statistics and forecasts that require a real trend
  decide; the model's answer is validated and has a template fallback.
- **One round trip per server.** A single PowerShell script returns everything as one JSON document over a pooled
  WinRM session; bounded parallelism and a time budget per server mean one slow server never stalls the farm.
- **Explainable correlation.** An explicit cause-and-effect map folds effects under their cause; past incidents are
  matched by the rules that fired, not by how their titles read.
- **Safe schema evolution.** Start-up schema changes under a PostgreSQL advisory lock, Alembic for the rest.
- **One codebase, public and private.** Brand and every site value live outside the code; a release check and a
  pre-push hook prove no private detail ships.
- Every technique, where it lives and the alternative not taken: [`UNDER_THE_HOOD.md`](UNDER_THE_HOOD.md).

## Quick start

Any computer with [Docker](https://docs.docker.com/get-docker/).

```bash
git clone https://github.com/soimthe1/farmsight.git && cd farmsight
docker compose -f docker-compose.quickstart.yaml up -d --build
```

1. Open **http://localhost:8080** and sign in with **demo / demo**.
2. Start on **Clusters → Node comparison**, then open the incidents.

Everything is included: its own PostgreSQL, a fictional farm with simulated metrics, nothing contacted outside the
containers. Port taken? `FARMSIGHT_WEB_PORT=9090`. Stop with
`docker compose -f docker-compose.quickstart.yaml down -v`. Real farms and air-gapped servers:
[FIRST_DEPLOYMENT.md](FIRST_DEPLOYMENT.md).

## Documents

- [`docs/REFERENCE.md`](docs/REFERENCE.md) - architecture, what is collected, detection, sign-in and roles, reports,
  security, configuration, commands, API, layout, tests.
- [`UNDER_THE_HOOD.md`](UNDER_THE_HOOD.md) - every technique and decision: what, where, why, alternatives.
- [`FIRST_DEPLOYMENT.md`](FIRST_DEPLOYMENT.md) - one-time setup on a new server, including WinRM and the read-only
  service account on the IIS servers.
- [`docs/RULES.md`](docs/RULES.md) - every detection rule and threshold; [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) -
  why detection stays deterministic.

## License

Apache-2.0 (see [`LICENSE`](LICENSE)); third-party notices in [`NOTICE`](NOTICE).
