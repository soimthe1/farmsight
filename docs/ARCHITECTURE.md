# Architecture

## Why the LLM does not detect

The single most important boundary in this system: **detection is deterministic
and statistical; the model only explains and recommends.**

Three reasons, in order of importance:

1. **Auditability.** Every alert must trace to a metric, a threshold and a
   timestamp. In a regulated estate, "the model flagged it" is not a
   defensible answer to "why did you restart that pool at 03:00".

2. **Graceful degradation.** Local inference on modest hardware is slow and
   occasionally unavailable. If detection depended on it, an inference outage
   would be a monitoring outage. Instead, the platform degrades to *silent but
   correct*: rules keep firing, incidents keep opening, only the prose is
   replaced by a deterministic summary.

3. **Calibration.** A model asked "is this bad?" will answer confidently either
   way. A threshold will not. Where judgement genuinely helps — "these five
   findings are one story, and here is what to check first" — the model earns
   its place.

## The four tiers

```
   collection            detection                   presentation
   ──────────            ─────────                   ────────────
   WinRM ─────► normalise ──► tier 1  rules ────┐
                              tier 2  stats ────┼──► tier 3 ──► tier 4 ──► UI
                                                │   correlate   narrate
                              (numeric, audited)┘   (one story)  (bilingual)
```

**Tier 1 — rules** (`analysis/rules.py`). Pure functions over a `NodeSnapshot`.
Each returns findings with structured evidence. No model. A rule that fires can
always point at a number and a threshold.

**Tier 2 — statistical** (`analysis/statistical.py`). Two things a single-node
monitor structurally cannot do:

- *Cross-node asymmetry.* Median + MAD across peers behind one VIP. Median
  rather than mean because with five nodes, one sick node drags a mean far
  enough to hide inside it.
- *Exhaustion forecasting.* OLS with an r² floor of 0.85. A weak fit means the
  metric is not trending, and a forecast on a weak fit is a guess.

**Tier 3 — correlation** (`analysis/correlation.py`). One sick node produces
CPU, memory, GC, queue depth, slow requests and a pool crash. That is six alerts
and one problem. A causal edge table folds effects into their cause, and rules
firing across most of a cluster collapse into one cluster-wide incident.

**Tier 4 — narrative** (`llm/narrative.py`). Receives the finished incident as
JSON, returns explanation and ordered recommendations in English and Arabic.
Validated on the way back: unknown fields dropped, recommendations capped,
empty responses replaced by the deterministic fallback.

## Tier 4/5 — the rest of the AI surface

Everything below sits on top of tiers 1-3 exactly like the narrative does: it
explains and summarises what deterministic detection already found, it never
opens, closes, or reclassifies an incident, and every surface has a
deterministic fallback so an inference outage degrades quality of prose, not
correctness of monitoring. All four share one client, `llm/client.py`, which
delegates provider access (ollama / openai, selected by the `ai:` profiles in
config.yaml) to `llm/ai_providers.py`, so provider handling and the
JSON-recovery logic exist exactly once.

- **`llm/assistant.py`** — the "Ask FarmSight" conversational assistant. This is
  the one surface that takes free-text input, so it carries the strictest
  contract of the four: a system prompt that forbids proposing or triggering
  actions, forbids answering from anything but the context assembled for that
  turn (current fleet snapshot, the scoped incident/node/cluster if any, open
  incidents, and similar past incidents), and forbids filling gaps from
  general knowledge. It is advisory only, deliberately, so that broadening
  "what can I ask it" never quietly broadens "what can it do."
- **`llm/reports.py`** — periodic fleet-level narration. Aggregates incident
  counts, severity mix, top firing rules, and resolution latency directly from
  Postgres (no new metrics pipeline), then asks the model to narrate the
  numbers. The aggregation and the narration are separate steps on purpose:
  the numbers are always correct even if the narration fails or is disabled.
- **Incident memory loop** — the incident row itself (keyed by a stable
  `uuid5` of the incident id) is upserted twice: once at open time with the
  title and findings, and again at resolve time with the resolution notes.
  Both the "similar past incidents" panel and the assistant's context read the
  current state of that point, so resolving an incident with good notes is
  what makes the next similar incident's answer better — there is no separate
  training step.
- **Notifications and Grafana annotations** are dispatched from the same
  place detection already runs (`collectors/orchestrator.py`, right after a
  non-suppressed incident opens or resolves), not from a separate poller, so
  there is exactly one code path that decides "this happened," and these are
  just two more things that happen to look at that decision.

## Collection

One batched PowerShell payload per node per cycle, over a pooled WinRM session.
Counter-by-counter remote polling is what makes agentless monitoring feel slow
and fragile; batching is what makes "just point it at the host" viable.

Each node has its own time budget. A hung node produces a finding, not a stalled
cycle.

## Storage

| Store | Holds | Rebuildable |
|---|---|---|
| Postgres | topology, credentials, incidents, findings, audit, maintenance windows, node state events, reports, assistant exchanges | no — source of truth |
| InfluxDB 3.x | time-series metrics | no |

Postgres and InfluxDB are the only stores. The graph database and vector
store that used to sit alongside them were removed: the dependency map is a
four-layer join, and incident similarity matches on recorded rules and
entities rather than on embeddings.

`NodeStateEvent` rows (one per node health transition) are what
`/clusters/{id}/uptime` integrates over — a time-weighted healthy percentage
between events, rather than a second metrics pipeline. `AssistantExchange`
rows are a conversation log for the assistant, not an input to detection.
Alembic scaffolding lives in `backend/alembic/` (`env.py` wired to
`settings.postgres.dsn` and `app.db.models.Base`); no migrations have been
generated yet, since that requires `--autogenerate` against a live database
rather than being hand-written against a guess of the current schema state.

## Agentless by design

Nothing is installed on the IIS servers. Everything is collected over WinRM
by one batched PowerShell script per node (`collect_node.ps1`). An earlier
optional Windows agent (ETW, EventPipe, dumps) was dropped before v1; signal
that only an on-box agent could reach is out of scope.

## Cross-product correlation

Incident correlation keys use a stable shared format:

```
iis:{cluster}:{node}:{entity}:{rule}
```

If a SQL Server monitor emits the same shape, an IIS incident that names a SQL
instance can deep-link into the SQL product's page for it. Neither system needs
to merge for that to work — only to agree on the key format. Worth preserving
even if the link is never built.
