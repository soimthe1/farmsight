"""
Configuration loader. Two sources, never overlapping:

    config/config.yaml        every setting that is not a secret (AI profiles
                              under `ai:`, everything else in its section)
    config/config.prod.yaml   every key of config.yaml with its production value;
                              merged over config.yaml when APP_ENV=prod (set by
                              docker-compose.prod.yaml)
    environment               secrets only, by fixed name (see SECRET_KEYS).
                              Development reads them from the repo-root .env;
                              production passes .env.prod through compose
                              `env_file:`.

Environment variables never override YAML. Unknown keys and secrets found in
YAML stop startup with the offending key named.

Every external dependency (Postgres, InfluxDB, the LLM, Grafana, LDAP) is
addressed purely by config so the same image runs in the development domain
and in the air-gapped estate.
"""
from __future__ import annotations

import os
import re
from functools import lru_cache
from pathlib import Path
from typing import Any, Literal

import yaml
from dotenv import load_dotenv
from pydantic import BaseModel, ConfigDict, Field, field_validator
from urllib.parse import quote_plus

from app.llm import ai_providers

# backend/app/core/config.py -> repo root locally. In the container the app
# lives in /app/app and config/ is mounted at /config.
_REPO_ROOT = Path(__file__).resolve().parents[3]
CONFIG_DIR_CANDIDATES = (_REPO_ROOT / "config", Path("/config"))
CONFIG_DIR = next((p for p in CONFIG_DIR_CANDIDATES if (p / "config.yaml").is_file()),
                  CONFIG_DIR_CANDIDATES[0])
CONFIG_PATH = CONFIG_DIR / "config.yaml"
APP_ENV = os.environ.get("APP_ENV", "dev").strip().lower()

# Development secrets. Never overrides a variable that is already set (compose
# env_file), and never mixes dev secrets into a production run.
if APP_ENV != "prod":
    load_dotenv(_REPO_ROOT / ".env", override=False)


class ConfigError(RuntimeError):
    """Missing, unreadable or invalid configuration."""


# --------------------------------------------------------------------------- #
# Sections
# --------------------------------------------------------------------------- #
class _Section(BaseModel):
    """Unknown keys are rejected, so a typo fails at startup instead of being ignored."""
    model_config = ConfigDict(extra="forbid")


def _brand_name() -> str:
    from app.core.brand import brand
    return brand()["name"]


class AppSettings(_Section):
    name: str = Field(default_factory=_brand_name)  # from the brand folder, see core/brand.py
    environment: Literal["dev", "staging", "airgap"] = "dev"
    default_locale: Literal["en", "ar"] = "en"
    public_url: str = "http://localhost:8080"
    log_level: str = "INFO"
    # Set only by app/demo.py (never in YAML): the UI shows a "demo data" banner.
    demo: bool = False


class SecuritySettings(_Section):
    jwt_secret: str = "change-me-in-production"
    jwt_algorithm: str = "HS256"
    jwt_ttl_minutes: int = 480
    # The one administrator: an Active Directory username (env only,
    # FARMSIGHT_SECURITY_ADMIN_USER). Its password is checked by AD, never stored.
    # Every other AD account that signs in is a viewer.
    admin_user: str = ""


class LdapSettings(_Section):
    """Active Directory, used for every sign-in."""
    server: str = "ldap://dc01.corp.local:389"
    use_ssl: bool = False
    base_dn: str = "DC=corp,DC=local"
    user_dn_template: str = "{username}@corp.local"
    search_filter: str = "(sAMAccountName={username})"


class LoggingSettings(_Section):
    """File logging, in addition to stdout (which `docker logs` still reads).

    One file per service rather than one shared file, for two reasons: a
    single api.log written by both the API and the collector interleaves two
    unrelated stories, and on Windows RotatingFileHandler cannot rename a file
    a second process holds open, so rotation would intermittently fail.
    """
    enabled: bool = True
    # Relative paths resolve against the repo root (the parent of the folder
    # holding config.yaml), never the working directory - uvicorn --reload
    # re-execs in a subprocess whose cwd is not ours to rely on, and a
    # relative path would otherwise scatter log files wherever it landed.
    dir: str = "logs"

    # The ceiling for everything this service writes, current file and all
    # rotated ones together - not per file. It was per file before, and the
    # difference is not academic: max_mb=5 with backups=5 is six files and a
    # 30 MB footprint per service, 60 MB across the two, on a box where
    # nobody is watching disk. A budget that means what it says can be set
    # from what the estate can actually spare.
    max_total_mb: int = 10
    # More backups means finer-grained trimming within the same budget: the
    # oldest slice is dropped rather than a third of the history at once.
    backups: int = 4
    # Kept only so an existing config.prod.yaml that sets it still parses. It
    # is read as the total budget, which is the safer of the two readings.
    max_mb: int | None = None

    # Same JSON lines as stdout. Greppable, and machine-readable when
    # something needs to be reconstructed after the fact.
    json_format: bool = True

    # Identical repeated events inside this window are collapsed into one
    # line carrying a count. A node failing every 20s writes 4,320 identical
    # warnings a day, which is how a 10 MB budget gets spent on one fault and
    # everything else falls off the end of the file. 0 disables it.
    dedup_seconds: int = 300

    @property
    def total_bytes(self) -> int:
        budget = self.max_mb if self.max_mb is not None else self.max_total_mb
        return max(1, budget) * 1024 * 1024

    @property
    def per_file_bytes(self) -> int:
        """The budget divided across the current file and its backups."""
        return max(64 * 1024, self.total_bytes // (max(0, self.backups) + 1))


class PostgresSettings(_Section):
    host: str = "postgres"
    port: int = 5432
    database: str = "farmsight"
    user: str = "farmsight"
    password: str = ""  # secret: FARMSIGHT_POSTGRES_PASSWORD
    pool_size: int = 10
    # How long to wait for the database at startup. 0 means wait forever,
    # which is the right default for a container under a restart policy: a
    # deadline here turns "the database is still starting" into an exit code,
    # and an exit code turns it into a crash loop that never recovers. Set a
    # positive number only where failing fast is genuinely preferred.
    startup_timeout_seconds: int = 0

    @property
    def dsn(self) -> str:
        return (
            f"postgresql+asyncpg://{quote_plus(self.user)}:{quote_plus(self.password)}"
            f"@{self.host}:{self.port}/{self.database}"
        )


class InfluxSettings(_Section):
    """InfluxDB 3.x. Writes use the v2-compatible line-protocol endpoint,
    reads use the v3 SQL endpoint."""
    url: str = "http://influxdb:8181"
    token: str = ""
    database: str = "farmsight"
    org: str = "pg"
    write_path: str = "/api/v2/write"
    query_path: str = "/api/v3/query_sql"
    timeout_seconds: int = 20
    enabled: bool = True


class LlmSettings(_Section):
    """Narrative + recommendation layer only. Detection is never delegated
    to the model - see docs/ARCHITECTURE.md.

    Provider, endpoint, model and thinking control are AI profiles under `ai:`
    (ollama | openai), applied by app/llm/ai_providers.py: `ai.default` for
    chat, `ai.embed` for embeddings. Switching provider or model is a config
    edit only - the same prompt, the same JSON contract, the same fallback.
    """
    enabled: bool = True
    temperature: float = 0.2
    max_tokens: int = 1200
    # Some OpenAI-compatible gateways reject response_format. Turn off if the
    # server returns 400 on chat completions. Ollama always gets format=json.
    json_mode: bool = True


class CollectionSettings(_Section):
    # Fast tick: perf counters + queue depth.
    metrics_interval_seconds: int = 20
    # Slow tick: sites, pools, config hash, event log.
    inventory_interval_seconds: int = 300
    log_scrape_interval_seconds: int = 120
    analysis_interval_seconds: int = 60
    # W3C access-log analytics. The lookback should comfortably exceed the
    # inventory interval (the tick that scrapes logs), or requests that land
    # between two ticks are never counted; the overlap costs a little double
    # counting in the rollup and is the right trade.
    log_lookback_minutes: int = 10
    # Tail depth per site per tick. 20k lines is roughly 3 MB of log text and
    # about a second of PowerShell; raise it only for sites doing more than
    # ~30 requests/second, where the tail would otherwise not reach back a
    # full lookback window.
    log_sample_lines: int = 20000
    # How long the sampled in-flight slow requests and the per-URL log
    # rollups are kept. Both are high-volume and only interesting while
    # somebody is still investigating; the aggregate lives in InfluxDB.
    slow_request_retention_hours: int = 72
    url_stat_retention_days: int = 14
    winrm_timeout_seconds: int = 45
    # How long the node may take to answer one WSMan request before it must
    # reply "still working" and be asked again. Short on purpose: while a
    # request is outstanding the connection is silent, and anything between
    # the monitor and the node that drops quiet connections will drop it.
    winrm_operation_timeout_seconds: int = 20
    # How long this side waits for that reply. It MUST exceed the operation
    # timeout. It did not: this was unset, pypsrp defaulted it to 30s, and the
    # operation timeout was 40s - so on any node whose collection ran past 30
    # seconds the socket gave up before the node was due to answer, pypsrp
    # re-sent the request, and the re-sent message came back as an empty
    # HTTP 400. Staging never showed it because staging finishes inside 30s.
    winrm_read_timeout_seconds: int = 90
    max_parallel_nodes: int = 8

    # ---- keeping one large node from eating the cycle --------------------- #
    # The script stops itself this many seconds before the Python budget would
    # kill it, and returns what it has. The difference matters: a killed
    # collection yields nothing and tells you nothing, while a self-limited
    # one yields most of the data plus the names of the stages it could not
    # reach. Measured on a node with 111 application pools, where an
    # unbounded cycle took ten minutes against a twenty-second tick.
    script_deadline_headroom_seconds: int = 10
    # RSCA is one CIM round trip per worker process. Past this many, the
    # busiest sample is worth more than a complete enumeration that is stale
    # by the time it finishes. 0 means no cap.
    max_worker_processes_sampled: int = 40
    # Counter paths per Get-Counter call. Every path with a wildcard expands
    # to one instance per pool, so one call for everything means one slow
    # provider stalls the lot with no way to tell which.
    counter_batch_size: int = 12
    # "Test connection" and "Diagnose" run while somebody is watching a
    # spinner, and they travel through nginx, which gives up on the API after
    # 120 seconds. A test that inherits the 240s inventory budget therefore
    # cannot succeed on a large node no matter how healthy it is: the browser
    # gets a 504 before the API answers, and the node looks unreachable when
    # it is merely big. Proving reachability does not need a complete
    # inventory, so the interactive paths get their own short budget and
    # report honestly that what they read was partial.
    test_budget_seconds: int = 60
    # What the reverse proxy in front of the API will wait. Only used to
    # check the above against it at startup - nothing here configures nginx.
    gateway_timeout_seconds: int = 120
    # Guard against a stalled node blocking the whole cycle.
    node_cycle_budget_seconds: int = 40
    # Consecutive failed cycles before a node is declared unreachable. 1 makes
    # every dropped connection a critical incident.
    unreachable_after_failures: int = 2
    # The slow tick gets its own budget, because it is a different job. A
    # production node with 111 application pools takes minutes to inventory
    # and seconds to sample counters; one number for both either aborts every
    # inventory or lets a hung metrics tick block the cycle for minutes.
    # Measured, not guessed: the script now reports per-stage timings, so the
    # right value for an estate is in its own logs.
    # Deliberately UNDER inventory_interval_seconds. A budget longer than the
    # interval means inventory runs back to back forever and the node is never
    # idle; under it, each cycle gets a fixed slice, the script returns what it
    # reached and names what it skipped, and the next cycle starts on time.
    # Partial inventory on a predictable cadence beats complete inventory that
    # never finishes.
    inventory_cycle_budget_seconds: int = 240


class ThresholdSettings(_Section):
    queue_length_warn: int = 20
    queue_length_critical: int = 100
    cpu_warn: float = 75.0
    cpu_critical: float = 90.0
    memory_warn_mb: int = 2048
    memory_critical_mb: int = 4096
    gen2_gc_rate_warn: float = 2.0
    request_wait_warn_ms: float = 500.0
    error_rate_warn: float = 0.05
    # Cross-node asymmetry: how many MADs from the pool median before a node
    # is flagged as an outlier against its peers.
    asymmetry_sigma: float = 3.0
    cert_expiry_warn_days: int = 30
    # How long a condition has to stay clear before its incident is resolved.
    #
    # Without a delay, resolution is a single-cycle decision: a metric sitting
    # on its threshold closes and re-opens its incident every twenty seconds,
    # which is how an estate accumulates hundreds of auto-resolved incidents a
    # day that nobody ever saw open. Five minutes is one inventory interval -
    # long enough that a genuinely intermittent condition stays one incident,
    # short enough that a real fix shows up on the dashboard promptly.
    incident_clear_delay_seconds: int = 300
    # A named endpoint at the 95th percentile, not a site average. Three
    # seconds is where a person stops waiting and starts reloading.
    endpoint_p95_warn_ms: float = 3000.0
    # New PHYSICAL SQL connections per second. A pooled application opens a
    # handful and keeps them, so anything sustained here is pooling being
    # bypassed rather than load.
    sql_hard_connects_warn: float = 5.0
    # ASP.NET unhandled exceptions (event 1309) of one type in one
    # application inside the event-log lookback before it is an incident.
    exception_burst_warn: int = 10
    forecast_horizon_hours: int = 24


class GrafanaSettings(_Section):
    enabled: bool = True
    url: str = "http://grafana:3000"
    embed_base: str = "/grafana"
    org_id: int = 1
    default_dashboard_uid: str = "farmsight-overview"
    # Internal API access (not the embed URL) used to push annotations when an
    # incident opens/resolves, so incidents show up as markers on the existing
    # time-series panels instead of living only in the app's own UI.
    api_url: str | None = None
    api_token: str | None = None
    annotations_enabled: bool = False


class NotificationSettings(_Section):
    """Incident alert dispatch. Both channels are optional and off by default -
    the platform has always worked with UI-only visibility, so a fresh install
    is not surprised by an outbound call it did not configure."""
    min_severity: Literal["info", "warning", "critical"] = "critical"

    webhook_enabled: bool = False
    # Generic JSON POST: {"text": "...", "incident": {...}}. Compatible with
    # Teams/Slack incoming-webhook relays or any internal alerting endpoint.
    webhook_url: str = ""

    smtp_enabled: bool = False
    smtp_host: str = ""
    smtp_port: int = 587
    smtp_use_tls: bool = True
    smtp_user: str = ""
    smtp_password: str = ""
    smtp_from: str = ""
    # Comma-separated.
    smtp_to: str = ""


class ReportSettings(_Section):
    """Scheduled fleet-intelligence reports (app/llm/reports.py)."""
    enabled: bool = True
    window_hours: int = 24
    # Hour of day, UTC, the daily report is generated by the collector process.
    schedule_hour_utc: int = 6
    # Weekly e-mail of the executive, availability and security reports as
    # print-ready HTML attachments, to notifications.smtp_to. Needs SMTP.
    email_weekly: bool = False
    email_weekday: Literal["mon", "tue", "wed", "thu", "fri", "sat", "sun"] = "mon"


class RemediationSettings(_Section):
    """Admin-only, audited actions on IIS (start/stop/recycle a pool, start/stop
    a site) run over the same WinRM account. Off = the console is read-only."""
    enabled: bool = True


class SyntheticSettings(_Section):
    """HTTP checks run from the collector against URLs people actually use.

    Agentless by construction: the collector is the client. Each check has its
    own interval; this section only sets how often the runner looks for due
    checks and when a failing check becomes an incident."""
    enabled: bool = True
    tick_seconds: int = Field(default=15, ge=5)
    default_interval_seconds: int = Field(default=60, ge=10)
    # Consecutive failed runs before an incident. 1 pages on every dropped packet.
    failures_before_alert: int = Field(default=2, ge=1)
    max_concurrency: int = Field(default=10, ge=1)
    user_agent: str = "FarmSight-Synthetic/1.0"


class RetentionSettings(_Section):
    # How long server data is kept: metrics, incidents, findings, timeline,
    # reports. Older data is deleted daily. Configuration is never deleted.
    days: int = Field(default=90, ge=7, le=3650)


class Settings(_Section):
    app: AppSettings = Field(default_factory=AppSettings)
    security: SecuritySettings = Field(default_factory=SecuritySettings)
    ldap: LdapSettings = Field(default_factory=LdapSettings)
    postgres: PostgresSettings = Field(default_factory=PostgresSettings)
    influx: InfluxSettings = Field(default_factory=InfluxSettings)
    llm: LlmSettings = Field(default_factory=LlmSettings)
    # AI profiles, validated by ai_providers.configure() (ollama | openai | comfyui).
    ai: dict[str, Any] = Field(default_factory=dict)
    collection: CollectionSettings = Field(default_factory=CollectionSettings)
    logging: LoggingSettings = Field(default_factory=LoggingSettings)
    thresholds: ThresholdSettings = Field(default_factory=ThresholdSettings)
    grafana: GrafanaSettings = Field(default_factory=GrafanaSettings)
    notifications: NotificationSettings = Field(default_factory=NotificationSettings)
    reports: ReportSettings = Field(default_factory=ReportSettings)
    synthetic: SyntheticSettings = Field(default_factory=SyntheticSettings)
    remediation: RemediationSettings = Field(default_factory=RemediationSettings)
    retention: RetentionSettings = Field(default_factory=RetentionSettings)

    @property
    def log_dir(self) -> Path:
        """Absolute log directory.

        An absolute logging.dir is taken as-is. A relative one is resolved
        against the parent of the config folder: the repo root locally, and
        "/" in the containers (config/ is mounted at /config), so the default
        'logs' lands in the /logs bind mount there. Deriving it
        rather than using Path.cwd() is what makes `.\\scripts\\dev.ps1`,
        `uvicorn` started from backend\\, and the container all write to the
        same place.
        """
        configured = Path(self.logging.dir)
        if configured.is_absolute():
            return configured
        return (CONFIG_PATH.parent.parent / configured).resolve()


# --------------------------------------------------------------------------- #
# Loading
# --------------------------------------------------------------------------- #
# Secrets, by (section, key). Each is read only from the environment variable
# FARMSIGHT_<SECTION>_<KEY> (.env in development, .env.prod in production) and is
# refused in YAML. Everything else is read only from YAML.
SECRET_KEYS: frozenset[tuple[str, str]] = frozenset({
    ("security", "jwt_secret"),
    ("security", "admin_user"),
    ("postgres", "password"),
    ("influx", "token"),
    ("notifications", "smtp_password"),
    ("grafana", "api_token"),
})

# Key names that look like a secret anywhere in YAML (`*_env` keys only name
# the variable that holds one, e.g. ai profiles' api_key_env).
_SECRET_NAME = re.compile(r"(password|secret|token|api_key)$", re.I)


def secret_env_name(section: str, key: str) -> str:
    return f"FARMSIGHT_{section}_{key}".upper()


def _merge(base: dict, overlay: dict) -> dict:
    out = dict(base)
    for key, value in overlay.items():
        out[key] = _merge(out[key], value) if isinstance(value, dict) and isinstance(out.get(key), dict) else value
    return out


def _reject_secrets(node: Any, path: str = "") -> None:
    if isinstance(node, dict):
        for key, value in node.items():
            name = str(key)
            if _SECRET_NAME.search(name) and not name.lower().endswith("_env"):
                raise ConfigError(f"{path}{name}: secrets belong in .env / .env.prod, not in config YAML")
            _reject_secrets(value, f"{path}{name}.")


def _load_yaml(path: Path) -> dict[str, Any]:
    try:
        loaded = yaml.safe_load(path.read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        raise ConfigError(f"{path}: invalid YAML: {exc}") from exc
    return loaded if isinstance(loaded, dict) else {}


def _load_raw() -> tuple[dict[str, Any], list[str]]:
    if not CONFIG_PATH.is_file():
        searched = ", ".join(str(p / "config.yaml") for p in CONFIG_DIR_CANDIDATES)
        raise ConfigError(f"config.yaml not found. Searched: {searched}")
    raw, loaded = _load_yaml(CONFIG_PATH), [str(CONFIG_PATH)]
    # config/local/ (git-ignored) holds a deployment's own values and is merged
    # after each public file, so the committed YAML can stay neutral.
    local = CONFIG_DIR / "local" / "config.yaml"
    if local.is_file():
        raw = _merge(raw, _load_yaml(local))
        loaded.append(str(local))
    if APP_ENV == "prod":
        prod = CONFIG_DIR / "config.prod.yaml"
        if not prod.is_file():
            raise ConfigError(f"APP_ENV=prod but {prod} is missing")
        raw = _merge(raw, _load_yaml(prod))
        loaded.append(str(prod))
        local_prod = CONFIG_DIR / "local" / "config.prod.yaml"
        if local_prod.is_file():
            raw = _merge(raw, _load_yaml(local_prod))
            loaded.append(str(local_prod))
    _reject_secrets(raw)
    for section, key in SECRET_KEYS:
        value = os.environ.get(secret_env_name(section, key))
        if value:
            raw.setdefault(section, {})[key] = value
    return raw, loaded


CONFIG_FILES_LOADED: list[str] = []


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    raw, loaded = _load_raw()
    CONFIG_FILES_LOADED[:] = loaded
    try:
        cfg = Settings.model_validate(raw)
    except ValueError as exc:
        raise ConfigError(f"Invalid configuration in {', '.join(loaded)}: {exc}") from exc
    try:
        ai_providers.configure(cfg.ai, base_dir=CONFIG_DIR.parent)
    except ai_providers.AIError as exc:
        raise ConfigError(str(exc)) from exc
    return cfg


settings = get_settings()


# --------------------------------------------------------------------------- #
# Production-readiness guard
#
# The built-in defaults above (jwt_secret, local admin
# password) exist so a fresh `dev` checkout runs with zero configuration.
# That convenience becomes a real risk the moment `environment` is anything
# other than "dev" and an operator simply forgot to set one of them in
# .env.prod - the app would start "successfully" and nobody would know until an
# audit or an incident. This check turns that silent gap into either a
# startup failure (for the secret that gates cryptographic auth, which
# costs nothing to set correctly before go-live) or a loud, repeated warning
# (for the local admin password, which is deliberately not fatal - it is the
# only way in before LDAP is configured on a brand new install, so refusing
# to start over it would trade one foot-gun for a worse one).
#
# Called explicitly from each entrypoint's startup (app/main.py,
# app/worker.py) rather than at import time, so tooling that merely imports
# this module (alembic, a REPL) is never blocked by it.
# --------------------------------------------------------------------------- #
class InsecureDefaultConfigError(RuntimeError):
    """Raised when a non-dev environment is about to start with a shipped
    placeholder secret still in place. Fix by setting the corresponding
    FARMSIGHT_SECURITY_* variable in .env.prod (see .env.prod.example) before startup."""


def report_config_ownership(log: Any = None) -> None:
    """Warn about FARMSIGHT_* environment variables that are not secrets.

    Older deployments set hosts, ports and models as FARMSIGHT_<SECTION>_<KEY>
    variables in .env.prod. Those are no longer read - non-secret settings
    live only in config.yaml / config.prod.yaml - so each one still present is
    named at startup rather than silently ignored.
    """
    secret_names = {secret_env_name(s, k) for s, k in SECRET_KEYS}
    for name in sorted(os.environ):
        section = name[len("FARMSIGHT_"):].lower().split("_", 1)[0]
        if name.startswith("FARMSIGHT_") and section in Settings.model_fields and name not in secret_names:
            msg = (f"{name} is set in the environment but is not a secret, so it is ignored. "
                   f"Set the value in config/config.yaml (or config.prod.yaml) instead.")
            if log is not None:
                log.warning("config_env_ignored", detail=msg)
            else:
                print(f"WARNING: {msg}")  # noqa: T201 - may run before logging is up


class ContradictorySettingsError(RuntimeError):
    """Two settings that have to agree, and do not."""


def check_setting_coherence(cfg: Settings, log: Any = None) -> list[str]:
    """Catch settings that are individually reasonable and jointly broken.

    This exists because of a specific week. `winrm_read_timeout_seconds` was
    never set, so pypsrp defaulted it to 30; `operation_timeout` was 40. Each
    number was defensible on its own, and together they meant the socket gave
    up ten seconds before the node was due to answer - on every node whose
    collection ran past thirty seconds. The symptom was an empty HTTP 400 that
    appeared in no log on either side of the wire, and it cost days to find
    because nothing in the system knew those two numbers were related.

    The lesson is not "check these two numbers". It is that a pair of settings
    with an invariant between them needs the invariant written down somewhere
    that runs. Everything below is such a pair. Contradictions that make
    collection impossible refuse the boot; ones that merely degrade it warn
    loudly and carry on, because a monitor that will not start helps nobody.
    """
    fatal: list[str] = []
    warn: list[str] = []
    c = cfg.collection

    # The one that cost the week. Read must outlast operation with room to
    # spare, or the client hangs up mid-answer and the retry is refused.
    if c.winrm_read_timeout_seconds <= c.winrm_operation_timeout_seconds:
        fatal.append(
            f"winrm_read_timeout_seconds ({c.winrm_read_timeout_seconds}) must be greater than "
            f"winrm_operation_timeout_seconds ({c.winrm_operation_timeout_seconds}): the socket "
            "would give up before the node is due to answer, and the retried request comes back "
            "as an empty HTTP 400"
        )
    elif c.winrm_read_timeout_seconds < c.winrm_operation_timeout_seconds * 1.5:
        warn.append(
            f"winrm_read_timeout_seconds ({c.winrm_read_timeout_seconds}) leaves little headroom "
            f"over winrm_operation_timeout_seconds ({c.winrm_operation_timeout_seconds})"
        )

    # A stage budget below the transport's own timeout can never be reached:
    # the collection is killed before the request it is waiting on returns.
    if c.node_cycle_budget_seconds <= c.winrm_operation_timeout_seconds:
        warn.append(
            f"node_cycle_budget_seconds ({c.node_cycle_budget_seconds}) is not larger than "
            f"winrm_operation_timeout_seconds ({c.winrm_operation_timeout_seconds}); a single "
            "outstanding request can consume the whole budget"
        )

    # The script stops itself before the budget kills it. If the headroom eats
    # the budget there is no time left to collect anything.
    if c.script_deadline_headroom_seconds >= c.node_cycle_budget_seconds:
        fatal.append(
            f"script_deadline_headroom_seconds ({c.script_deadline_headroom_seconds}) must be "
            f"less than node_cycle_budget_seconds ({c.node_cycle_budget_seconds})"
        )

    # A budget longer than the interval means each tick can still be running
    # when the next is due. It is survivable - ticks are skipped rather than
    # queued - but it means the node is sampled at the budget, not at the
    # interval, and somebody should know that rather than discover it.
    if c.node_cycle_budget_seconds > c.metrics_interval_seconds:
        warn.append(
            f"node_cycle_budget_seconds ({c.node_cycle_budget_seconds}) exceeds "
            f"metrics_interval_seconds ({c.metrics_interval_seconds}); a slow node will be "
            "sampled at the budget rather than the interval"
        )
    if c.inventory_cycle_budget_seconds > c.inventory_interval_seconds:
        warn.append(
            f"inventory_cycle_budget_seconds ({c.inventory_cycle_budget_seconds}) exceeds "
            f"inventory_interval_seconds ({c.inventory_interval_seconds}); inventory ticks will "
            "be skipped while one is still running"
        )

    # An interactive request that outlives the reverse proxy in front of it
    # cannot succeed however healthy the node is - the browser is handed a 504
    # while the API is still working, and a big node is indistinguishable from
    # an unreachable one.
    if c.test_budget_seconds >= c.gateway_timeout_seconds:
        fatal.append(
            f"test_budget_seconds ({c.test_budget_seconds}) must be below "
            f"gateway_timeout_seconds ({c.gateway_timeout_seconds}); the proxy would return 504 "
            "before the test could answer"
        )
    elif c.test_budget_seconds > c.gateway_timeout_seconds * 0.6:
        warn.append(
            f"test_budget_seconds ({c.test_budget_seconds}) leaves little margin under "
            f"gateway_timeout_seconds ({c.gateway_timeout_seconds})"
        )

    # The log lookback has to reach back at least as far as the gap between
    # scrapes or requests that land between two ticks are never counted.
    if c.log_lookback_minutes * 60 < c.log_scrape_interval_seconds:
        warn.append(
            f"log_lookback_minutes ({c.log_lookback_minutes}) is shorter than "
            f"log_scrape_interval_seconds ({c.log_scrape_interval_seconds}); requests between "
            "two scrapes will be missed"
        )

    if log is not None:
        for message in warn:
            log.warning("settings_incoherent", detail=message)
    if fatal:
        raise ContradictorySettingsError(
            "Refusing to start with contradictory settings: " + "; ".join(fatal)
        )
    return warn


def check_production_readiness(cfg: Settings, log: Any = None) -> None:
    report_config_ownership(log)
    # Before anything about secrets: settings that cannot work together will
    # fail identically in dev and in production, so this is not gated on
    # environment.
    check_setting_coherence(cfg, log=log)

    if cfg.app.environment == "dev":
        return

    default_jwt = SecuritySettings.model_fields["jwt_secret"].default

    # The agent HMAC secret used to be checked here too. The agent is gone, so
    # a deployment blocked on setting a secret that protects nothing would be
    # a gate with no purpose - and gates with no purpose teach people to
    # work around the ones that matter.
    fatal: list[str] = []
    jwt = cfg.security.jwt_secret
    if jwt == default_jwt or "<" in jwt or "change-me" in jwt.lower():
        fatal.append("FARMSIGHT_SECURITY_JWT_SECRET is still the shipped placeholder")
    if fatal:
        raise InsecureDefaultConfigError(
            f"Refusing to start with environment={cfg.app.environment!r} while: "
            + "; ".join(fatal)
            + ". Set real secrets in .env.prod before starting a non-dev deployment "
            + "(see .env.prod.example) - this only needs to happen once, before the "
            + "first go-live, since rotating either secret later has real "
            + "operational cost (rotating the JWT secret invalidates every "
            + "stored WinRM credential, see docs/ARCHITECTURE.md)."
        )

    def _warn(event: str, msg: str) -> None:
        if log is not None:
            log.warning(event, detail=msg)
        else:
            print(f"CRITICAL: {msg}")  # noqa: T201 - startup-time, before logging is configured

    if not cfg.security.admin_user.strip():
        _warn("no_admin_user", (
            "FARMSIGHT_SECURITY_ADMIN_USER is not set, so "
            "everyone who signs in is a viewer and nobody can change setup."
        ))
