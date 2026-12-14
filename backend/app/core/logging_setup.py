"""Logging for both processes: stdout as before, plus a rotating file.

The file matters because stdout only exists while you are watching it. By the
time a problem is worth investigating, the terminal has usually been closed,
scrolled past, or the container restarted - and `docker logs` only reaches
back as far as the current container. A file on disk, in the repo folder,
survives all of that and can simply be read.

One file per service (api.log, collector.log) rather than one shared file:

  * the API and the collector tell unrelated stories, and interleaving them
    makes both harder to follow;
  * RotatingFileHandler rotates by renaming, and on Windows a rename fails
    while another process holds the file open - two services sharing one file
    would hit that every time it filled up.

Uvicorn's own loggers are attached to the same handlers, so request lines and
tracebacks land in the file too rather than only on the console.
"""
from __future__ import annotations

import logging
import logging.handlers
import re
import sys
import threading
import time
from pathlib import Path
from typing import Any

import structlog

from app.core.config import CONFIG_FILES_LOADED, settings

_configured = False

# --------------------------------------------------------------------------- #
# Redaction
#
# A log file is the one artefact of this system that gets copied onto a USB
# stick, carried out of the air-gapped network and pasted into a chat window.
# Everything in it has to be safe to read in a place the estate does not
# control, and "we are careful about what we log" is not a control - one
# exception carrying a connection string is all it takes. So it is filtered on
# the way out, centrally, rather than trusted at every call site.
# --------------------------------------------------------------------------- #
_SECRET_KEYS = re.compile(
    r"(pass(word|wd)?|secret|token|jwt|authorization|api[_-]?key|credential|"
    r"private[_-]?key|encrypted)",
    re.I,
)
# postgresql://user:secret@host  /  amqp://u:p@h  - the password between the
# colon and the @.
_URL_CREDENTIALS = re.compile(r"(?P<scheme>[a-zA-Z][a-zA-Z0-9+.-]*://[^:/\s]+:)[^@/\s]+(?P<at>@)")
REDACTED = "***"


def _redact_value(value: Any) -> Any:
    if isinstance(value, str):
        return _URL_CREDENTIALS.sub(rf"\g<scheme>{REDACTED}\g<at>", value)
    return value


def redact(obj: Any, _depth: int = 0) -> Any:
    """Strip secrets from anything on its way into a log line.

    Keys are matched by name, so `password`, `password_encrypted`,
    `FARMSIGHT_SECURITY_JWT_SECRET` and `api_key` all disappear whatever they
    hold. Values are scrubbed of embedded URL credentials, which is how a DSN
    in an exception message leaks a password that no call site ever logged.
    """
    if _depth > 6:
        return obj
    if isinstance(obj, dict):
        out = {}
        for key, value in obj.items():
            if isinstance(key, str) and _SECRET_KEYS.search(key):
                out[key] = REDACTED
            else:
                out[key] = redact(value, _depth + 1)
        return out
    if isinstance(obj, (list, tuple)):
        return type(obj)(redact(v, _depth + 1) for v in obj)
    return _redact_value(obj)


def _redact_processor(_logger, _name, event_dict):
    return redact(event_dict)


# --------------------------------------------------------------------------- #
# Repeat suppression
#
# The budget is finite, so the question is not "can we write this line" but
# "is this line worth a slice of the only forensic record we will have". A
# node that has been unreachable for six hours has said so 1,080 times; the
# 1,080th tells you nothing the first did not, and it costs the space where
# an unrelated fault would have been recorded.
#
# The first occurrence always goes through immediately. Repeats inside the
# window are counted, and the next one after the window carries the count, so
# nothing is silently lost - "this happened 340 times" is itself information
# that per-line logging does not convey.
# --------------------------------------------------------------------------- #
class _DedupeFilter(logging.Filter):
    def __init__(self, window_seconds: int) -> None:
        super().__init__()
        self.window = window_seconds
        self._seen: dict[str, list] = {}   # key -> [first_seen, suppressed]
        self._lock = threading.Lock()

    @staticmethod
    def _key(record: logging.LogRecord) -> str:
        message = record.getMessage()
        # Drop digits so "took 31.4s" and "took 37.2s" collapse together;
        # without it a duration in the message defeats the whole mechanism.
        return f"{record.name}|{record.levelno}|{re.sub(r'[0-9]+', '#', message)}"[:400]

    def filter(self, record: logging.LogRecord) -> bool:
        if self.window <= 0:
            return True
        now = time.monotonic()
        key = self._key(record)
        with self._lock:
            entry = self._seen.get(key)
            if entry is None or now - entry[0] >= self.window:
                suppressed = entry[1] if entry else 0
                self._seen[key] = [now, 0]
                if suppressed:
                    record.msg = f"{record.getMessage()} [repeated {suppressed}x in the last {self.window}s]"
                    record.args = ()
                if len(self._seen) > 2000:      # bounded; this runs for months
                    cutoff = now - self.window
                    self._seen = {k: v for k, v in self._seen.items() if v[0] >= cutoff}
                return True
            entry[1] += 1
            return False


class _JsonLineFormatter(logging.Formatter):
    """structlog already renders its own events as JSON. This only has to
    cover records from plain stdlib loggers - uvicorn, sqlalchemy, anything
    third-party - so the file is one consistent format end to end rather than
    JSON objects interleaved with bare text."""

    def format(self, record: logging.LogRecord) -> str:
        message = record.getMessage()
        if message.startswith("{") and message.endswith("}"):
            return message  # already a structlog-rendered event, already redacted
        import json
        payload = {
            "timestamp": self.formatTime(record, "%Y-%m-%dT%H:%M:%S%z"),
            "level": record.levelname.lower(),
            "logger": record.name,
            "event": message,
        }
        if record.exc_info:
            payload["exception"] = self.formatException(record.exc_info)
        return json.dumps(redact(payload), ensure_ascii=False, default=str)


def configure_logging(service: str) -> Path | None:
    """Wire up stdout + rotating file logging for one service.

    `service` names the file: "api" -> logs/api.log. Returns the path written
    to, or None when file logging is off or the directory could not be
    created. Never raises - a logging problem must not be the reason the
    application fails to start.
    """
    global _configured

    level = getattr(logging, str(settings.app.log_level).upper(), logging.INFO)
    root = logging.getLogger()
    root.setLevel(level)

    # Idempotent: uvicorn --reload imports the app again in a subprocess, and
    # without this each import would add another handler and every line would
    # be written twice, then three times.
    if _configured:
        return None

    console = logging.StreamHandler(sys.stdout)
    console.setLevel(level)
    root.addHandler(console)

    log_path: Path | None = None
    if settings.logging.enabled:
        try:
            log_dir = settings.log_dir
            log_dir.mkdir(parents=True, exist_ok=True)
            log_path = log_dir / f"{service}.log"

            file_handler = logging.handlers.RotatingFileHandler(
                log_path,
                # Per file, derived from the total budget for this service, so
                # the sum of the current file and its backups is what was
                # actually asked for.
                maxBytes=settings.logging.per_file_bytes,
                backupCount=max(0, settings.logging.backups),
                encoding="utf-8",
                # delay=True so merely importing this module doesn't create an
                # empty file for a service that is not actually starting.
                delay=True,
            )
            file_handler.setLevel(level)
            file_handler.setFormatter(_JsonLineFormatter())
            file_handler.addFilter(_DedupeFilter(settings.logging.dedup_seconds))
            root.addHandler(file_handler)
        except OSError as exc:
            # A read-only mount, a missing volume, a permissions problem -
            # all worth reporting, none worth refusing to start over.
            print(f"WARNING: file logging disabled ({exc})", file=sys.stderr)  # noqa: T201
            log_path = None

    structlog.configure(
        processors=[
            structlog.contextvars.merge_contextvars,
            structlog.processors.add_log_level,
            _redact_processor,
            structlog.processors.TimeStamper(fmt="iso"),
            structlog.processors.StackInfoRenderer(),
            structlog.processors.format_exc_info,
            structlog.processors.JSONRenderer(),
        ],
        logger_factory=structlog.stdlib.LoggerFactory(),
        wrapper_class=structlog.stdlib.BoundLogger,
        cache_logger_on_first_use=True,
    )

    # Uvicorn installs its own handlers; clearing them and letting propagation
    # carry the records to root is what puts request logs and startup
    # tracebacks into the file instead of only on the console.
    for name in ("uvicorn", "uvicorn.error", "uvicorn.access", "fastapi"):
        lg = logging.getLogger(name)
        lg.handlers.clear()
        lg.propagate = True

    # Chatty at INFO and none of it is ours.
    for name in ("httpx", "httpcore", "urllib3"):
        logging.getLogger(name).setLevel(logging.WARNING)
    # pypsrp logs "Failed to parse WSManFault message ..." at ERROR before
    # raising, without the status code. Our winrm_collect_failed line carries
    # the code and the hint, so this one only made the logs look worse.
    logging.getLogger("pypsrp.wsman").setLevel(logging.CRITICAL)

    # Route anything that kills the process into the log file too.
    #
    # Without this, the one failure you most want recorded is the one that
    # isn't: an unhandled exception escaping the top of the collector goes to
    # stderr through the interpreter's own default hook, which knows nothing
    # about logging, so collector.log ends at "file_logging_enabled" and the
    # actual cause exists only in a terminal that has since been closed. The
    # API happened to be luckier - uvicorn catches lifespan failures and logs
    # them - but that is uvicorn's doing, not ours, and it does not cover the
    # collector at all.
    def _log_uncaught(exc_type, exc, tb):  # noqa: ANN001
        if issubclass(exc_type, KeyboardInterrupt):
            sys.__excepthook__(exc_type, exc, tb)   # Ctrl+C is not a crash
            return
        logging.getLogger("uncaught").critical(
            f"{service} exited on an unhandled {exc_type.__name__}",
            exc_info=(exc_type, exc, tb),
        )
        sys.__excepthook__(exc_type, exc, tb)       # keep the console output too

    sys.excepthook = _log_uncaught

    _configured = True
    return log_path


def log_startup_snapshot(service: str) -> None:
    """Write the deployment's own description at the top of its log file.

    Every question that gets asked of a log starts with questions about the
    log: which build is this, which config did it load, what are the timeouts,
    how many nodes. Answering them costs eight lines once per start, and not
    answering them costs a round trip to whoever carried the file out of the
    air-gapped network - which on this estate is measured in hours.

    Everything here goes through the same redaction as any other line, so the
    settings dump cannot leak the credentials it summarises.
    """
    import platform

    log = structlog.get_logger("startup")
    try:
        log.info(
            "startup_snapshot",
            service=service,
            environment=settings.app.environment,
            python=platform.python_version(),
            platform=platform.platform(),
            config_files=CONFIG_FILES_LOADED,
            log_budget_mb=round(settings.logging.total_bytes / 1024 / 1024, 1),
            log_file_mb=round(settings.logging.per_file_bytes / 1024 / 1024, 2),
            log_backups=settings.logging.backups,
            log_dedupe_seconds=settings.logging.dedup_seconds,
        )
        collection = settings.collection
        log.info(
            "startup_collection_settings",
            metrics_interval_s=collection.metrics_interval_seconds,
            inventory_interval_s=collection.inventory_interval_seconds,
            winrm_timeout_s=collection.winrm_timeout_seconds,
            # The three that decide whether a slow node can be collected at
            # all. They were inconsistent with each other once and it cost a
            # production estate a week, so they are stated at every start
            # rather than inferred from behaviour.
            winrm_operation_timeout_s=getattr(collection, "winrm_operation_timeout_seconds", None),
            winrm_read_timeout_s=getattr(collection, "winrm_read_timeout_seconds", None),
            node_cycle_budget_s=collection.node_cycle_budget_seconds,
            max_parallel_nodes=collection.max_parallel_nodes,
        )
    except Exception as exc:  # noqa: BLE001 - a snapshot must never stop a boot
        log.warning("startup_snapshot_failed", error=str(exc))
