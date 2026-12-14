"""Async SQLAlchemy session factory + schema bootstrap."""
from __future__ import annotations

from collections.abc import AsyncGenerator
from typing import Any

import structlog
from sqlalchemy import inspect, text
from sqlalchemy.exc import OperationalError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from tenacity import (
    AsyncRetrying,
    RetryCallState,
    retry_if_exception_type,
    stop_after_delay,
    stop_never,
    wait_exponential,
)

from app.core.config import settings
from app.db.models import Base

log = structlog.get_logger(__name__)

engine = create_async_engine(
    settings.postgres.dsn,
    pool_size=settings.postgres.pool_size,
    max_overflow=5,
    pool_pre_ping=True,
    echo=False,
)

SessionLocal = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)

# Arbitrary constant, just needs to be the same value everywhere init_db() is
# called from so pg_advisory_xact_lock() below serializes against itself.
# Postgres advisory lock keys are a global namespace per-database, not scoped
# to this app, so this being a distinctive, unlikely-to-collide number matters.
_SCHEMA_LOCK_KEY = 891_001_727
# Held for the life of the collector process: a second collector waits rather
# than double-polling every node, and the API reads it from pg_locks to tell
# whether a collector is running at all.
COLLECTOR_LOCK_KEY = 891_001_728


async def get_session() -> AsyncGenerator[AsyncSession, None]:
    async with SessionLocal() as session:
        yield session


async def init_db() -> None:
    """create_all is deliberate here rather than Alembic: the air-gapped
    install is a fresh deploy, and a single-command bring-up matters more than
    migration history for v1. A real, verified Alembic baseline now lives in
    backend/alembic/versions/ too (generated and round-tripped against a live
    Postgres, not hand-written) for when the schema needs to change under an
    estate that already has data - see backend/alembic/env.py.

    Retries with backoff rather than failing on the first attempt: in a fresh
    docker-compose bring-up, this container and Postgres often start within
    moments of each other, and the container orchestrator's restart policy
    would otherwise turn an ordinary startup race into a crash-loop with a
    scary traceback in the logs for something that resolves itself in a few
    seconds. tenacity was already a declared dependency for exactly this kind
    of use and wasn't wired up anywhere until now.

    pg_advisory_xact_lock() around create_all matters because the api and
    collector containers each call init_db() independently (collector doesn't
    wait on api anymore - see docker-compose.yaml), so on a genuinely fresh
    database both can hit create_all() within the same instant. Reproduced
    directly against a real Postgres: metadata.create_all() checks which
    tables/types already exist and only emits DDL for what's missing, but
    that check-then-create isn't atomic across two separate connections -
    both can see a type as "missing" and both issue `CREATE TYPE`, and unlike
    `CREATE TABLE IF NOT EXISTS`, Postgres enum types have no IF NOT EXISTS
    form, so the loser gets a hard IntegrityError (duplicate pg_type entry)
    instead of silently no-opping. This is exactly the failure that used to
    look like "works if I start it a second time by hand" - the first,
    losing attempt raised past the retry loop's exception filter (it's an
    IntegrityError, not an OperationalError/OSError, so it was never
    retried), while a manual restart succeeded only because the schema was
    already there from the winner. The advisory lock makes the two callers
    take turns instead of racing, so the loser waits and then finds
    everything already created rather than colliding."""
    def _log_retry(retry_state: RetryCallState) -> None:
        log.warning(
            "postgres_not_ready_yet",
            attempt=retry_state.attempt_number,
            waited_seconds=round(retry_state.seconds_since_start or 0.0, 1),
            dsn=f"{settings.postgres.host}:{settings.postgres.port}/{settings.postgres.database}",
            error=str(retry_state.outcome.exception()) if retry_state.outcome else None,
            detail="Still waiting for PostgreSQL. This container will keep waiting "
                   "and start as soon as the database answers - it will not exit.",
        )

    # Waits INDEFINITELY by default, and that is the whole point.
    #
    # This used to give up after ninety seconds and re-raise. Under
    # `restart: unless-stopped` the consequence was a crash loop that never
    # recovered on its own: the container burned ninety seconds, exited
    # non-zero, Docker restarted it, and it burned ninety more - so a database
    # that took two minutes to accept connections, or a stack where every
    # service starts at once, left the API and the collector cycling forever
    # while an operator started them by hand once Postgres was finally up.
    # Reproduced directly: uvicorn exits 3 and the worker exits 1, both after
    # nine attempts.
    #
    # A database that is not ready yet is not an error, it is a wait. The
    # container stays up, reports itself unhealthy while it waits (honest -
    # it cannot serve), logs one line per attempt so the reason is never a
    # mystery, and proceeds the moment Postgres answers. Set
    # postgres.startup_timeout_seconds to a positive number to restore a
    # deadline, for an environment that would rather fail fast.
    timeout = settings.postgres.startup_timeout_seconds
    async for attempt in AsyncRetrying(
        # OperationalError covers Postgres-level failures (e.g. still starting
        # up, refusing connections during recovery). OSError covers the
        # lower-level "nothing is listening on that port/host yet" case
        # (ConnectionRefusedError, socket timeouts) that asyncpg raises
        # straight from asyncio before SQLAlchemy gets a chance to translate
        # it into a DBAPI error - this is in practice the *more* common shape
        # of the exact race this retry exists for, so it has to be caught too.
        retry=retry_if_exception_type((OperationalError, OSError)),
        # Capped at 15s so a long outage costs one log line every 15 seconds
        # rather than backing off into silence.
        wait=wait_exponential(multiplier=1, min=1, max=15),
        stop=(stop_after_delay(timeout) if timeout and timeout > 0 else stop_never),
        before_sleep=_log_retry,
        reraise=True,
    ):
        with attempt:
            async with engine.begin() as conn:
                # Held for the lifetime of this transaction and released
                # automatically on commit/rollback - no matching "unlock"
                # call needed, and it can't be leaked by an early return or
                # exception the way a session-level advisory lock could be.
                await conn.execute(text("SELECT pg_advisory_xact_lock(:key)"), {"key": _SCHEMA_LOCK_KEY})
                await conn.run_sync(Base.metadata.create_all)
                await conn.run_sync(_add_missing_columns)
                await conn.run_sync(_add_missing_enum_values)
    log.info("schema_ready")


def _add_missing_columns(conn: Any) -> None:
    """Add columns that exist on the models but not yet in the database.

    create_all() creates missing TABLES and then leaves existing ones exactly
    as they are - it never adds a column. So the moment a model gains a field,
    every database created before that point is silently wrong: the app starts
    cleanly, health and login work, and then every query that happens to
    select the new column fails with "column ... does not exist" and returns
    500 forever. Observed exactly that way here - four columns added with the
    incident resolution-notes feature (acknowledged_by, resolved_by,
    resolution_notes, resolution_notes_ar) were missing from a database
    created before it, and the only symptom was /overview 500ing on every
    call while nothing at startup complained.

    Scope: ADD COLUMN for anything that can be added safely to a table with
    existing rows - that is, nullable columns, and NOT NULL columns that carry
    a literal default. The second case was originally excluded and should not
    have been: a NOT NULL column with a known default is exactly as safe as a
    nullable one, because every existing row gets the default. Leaving it out
    meant `nodes.winrm_encryption VARCHAR(16) NOT NULL DEFAULT 'auto'` was
    merely reported, the upgrade looked clean, and every query touching the
    nodes table failed afterwards.

    Still refused, because these can lose data or fail mid-flight: a NOT NULL
    column with NO default (what value would existing rows take?), a type
    change, a dropped column. Those are reported for a human and belong in
    the Alembic baseline in backend/alembic.
    """
    inspector = inspect(conn)
    existing_tables = set(inspector.get_table_names())

    for table in Base.metadata.sorted_tables:
        if table.name not in existing_tables:
            continue  # create_all just made it; it is current by definition
        present = {c["name"] for c in inspector.get_columns(table.name)}
        for column in table.columns:
            if column.name in present:
                continue

            ddl_type = column.type.compile(dialect=conn.dialect)
            default_sql = _literal_default(column)

            if column.nullable or default_sql is not None:
                clause = f'ALTER TABLE "{table.name}" ADD COLUMN IF NOT EXISTS "{column.name}" {ddl_type}'
                if default_sql is not None:
                    # Postgres backfills every existing row with the default
                    # as part of this statement, so NOT NULL is satisfiable in
                    # one pass on a table that already holds data.
                    clause += f" DEFAULT {default_sql}"
                    if not column.nullable:
                        clause += " NOT NULL"
                conn.execute(text(clause))
                log.warning(
                    "schema_column_added",
                    table=table.name, column=column.name, type=ddl_type,
                    default=default_sql,
                    detail="Existing table was missing a column the models define. Added it "
                           "automatically - this database predates that field.",
                )
            else:
                log.error(
                    "schema_column_missing_manual",
                    table=table.name, column=column.name, type=ddl_type,
                    detail=(
                        "This column is NOT NULL, so it cannot be added automatically to a "
                        "table that already holds rows - it needs a default or a backfill "
                        "decision. Queries selecting it will fail until it exists. Suggested: "
                        f'ALTER TABLE "{table.name}" ADD COLUMN "{column.name}" {ddl_type} '
                        "DEFAULT <value> NOT NULL;"
                    ),
                )


def _literal_default(column: Any) -> str | None:
    """The column's default as a SQL literal, or None if there isn't a usable one.

    Only literal scalars qualify. A callable default (`default=utcnow`,
    `default=new_uuid`) is computed per row in Python and has no SQL form, so
    a column relying on one still needs a human: there is no single value that
    is correct for every existing row.

    The value is quoted rather than bound because DDL cannot take parameters.
    It is never user input - it comes from the model definitions in this
    repository - but it is escaped anyway, since "this input is trusted" is
    how the untrusted one eventually gets in.
    """
    server_default = getattr(column, "server_default", None)
    if server_default is not None and getattr(server_default, "arg", None) is not None:
        return str(server_default.arg)

    default = getattr(column, "default", None)
    if default is None:
        return None
    arg = getattr(default, "arg", None)
    if arg is None or callable(arg):
        return None

    if isinstance(arg, bool):
        return "TRUE" if arg else "FALSE"
    if isinstance(arg, (int, float)):
        return str(arg)
    if isinstance(arg, str):
        return "'" + arg.replace("'", "''") + "'"
    return None


def _add_missing_enum_values(conn: Any) -> None:
    """Add enum labels that exist in the Python enums but not in Postgres.

    Same class of problem as a missing column, with a nastier failure mode.
    create_all() creates a missing TYPE but never alters an existing one, so
    adding a member to, say, TimelineKind leaves every database created before
    that point with a type that does not know the new label. Nothing complains
    at startup; the first insert carrying it dies with
    'invalid input value for enum timeline_kind: "deployment"' - and because
    that insert shares the collection cycle's transaction, it takes the whole
    cycle down with it rather than losing one row.

    ADD VALUE IF NOT EXISTS is idempotent and, from Postgres 12, runs inside a
    transaction block as long as the new label is not USED in that same
    transaction - which it is not here, since this only alters the type.
    """
    from sqlalchemy import Enum as SAEnum

    seen: set[str] = set()
    for table in Base.metadata.sorted_tables:
        for column in table.columns:
            enum_type = column.type
            if not isinstance(enum_type, SAEnum) or not enum_type.name:
                continue
            if enum_type.name in seen:
                continue
            seen.add(enum_type.name)

            rows = conn.execute(
                text(
                    "SELECT e.enumlabel FROM pg_enum e "
                    "JOIN pg_type t ON t.oid = e.enumtypid WHERE t.typname = :name"
                ),
                {"name": enum_type.name},
            ).fetchall()
            if not rows:
                continue  # type does not exist yet; create_all owns it
            present = {r[0] for r in rows}
            for label in enum_type.enums:
                if label in present:
                    continue
                # The label cannot be bound as a parameter - ALTER TYPE takes a
                # literal - so it is quoted explicitly. Values come from our own
                # Python enums, never from input.
                safe = str(label).replace("'", "''")
                conn.execute(text(
                    f'ALTER TYPE "{enum_type.name}" ADD VALUE IF NOT EXISTS \'{safe}\''
                ))
                log.warning(
                    "schema_enum_value_added",
                    enum=enum_type.name, value=label,
                    detail="Existing enum type was missing a label the models define. "
                           "Added it automatically - this database predates that value.",
                )
