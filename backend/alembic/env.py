"""Alembic environment.

Wired against this project's own Settings/DSN (app/core/config.py) and the
declarative Base (app/db/models.py) rather than a separate alembic-only
config, so migrations and the running app can never drift on connection
details. The engine is async (asyncpg), so online mode runs the sync
migration callback through run_sync - the standard Alembic async recipe.

This scaffolding was added when the schema started growing quickly (AI
intelligence layer: reports, maintenance windows, node state history,
assistant audit trail). `init_db()` in app/db/session.py still runs
`create_all()` on every startup for a fresh, migration-free bring-up - that
is unaffected by this and remains the default for new installs. Once a real
Postgres has data you care about preserving across schema changes, adopt
Alembic properly:

    cd backend
    alembic revision --autogenerate -m "baseline"   # once, against a DB
                                                       # that already matches
                                                       # models.py via create_all
    alembic upgrade head                              # for every change after
"""
from __future__ import annotations

import asyncio
from logging.config import fileConfig

from alembic import context
from sqlalchemy import pool
from sqlalchemy.ext.asyncio import async_engine_from_config

from app.core.config import settings
from app.db.models import Base

config = context.config
if config.config_file_name is not None:
    fileConfig(config.config_file_name)

config.set_main_option("sqlalchemy.url", settings.postgres.dsn)
target_metadata = Base.metadata


def run_migrations_offline() -> None:
    context.configure(
        url=settings.postgres.dsn,
        target_metadata=target_metadata,
        literal_binds=True,
        dialect_opts={"paramstyle": "named"},
    )
    with context.begin_transaction():
        context.run_migrations()


def do_run_migrations(connection) -> None:
    context.configure(connection=connection, target_metadata=target_metadata)
    with context.begin_transaction():
        context.run_migrations()


async def run_migrations_online() -> None:
    connectable = async_engine_from_config(
        config.get_section(config.config_ini_section, {}),
        prefix="sqlalchemy.",
        poolclass=pool.NullPool,
    )
    async with connectable.connect() as connection:
        await connection.run_sync(do_run_migrations)
    await connectable.dispose()


if context.is_offline_mode():
    run_migrations_offline()
else:
    asyncio.run(run_migrations_online())
