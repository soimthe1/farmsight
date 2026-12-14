"""Collector process.

Runs the collection cycle on a schedule, separate from the API so a slow node
or a long narrative generation cannot make the UI unresponsive. Same image,
different command.
"""
from __future__ import annotations

import asyncio
import signal

import structlog
from apscheduler.schedulers.asyncio import AsyncIOScheduler
from apscheduler.triggers.cron import CronTrigger
from apscheduler.triggers.interval import IntervalTrigger

from app.collectors.orchestrator import orchestrator
from app.core.config import check_production_readiness, settings
from app.core.logging_setup import configure_logging, log_startup_snapshot
from sqlalchemy import text

from app.db.session import COLLECTOR_LOCK_KEY, SessionLocal, engine, init_db
from app.core import retention
from app.llm import reports as report_generator
from app.analysis import synthetic

_log_file = configure_logging("collector")
_startup_service = "collector"
log = structlog.get_logger(__name__)
log_startup_snapshot(_startup_service)
if _log_file:
    log.info("file_logging_enabled", path=str(_log_file),
             budget_mb=round(settings.logging.total_bytes / 1024 / 1024, 1),
             per_file_mb=round(settings.logging.per_file_bytes / 1024 / 1024, 2),
             backups=settings.logging.backups)

check_production_readiness(settings, log=log)


async def _generate_daily_report() -> None:
    """Runs once a day at settings.reports.schedule_hour_utc. Failures here
    must never touch collection - a missed report is a much smaller problem
    than a missed incident."""
    if not settings.reports.enabled:
        return
    try:
        async with SessionLocal() as session:
            report = await report_generator.generate(session, window_hours=settings.reports.window_hours)
            await session.commit()
            log.info("daily_report_generated", report_id=str(report.id), generated_by=report.generated_by)
    except Exception as exc:  # noqa: BLE001
        log.warning("daily_report_failed", error=str(exc))


async def _run_synthetic_checks() -> None:
    """HTTP checks. Their own job, so a slow URL never delays a collection
    cycle and a slow node never delays a check."""
    try:
        await synthetic.run_due()
    except Exception as exc:  # noqa: BLE001
        log.warning("synthetic_checks_failed", error_type=type(exc).__name__, error=str(exc))


async def _email_weekly_reports() -> None:
    """Executive, availability and security reports, as print-ready HTML
    attachments, to notifications.smtp_to."""
    from app.api.reliability import build_report
    from app.core import notify

    lang = settings.app.default_locale
    try:
        async with SessionLocal() as session:
            attachments = []
            for kind in ("executive", "availability", "security"):
                html = await build_report(session, kind, days=7, lang=lang)
                attachments.append((f"farmsight-{kind}-report.html", html))
        sent = await notify.email_reports(
            f"[{settings.app.name}] Weekly reports",
            "This week's executive, availability and security reports are attached. "
            "Open them in a browser; Print > Save as PDF produces a PDF.",
            attachments,
        )
        log.info("weekly_reports_emailed" if sent else "weekly_reports_not_sent")
    except Exception as exc:  # noqa: BLE001
        log.warning("weekly_reports_failed", error_type=type(exc).__name__, error=str(exc))


async def _apply_retention() -> None:
    """Delete history older than retention.days. Never allowed to touch
    collection - a missed clean-up costs disk, a crash costs monitoring."""
    try:
        await retention.apply()
    except Exception as exc:  # noqa: BLE001
        log.warning("retention_failed", error_type=type(exc).__name__, error=str(exc))


async def main() -> None:
    # Postgres is the only store to prepare - see app/main.py's lifespan for
    # why this used to be a concurrent fan-out.
    await init_db()

    # Two collectors poll every node twice and race each other's writes;
    # observed in the logs as interleaved cycle counters. The second one waits.
    leader = await engine.connect()
    while True:
        got = (await leader.execute(
            text("SELECT pg_try_advisory_lock(:k)"), {"k": COLLECTOR_LOCK_KEY}
        )).scalar()
        await leader.commit()  # session-level lock; never sit idle in a transaction
        if got:
            break
        log.error("collector_standby",
                  reason="another collector process holds the collector lock; "
                         "this one waits and takes over if that one stops")
        await asyncio.sleep(30)

    scheduler = AsyncIOScheduler(timezone="UTC")

    # max_instances=1 makes an overrunning cycle skip rather than queue, which
    # is right - but APScheduler skips it silently, into its own logger. A
    # collector quietly sampling at half the configured rate looks identical
    # to one working correctly, right up until somebody asks why a graph has
    # gaps. Skips are the symptom of a node outgrowing its budget, so they are
    # worth a line of their own.
    def _on_missed(event) -> None:  # noqa: ANN001
        log.warning("cycle_skipped", job=event.job_id,
                    reason="the previous run was still going when this one was due")

    try:
        from apscheduler.events import EVENT_JOB_MAX_INSTANCES, EVENT_JOB_MISSED
        scheduler.add_listener(_on_missed, EVENT_JOB_MAX_INSTANCES | EVENT_JOB_MISSED)
    except Exception as exc:  # noqa: BLE001 - never let instrumentation stop the collector
        log.warning("cycle_skip_listener_unavailable", error=str(exc))
    scheduler.add_job(
        orchestrator.run_cycle,
        IntervalTrigger(seconds=settings.collection.metrics_interval_seconds),
        id="metrics_cycle",
        # A cycle that overruns should be skipped, not queued - queued cycles
        # compound and eventually collapse the collector.
        max_instances=1,
        coalesce=True,
        misfire_grace_time=settings.collection.metrics_interval_seconds,
    )
    scheduler.add_job(
        lambda: orchestrator.run_cycle(full=True),
        IntervalTrigger(seconds=settings.collection.inventory_interval_seconds),
        id="inventory_cycle",
        max_instances=1,
        coalesce=True,
    )
    if settings.reports.enabled:
        scheduler.add_job(
            _generate_daily_report,
            CronTrigger(hour=settings.reports.schedule_hour_utc, minute=0, timezone="UTC"),
            id="daily_report",
            max_instances=1,
            coalesce=True,
        )
    if settings.synthetic.enabled:
        scheduler.add_job(
            _run_synthetic_checks,
            IntervalTrigger(seconds=settings.synthetic.tick_seconds),
            id="synthetic_checks",
            max_instances=1,
            coalesce=True,
        )
    if settings.reports.email_weekly:
        scheduler.add_job(
            _email_weekly_reports,
            CronTrigger(day_of_week=settings.reports.email_weekday,
                        hour=settings.reports.schedule_hour_utc, minute=15, timezone="UTC"),
            id="weekly_report_email",
            max_instances=1,
            coalesce=True,
        )
    scheduler.add_job(
        _apply_retention,
        CronTrigger(hour=2, minute=30, timezone="UTC"),
        id="retention",
        max_instances=1,
        coalesce=True,
    )
    scheduler.start()
    log.info(
        "collector_started",
        metrics_interval=settings.collection.metrics_interval_seconds,
        inventory_interval=settings.collection.inventory_interval_seconds,
    )

    stop = asyncio.Event()
    loop = asyncio.get_running_loop()

    # add_signal_handler is Unix-only; Windows raises NotImplementedError.
    # signal.signal works on both, and is enough for a clean shutdown here.
    def _request_stop(*_args) -> None:
        loop.call_soon_threadsafe(stop.set)

    for sig in (signal.SIGTERM, signal.SIGINT):
        try:
            loop.add_signal_handler(sig, stop.set)
        except NotImplementedError:
            signal.signal(sig, _request_stop)

    # Run one cycle immediately so a fresh deployment shows data within seconds
    # rather than after a full interval. run_cycle() now catches its own
    # exceptions and returns an error dict instead of raising (see
    # orchestrator.py) - this try/except is belt-and-suspenders in case
    # something upstream of that (event loop setup, an import-time issue)
    # ever throws here, since an unhandled exception at this specific line
    # kills main() and, under `restart: unless-stopped`, the whole container
    # in a loop with the scheduler never even getting a chance to run.
    await _apply_retention()
    try:
        await orchestrator.run_cycle(full=True)
    except Exception as exc:  # noqa: BLE001
        log.error("initial_cycle_failed", error_type=type(exc).__name__, error=str(exc))
    await stop.wait()

    scheduler.shutdown(wait=True)
    # close() alone hands the connection back to the pool still holding the
    # lock; release it so a standby collector takes over immediately.
    await leader.execute(text("SELECT pg_advisory_unlock(:k)"), {"k": COLLECTOR_LOCK_KEY})
    await leader.commit()
    await leader.close()
    log.info("collector_stopped")


if __name__ == "__main__":
    asyncio.run(main())
