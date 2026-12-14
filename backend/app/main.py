"""FastAPI application entry point."""
from __future__ import annotations

import asyncio
import time
from contextlib import asynccontextmanager

import structlog
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from app.api.routes import router
from app.api.reliability import router as reliability_router
from app.core.config import check_production_readiness, settings
from app.core.logging_setup import configure_logging, log_startup_snapshot
from app.db.session import init_db
from app.llm.narrative import narrative_service
from app.storage.influx import influx

_log_file = configure_logging("api")
_startup_service = "api"
log = structlog.get_logger(__name__)
log_startup_snapshot(_startup_service)
if _log_file:
    log.info("file_logging_enabled", path=str(_log_file),
             budget_mb=round(settings.logging.total_bytes / 1024 / 1024, 1),
             per_file_mb=round(settings.logging.per_file_bytes / 1024 / 1024, 2),
             backups=settings.logging.backups)

check_production_readiness(settings, log=log)


@asynccontextmanager
async def lifespan(app: FastAPI):
    # Postgres is now the only store that needs preparing at boot. This used
    # to fan out across Neo4j and Qdrant as well, concurrently, because a slow
    # graph driver stacking on top of init_db()'s retry window could outlast
    # Docker's healthcheck patience and abort `docker compose up`. With both
    # of those gone there is one await left, and the failure mode with it.
    await init_db()
    log.info("api_started", environment=settings.app.environment)
    yield
    await influx.aclose()
    await narrative_service.aclose()


app = FastAPI(
    title=settings.app.name,
    version="1.0.0",
    description="Agentless IIS monitoring and prediction for air-gapped estates.",
    lifespan=lifespan,
    docs_url="/api/docs",
    openapi_url="/api/openapi.json",
)

# The nginx image (frontend/nginx.conf.template) proxies the API under the same origin
# as the SPA in every real deployment, which is what actually keeps the
# session cookie first-party - CORS is not the security boundary there. These
# extra origins exist purely so `vite dev` (port 5173) and a locally-built
# `web` container (port 8080) can talk to a locally-run API during
# development; they have no reason to ever be trusted in a non-dev build, so
# they're excluded from anything else. If a real deployment serves the SPA
# from an origin other than settings.app.public_url, add it there instead of
# widening this list.
_cors_origins = [settings.app.public_url]
if settings.app.environment == "dev":
    _cors_origins += ["http://localhost:5173", "http://localhost:8080"]
_cors_origins = list(dict.fromkeys(_cors_origins))  # de-dupe, preserve order

app.add_middleware(
    CORSMiddleware,
    allow_origins=_cors_origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(router, prefix="/api/v1")
app.include_router(reliability_router, prefix="/api/v1")


@app.middleware("http")
async def log_requests(request, call_next):  # noqa: ANN001
    """One log line per request, into the app's own log file.

    Uvicorn already logs accesses, but to its own handler: its shipped config
    gives `uvicorn.access` `propagate: False` plus a dedicated handler, and it
    applies that config on its own schedule relative to our import, so
    attaching ours to the root logger does not reliably capture it. The
    practical consequence was a log file that recorded startup and crashes but
    not a single request - which is no help at all when the question is "did
    this request even reach the API, and what did it answer?", the exact
    question a 404 raises.

    Doing it as middleware makes it independent of how the process is
    launched: --reload, plain uvicorn, gunicorn or the container all behave
    the same, and the line lands in the same JSON format as everything else.
    """
    started = time.perf_counter()
    response = await call_next(request)
    duration_ms = round((time.perf_counter() - started) * 1000, 1)

    # 4xx/5xx are the ones worth noticing in a file being read after the fact.
    level = log.warning if response.status_code >= 400 else log.info
    level(
        "http_request",
        method=request.method,
        path=request.url.path,
        status=response.status_code,
        duration_ms=duration_ms,
        client=request.client.host if request.client else None,
    )
    return response


@app.get("/healthz", include_in_schema=False)
async def healthz():
    return {"status": "ok"}


@app.exception_handler(Exception)
async def unhandled(request, exc):  # noqa: ANN001
    log.error("unhandled_exception", path=str(request.url), error=str(exc))
    return JSONResponse(
        status_code=500,
        content={"detail": f"Server error ({type(exc).__name__}). Details are in System Health -> Logs (api.log)."},
    )
