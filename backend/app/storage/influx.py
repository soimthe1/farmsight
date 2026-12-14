"""InfluxDB 3.x client. Writes line protocol on the v2-compatible endpoint,
reads with SQL on the v3 endpoint. Failure to write never blocks a collection
cycle - metrics are best-effort, findings are not."""
from __future__ import annotations

import re
from typing import Any, Iterable

import httpx
import structlog

from app.core.config import settings

log = structlog.get_logger(__name__)


class InfluxClient:
    def __init__(self) -> None:
        self.cfg = settings.influx
        self._client: httpx.AsyncClient | None = None

    async def client(self) -> httpx.AsyncClient:
        if self._client is None:
            headers = {"Authorization": f"Token {self.cfg.token}"} if self.cfg.token else {}
            self._client = httpx.AsyncClient(
                base_url=self.cfg.url.rstrip("/"),
                headers=headers,
                timeout=self.cfg.timeout_seconds,
            )
        return self._client

    async def aclose(self) -> None:
        if self._client is not None:
            await self._client.aclose()
            self._client = None

    async def write(self, lines: Iterable[str]) -> bool:
        if not self.cfg.enabled:
            return False
        body = "\n".join(l for l in lines if l)
        if not body:
            return True
        try:
            client = await self.client()
            resp = await client.post(
                self.cfg.write_path,
                params={"bucket": self.cfg.database, "db": self.cfg.database,
                        "org": self.cfg.org, "precision": "ns"},
                content=body.encode("utf-8"),
                headers={"Content-Type": "text/plain; charset=utf-8"},
            )
            if resp.status_code >= 400:
                log.warning("influx_write_rejected", status=resp.status_code, body=resp.text[:300])
                return False
            return True
        except Exception as exc:  # noqa: BLE001
            log.warning("influx_write_failed", error=str(exc))
            return False

    # A measurement only exists once something has been written to it, and
    # InfluxDB 3 answers a query against a table it does not have with a 500
    # rather than an empty result. So a fleet with no data yet - a fresh
    # deployment, or every node failing to collect - produces one warning per
    # query per page refresh. Observed: 364 of them in one log set, all for
    # `cpu` and `iis_worker`, for the entirely correct reason that nothing had
    # ever been collected into them.
    #
    # "No rows yet" is a normal state of this system, not a fault, and it
    # must not look like one. A genuinely broken Influx still warns.
    # DataFusion, which is what Influx 3 plans with, puts the table name in
    # the middle: "Error during planning: table 'cpu' not found". A literal
    # "table not found" never matches it, so the pattern allows the name.
    _MISSING_TABLE_RE = re.compile(
        r"""(table\s+['"`]?[\w.]*['"`]?\s+not\s+found    # table 'cpu' not found
            |not\s+found:\s*table                         # NOT FOUND: TABLE x
            |no\s+such\s+table                            # sqlite-style
            |table\s+['"`]?[\w.]*['"`]?\s+does\s+not\s+exist
            |table_not_found)""",
        re.I | re.X,
    )

    async def query(self, sql: str) -> list[dict[str, Any]]:
        if not self.cfg.enabled:
            return []
        try:
            client = await self.client()
            resp = await client.post(
                self.cfg.query_path,
                json={"db": self.cfg.database, "q": sql, "format": "json"},
            )
            if resp.status_code >= 400:
                body = (resp.text or "")[:400]
                if self._is_missing_table(resp.status_code, body):
                    log.debug("influx_no_data_yet", sql=sql[:120], status=resp.status_code)
                    return []
                log.warning("influx_query_failed", status=resp.status_code,
                            error=body, sql=sql[:200])
                return []
            data = resp.json()
            return data if isinstance(data, list) else data.get("results", [])
        except Exception as exc:  # noqa: BLE001
            log.warning("influx_query_failed", error=str(exc), sql=sql[:200])
            return []

    def _is_missing_table(self, status: int, body: str) -> bool:
        """Is this 'nothing has been written there yet' rather than 'broken'?

        Matched on the message rather than the status, because v3 reports a
        missing table as a 500 and a 500 is otherwise exactly the shape of a
        real failure. An empty body is treated as a real failure: silence is
        not evidence of an empty table, and swallowing it would hide an Influx
        that is genuinely down behind "no data yet" on every chart.
        """
        if status not in (400, 404, 422, 500):
            return False
        return bool(self._MISSING_TABLE_RE.search(body))

    async def set_retention(self, days: int) -> bool:
        """Have InfluxDB drop data older than `days` itself (3.x database
        retention period). Never raises: retention is housekeeping."""
        if not self.cfg.enabled:
            return False
        try:
            client = await self.client()
            resp = await client.put("/api/v3/configure/database",
                                    json={"db": self.cfg.database, "retention_period": f"{days}d"})
            if resp.status_code >= 300:
                log.warning("influx_retention_failed", status=resp.status_code, body=resp.text[:300])
                return False
            return True
        except Exception as exc:  # noqa: BLE001
            log.warning("influx_retention_failed", error=str(exc))
            return False

    async def health(self) -> dict[str, Any]:
        if not self.cfg.enabled:
            return {"enabled": False, "reachable": False}
        try:
            client = await self.client()
            resp = await client.get("/health", timeout=5)
            return {"enabled": True, "reachable": resp.status_code < 500, "status": resp.status_code}
        except Exception as exc:  # noqa: BLE001
            return {"enabled": True, "reachable": False, "error": str(exc)}


influx = InfluxClient()
