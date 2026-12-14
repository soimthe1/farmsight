"""Grafana annotations client.

Optional: pushes a marker when an incident opens or resolves so it appears as
a line on the existing time-series panels, tying the detection/narrative half
of the platform to the Grafana half it already ships with instead of leaving
them as two disconnected views of the same fleet. Best-effort only - a failure
here never affects incident handling, matching every other storage client in
this project (see storage/influx.py, storage/graph.py, storage/vectors.py)."""
from __future__ import annotations

from typing import Any

import httpx
import structlog

from app.core.config import settings

log = structlog.get_logger(__name__)


async def annotate(text: str, tags: list[str], time_ms: int, time_end_ms: int | None = None) -> None:
    cfg = settings.grafana
    if not cfg.enabled or not cfg.annotations_enabled or not cfg.api_url:
        return

    headers = {"Authorization": f"Bearer {cfg.api_token}"} if cfg.api_token else {}
    body: dict[str, Any] = {"text": text, "tags": tags, "time": time_ms}
    if time_end_ms:
        body["timeEnd"] = time_end_ms
        body["isRegion"] = True

    try:
        async with httpx.AsyncClient(timeout=8) as client:
            resp = await client.post(f"{cfg.api_url.rstrip('/')}/api/annotations", json=body, headers=headers)
            if resp.status_code >= 400:
                log.warning("grafana_annotation_rejected", status=resp.status_code, body=resp.text[:300])
    except Exception as exc:  # noqa: BLE001
        log.debug("grafana_annotation_failed", error=str(exc))
