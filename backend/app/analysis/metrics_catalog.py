"""Shared metric -> InfluxDB (measurement, field) mapping.

Used by both the cluster comparison endpoint (peer deviation strip) and the
generic per-node timeseries endpoint (in-app sparklines), so the two never
drift apart on what "cpu_percent" or "queue_depth" actually means in Influx.
Field names here mirror app/collectors/winrm_collector.py's `_field_name()`
output and the measurement map it writes into - verify against the live
Influx schema (`SHOW TABLES` / a sample row) if a metric ever reads as empty.
"""
from __future__ import annotations

METRIC_FIELD_MAP: dict[str, tuple[str, str]] = {
    "cpu_percent": ("cpu", "processor_time"),
    "queue_depth": ("http_queue", "currentqueuesize"),
    "worker_private_mb": ("iis_worker", "private_bytes"),
    "time_in_gc": ("clr_memory", "time_in_gc"),
    "requests_per_sec": ("iis_w3wp", "requests_sec"),
}
