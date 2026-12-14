"""
Fleet intelligence reports.

Same non-negotiable boundary as narrative.py and assistant.py: this aggregates
facts the deterministic tiers already established over a time window (incident
counts, forecast risk, resolution latency, top offending nodes/pools) and asks
the model to write an executive narrative from them. It never re-derives a
severity or invents an incident that isn't in the aggregate. A deterministic
fallback report is always produced from the same aggregate if inference is
unavailable, so "no report" never happens - only "no narrative flourish".
"""
from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from typing import Any

import structlog
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models import Cluster, Finding, Incident, IncidentStatus, Node, Report
from app.llm.client import llm_client, parse_json_response

log = structlog.get_logger(__name__)

SYSTEM_PROMPT = """You are writing a periodic fleet-intelligence report for an IIS monitoring \
platform used by infrastructure administrators in a secure, air-gapped environment.

You will receive JSON statistics ALREADY aggregated from incidents, findings and forecasts over \
a time window. Your job is to narrate what happened and what to watch, not to recompute or \
second-guess the numbers.

Rules:
- Never invent a number, node name, or incident that is not present in the statistics.
- Be specific: name the clusters/nodes/rules that dominate the statistics, not generic prose.
- The risk outlook should name concrete forecasted risks from the data (e.g. predicted breaches
  still open) if present, or say plainly that none are outstanding if the list is empty.
- Write for an experienced administrator or their manager - clear, no filler, no reassurance.

Return ONLY valid JSON, no markdown fences and no preamble, in exactly this shape:
{
  "summary_en": "3-6 sentences narrating the period.",
  "summary_ar": "The same in formal Modern Standard Arabic.",
  "highlights": ["Short bullet-style fact, most important first.", "..."],
  "risk_outlook_en": "2-4 sentences on what is trending toward trouble.",
  "risk_outlook_ar": "The same in Arabic."
}"""


async def generate(session: AsyncSession, window_hours: int = 24) -> Report:
    period_end = datetime.now(timezone.utc)
    period_start = period_end - timedelta(hours=window_hours)

    stats = await _aggregate(session, period_start, period_end, window_hours)

    narrative: dict[str, Any] | None = None
    if llm_client.cfg.enabled:
        try:
            text = await llm_client.complete(SYSTEM_PROMPT, json.dumps(stats, ensure_ascii=False, default=str))
            parsed = parse_json_response(text)
            narrative = _validate(parsed, stats) if parsed else None
        except Exception as exc:  # noqa: BLE001 - a report must always be producible
            log.warning("report_generation_failed", error=str(exc))
            narrative = None

    if narrative is None:
        narrative = _fallback(stats)

    report = Report(
        window_hours=window_hours,
        period_start=period_start,
        period_end=period_end,
        summary_en=narrative["summary_en"],
        summary_ar=narrative["summary_ar"],
        risk_outlook_en=narrative.get("risk_outlook_en"),
        risk_outlook_ar=narrative.get("risk_outlook_ar"),
        highlights=narrative.get("highlights", []),
        stats=stats,
        generated_by=narrative["generated_by"],
    )
    session.add(report)
    await session.flush()
    return report


async def _aggregate(session: AsyncSession, start: datetime, end: datetime, window_hours: int) -> dict[str, Any]:
    nodes = (await session.execute(select(Node))).scalars().all()
    clusters = (await session.execute(select(Cluster))).scalars().all()

    opened = (await session.execute(
        select(Incident).where(Incident.opened_at >= start, Incident.opened_at <= end)
    )).scalars().all()
    resolved = [i for i in opened if i.status == IncidentStatus.resolved]

    by_severity: dict[str, int] = {}
    for i in opened:
        by_severity[i.severity.value] = by_severity.get(i.severity.value, 0) + 1

    # Top offending entities, by how often they show up across incidents.
    entity_counts: dict[str, int] = {}
    for i in opened:
        for e in (i.affected_entities or []):
            if isinstance(e, dict) and e.get("name"):
                key = f"{e.get('type', 'entity')}:{e.get('name')}"
                entity_counts[key] = entity_counts.get(key, 0) + 1
    top_entities = sorted(entity_counts.items(), key=lambda kv: kv[1], reverse=True)[:8]

    rule_counts: dict[str, int] = {}
    if opened:
        ids = [i.id for i in opened]
        findings = (await session.execute(select(Finding).where(Finding.incident_id.in_(ids)))).scalars().all()
        for f in findings:
            rule_counts[f.rule_id] = rule_counts.get(f.rule_id, 0) + 1
    top_rules = sorted(rule_counts.items(), key=lambda kv: kv[1], reverse=True)[:8]

    resolve_latencies = [
        (i.resolved_at - i.opened_at).total_seconds() / 60 for i in opened if i.resolved_at
    ]

    still_open_forecasts = (await session.execute(
        select(Incident).where(
            Incident.status.in_([IncidentStatus.open, IncidentStatus.acknowledged]),
            Incident.predicted_breach_at.isnot(None),
        )
    )).scalars().all()

    by_state: dict[str, int] = {}
    for n in nodes:
        by_state[n.state.value] = by_state.get(n.state.value, 0) + 1

    return {
        "window_hours": window_hours,
        "period_start": start.isoformat(),
        "period_end": end.isoformat(),
        "fleet": {
            "cluster_count": len(clusters),
            "node_count": len(nodes),
            "nodes_by_state": by_state,
        },
        "incidents": {
            "opened": len(opened),
            "resolved": len(resolved),
            "by_severity": by_severity,
            "mean_resolution_minutes": round(sum(resolve_latencies) / len(resolve_latencies), 1)
            if resolve_latencies else None,
        },
        "top_affected_entities": [{"entity": k, "incident_count": v} for k, v in top_entities],
        "top_rules": [{"rule": k, "count": v} for k, v in top_rules],
        "outstanding_forecasts": [
            {"title": i.title_en, "severity": i.severity.value,
             "predicted_breach_at": i.predicted_breach_at.isoformat() if i.predicted_breach_at else None,
             "confidence": i.confidence}
            for i in still_open_forecasts
        ],
    }


def _validate(parsed: dict[str, Any] | None, stats: dict[str, Any]) -> dict[str, Any] | None:
    if not parsed or not parsed.get("summary_en"):
        return None
    fallback_ar = _fallback(stats)["summary_ar"]
    return {
        "summary_en": str(parsed.get("summary_en"))[:3000],
        "summary_ar": str(parsed.get("summary_ar") or "")[:3000] or fallback_ar,
        "highlights": [str(h)[:300] for h in (parsed.get("highlights") or [])[:10]],
        "risk_outlook_en": str(parsed.get("risk_outlook_en") or "")[:1500] or None,
        "risk_outlook_ar": str(parsed.get("risk_outlook_ar") or "")[:1500] or None,
        "generated_by": "llm",
    }


def _fallback(stats: dict[str, Any]) -> dict[str, Any]:
    """Deterministic report used when the model is disabled or unreachable.
    Built entirely from the same aggregate the LLM would have narrated, so
    the numbers are always identical - only the prose is missing."""
    inc = stats["incidents"]
    fleet = stats["fleet"]
    lines_en = [
        f"Over the last {stats['window_hours']} hours, {inc['opened']} incident(s) opened and "
        f"{inc['resolved']} resolved across {fleet['node_count']} monitored node(s)."
    ]
    if inc["by_severity"]:
        parts = ", ".join(f"{v} {k}" for k, v in inc["by_severity"].items())
        lines_en.append(f"By severity: {parts}.")
    if stats["top_rules"]:
        top = stats["top_rules"][0]
        lines_en.append(f"Most frequent finding: {top['rule']} ({top['count']} occurrences).")

    lines_ar = [
        f"خلال آخر {stats['window_hours']} ساعة، تم فتح {inc['opened']} حادثة وحل {inc['resolved']} منها "
        f"عبر {fleet['node_count']} عقدة مراقَبة."
    ]

    highlights = [
        f"{entity['entity']} appeared in {entity['incident_count']} incident(s)."
        for entity in stats["top_affected_entities"][:5]
    ]

    if stats["outstanding_forecasts"]:
        risk_en = (
            f"{len(stats['outstanding_forecasts'])} forecasted issue(s) remain open, including "
            f"'{stats['outstanding_forecasts'][0]['title']}'."
        )
        risk_ar = f"لا تزال {len(stats['outstanding_forecasts'])} مشكلة متوقعة مفتوحة."
    else:
        risk_en = "No forecasted breaches are currently outstanding."
        risk_ar = "لا توجد مشكلات متوقعة معلقة حالياً."

    return {
        "summary_en": " ".join(lines_en),
        "summary_ar": " ".join(lines_ar),
        "highlights": highlights,
        "risk_outlook_en": risk_en,
        "risk_outlook_ar": risk_ar,
        "generated_by": "fallback",
    }
