"""
Read-only conversational assistant ("Ask FarmSight").

Same hard boundary as narrative.py: this never decides anything and never
triggers anything. It retrieves facts the platform already established
(topology, open incidents, findings, blast radius, past incident resolutions)
and asks the model to answer a question grounded in exactly that data. If the
data needed to answer isn't in the retrieved context, the prompt requires the
model to say so rather than guess.

This is deliberately not a general chatbot: every context bundle is built from
this platform's own stores (Postgres, InfluxDB), and the system prompt
forbids answering from outside knowledge or proposing actions. Detection stays
exactly where docs/ARCHITECTURE.md puts it - in app/analysis/* - this module
only ever explains what has already been established.
"""
from __future__ import annotations

import json
from typing import Any
from uuid import UUID

import structlog
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.analysis import memory, topology
from app.db.models import Cluster, Finding, Incident, IncidentStatus, Node
from app.llm.client import llm_client, parse_json_response

log = structlog.get_logger(__name__)

SYSTEM_PROMPT = """You are the assistant built into this product, the conversational interface to an IIS monitoring \
platform used by infrastructure administrators in a secure, air-gapped environment.

You are STRICTLY read-only and advisory:
- You never decide whether something is wrong - that is already decided by deterministic
  rules and statistics before you ever see it.
- You never trigger, schedule or promise to perform any action (no restarting pools, no
  changing configuration, no sending notifications). If asked to do something, explain that
  you can only explain and advise, and name the page in the app where a human can do it.
- You answer ONLY from the JSON context you are given below. Do not use outside knowledge
  about IIS, this organisation, or anything not present in the context.
- If the context does not contain enough information to answer, say exactly what you would
  need to check (which node, which metric, which time window) rather than guessing.
- Never invent hostnames, metrics, incident titles or numbers that are not in the context.
- Keep answers concise and specific - you are talking to administrators, not executives.

Return ONLY valid JSON, no markdown fences and no preamble, in exactly this shape:
{
  "answer_en": "Direct answer in English, grounded strictly in the context given.",
  "answer_ar": "The same answer in formal Modern Standard Arabic.",
  "grounded_in": [{"type": "incident|node|cluster|report", "name": "identifier used in the context"}],
  "caveats": ["Anything the context doesn't cover that would change the answer, if applicable."]
}"""


class AssistantService:
    def __init__(self) -> None:
        self._llm = llm_client

    async def ask(
        self,
        session: AsyncSession,
        question: str,
        history: list[dict[str, str]] | None = None,
        *,
        incident_id: UUID | None = None,
        node_id: UUID | None = None,
        cluster_id: UUID | None = None,
    ) -> dict[str, Any]:
        context = await self._gather_context(session, question, incident_id, node_id, cluster_id)

        if not self._llm.cfg.enabled:
            return _fallback(context)

        payload = {
            "question": question,
            "recent_conversation": (history or [])[-6:],
            "context": context,
        }
        try:
            text = await self._llm.complete(SYSTEM_PROMPT, json.dumps(payload, ensure_ascii=False, default=str))
            parsed = parse_json_response(text)
            if parsed is None:
                log.warning("assistant_unparseable")
                return _fallback(context)
            return _validate(parsed, context)
        except Exception as exc:  # noqa: BLE001 - the assistant must never 500 the request
            log.warning("assistant_failed", error=str(exc))
            return _fallback(context)

    # ------------------------------------------------------------------ #
    async def _gather_context(
        self,
        session: AsyncSession,
        question: str,
        incident_id: UUID | None,
        node_id: UUID | None,
        cluster_id: UUID | None,
    ) -> dict[str, Any]:
        context: dict[str, Any] = {}

        # --- fleet snapshot: cheap, always useful for "what's going on" ---- #
        nodes = (await session.execute(select(Node))).scalars().all()
        clusters = (await session.execute(select(Cluster))).scalars().all()
        by_state: dict[str, int] = {}
        for n in nodes:
            by_state[n.state.value] = by_state.get(n.state.value, 0) + 1
        context["fleet"] = {
            "cluster_count": len(clusters),
            "node_count": len(nodes),
            "nodes_by_state": by_state,
            "clusters": [{"slug": c.slug, "name": c.name} for c in clusters[:30]],
        }

        # --- explicit scope: an incident, node or cluster the UI pinned ---- #
        scoped_hosts: set[str] = set()
        incident_row: Incident | None = None
        if incident_id:
            inc = await session.get(Incident, incident_id)
            incident_row = inc
            if inc is not None:
                findings = (await session.execute(
                    select(Finding).where(Finding.incident_id == inc.id)
                )).scalars().all()
                context["scoped_incident"] = {
                    "title": inc.title_en,
                    "severity": inc.severity.value,
                    "status": inc.status.value,
                    "narrative": inc.narrative_en,
                    "recommendations": inc.recommendations,
                    "affected_entities": inc.affected_entities,
                    "resolution_notes": inc.resolution_notes,
                    "findings": [
                        {"rule": f.rule_id, "title": f.title_en, "severity": f.severity.value,
                         "entity": f.entity_name, "value": f.metric_value, "threshold": f.threshold_value,
                         "evidence": f.evidence}
                        for f in findings[:15]
                    ],
                }
                for e in inc.affected_entities or []:
                    if isinstance(e, dict) and e.get("type") == "node":
                        scoped_hosts.add(str(e.get("name")))

        node_row = await session.get(Node, node_id) if node_id else None
        if node_row is not None:
            scoped_hosts.add(node_row.hostname)

        cluster_row = await session.get(Cluster, cluster_id) if cluster_id else None

        # --- mention detection: match hostnames/cluster slugs typed in free
        # text, so "why is web-03 slow" works without the UI pre-scoping ---- #
        lowered = question.lower()
        for n in nodes:
            if n.hostname.lower() in lowered:
                scoped_hosts.add(n.hostname)
        for c in clusters:
            if c.slug.lower() in lowered or (c.name and c.name.lower() in lowered):
                cluster_row = cluster_row or c

        if scoped_hosts:
            context["scoped_nodes"] = []
            for host in list(scoped_hosts)[:5]:
                node = next((n for n in nodes if n.hostname == host), None)
                if node is None:
                    continue
                blast = await topology.blast_radius(session, host)
                context["scoped_nodes"].append({
                    "hostname": node.hostname,
                    "state": node.state.value,
                    "collection_mode": node.collection_mode.value,
                    "os_version": node.os_version,
                    "iis_version": node.iis_version,
                    "last_seen": node.last_seen.isoformat() if node.last_seen else None,
                    "last_error": node.last_error,
                    "blast_radius": blast[:20],
                })

        if cluster_row is not None:
            cluster_nodes = [n for n in nodes if n.cluster_id == cluster_row.id]
            context["scoped_cluster"] = {
                "slug": cluster_row.slug,
                "name": cluster_row.name,
                "node_count": len(cluster_nodes),
                "healthy_nodes": sum(1 for n in cluster_nodes if n.state.value == "healthy"),
                "nodes": [n.hostname for n in cluster_nodes[:30]],
            }

        # --- open incidents: always included and capped, so "what's wrong
        # right now" works with no scoping at all -------------------------- #
        open_rows = (await session.execute(
            select(Incident)
            .where(Incident.status.in_([IncidentStatus.open, IncidentStatus.acknowledged]))
            .order_by(Incident.opened_at.desc()).limit(15)
        )).scalars().all()
        context["open_incidents"] = [
            {"title": i.title_en, "severity": i.severity.value, "status": i.status.value,
             "affected_entities": i.affected_entities, "opened_at": i.opened_at.isoformat(),
             "predicted_breach_at": i.predicted_breach_at.isoformat() if i.predicted_breach_at else None}
            for i in open_rows
        ]

        # --- resolved incidents on whatever is in scope, so the assistant can
        # say how something like this was fixed before --------------------- #
        #
        # This used to embed the question and search a vector store, which
        # retrieved on how a sentence READ. Scoped history is both more
        # relevant and explainable: if the reader is asking about a node or an
        # incident, what was done about that node or that kind of incident is
        # the useful memory, and a question with no scope has nothing to
        # usefully resemble.
        if incident_row is not None:
            past = await memory.similar(session, incident_row, limit=4)
            if past:
                context["related_past_incidents"] = [m.as_dict() for m in past]
        elif scoped_hosts:
            resolved = (await session.execute(
                select(Incident)
                .where(Incident.status == IncidentStatus.resolved,
                       Incident.resolution_notes.isnot(None))
                .order_by(Incident.resolved_at.desc()).limit(40)
            )).scalars().all()
            relevant = [
                {"title": i.title_en, "severity": i.severity.value,
                 "resolution_notes": i.resolution_notes,
                 "resolved_at": i.resolved_at.isoformat() if i.resolved_at else None}
                for i in resolved
                if any(str(e.get("name")) in scoped_hosts
                       for e in (i.affected_entities or []) if isinstance(e, dict))
            ][:4]
            if relevant:
                context["related_past_incidents"] = relevant

        return context


def _validate(parsed: dict[str, Any], context: dict[str, Any]) -> dict[str, Any]:
    grounded = []
    for g in (parsed.get("grounded_in") or [])[:10]:
        if isinstance(g, dict) and g.get("name"):
            grounded.append({"type": str(g.get("type") or "unknown")[:32], "name": str(g.get("name"))[:200]})
    caveats = [str(c)[:400] for c in (parsed.get("caveats") or [])[:5] if c]

    answer_en = str(parsed.get("answer_en") or "").strip()
    if not answer_en:
        return _fallback(context)

    return {
        "answer_en": answer_en[:4000],
        "answer_ar": str(parsed.get("answer_ar") or "")[:4000] or None,
        "grounded_in": grounded,
        "caveats": caveats,
        "generated_by": "llm",
    }


def _fallback(context: dict[str, Any]) -> dict[str, Any]:
    """Deterministic answer used when the model is disabled, unreachable, or
    returns something unusable. Summarises exactly what was retrieved rather
    than guessing at an answer - the same silent-but-correct principle the
    narrative layer uses."""
    fleet = context.get("fleet", {})
    open_incidents = context.get("open_incidents", [])
    lines_en = [
        f"The assistant's language model is unavailable right now, so here is the raw data "
        f"it would have used: {fleet.get('node_count', 0)} nodes across {fleet.get('cluster_count', 0)} "
        f"clusters, {len(open_incidents)} open or acknowledged incident(s)."
    ]
    if open_incidents:
        lines_en.append("Most recent: " + "; ".join(i["title"] for i in open_incidents[:3]) + ".")
    if context.get("scoped_incident"):
        lines_en.append(f"Scoped incident: {context['scoped_incident']['title']}.")
    if context.get("scoped_nodes"):
        names = ", ".join(n["hostname"] for n in context["scoped_nodes"])
        lines_en.append(f"Scoped node(s): {names}.")

    return {
        "answer_en": " ".join(lines_en),
        "answer_ar": "مساعد الذكاء الاصطناعي غير متاح حالياً. راجع صفحات الحوادث والعقد للاطلاع على البيانات الأولية.",
        "grounded_in": [],
        "caveats": ["Generated without the language model; review the Incidents and Nodes pages directly."],
        "generated_by": "fallback",
    }


assistant_service = AssistantService()
