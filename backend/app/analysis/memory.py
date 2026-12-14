"""Incident memory, from Postgres.

"Has this happened before, and what fixed it?" used to be answered by embedding
the incident title into a vector and searching Qdrant. That was dropped, and
what replaced it is arguably a better fit for the question.

An embedding measures whether two sentences read alike. What an administrator
means by "the same problem again" is much more specific: the same rules firing,
on the same kind of thing, usually on the same host. Those are recorded fields,
so they can be matched exactly instead of approximately - and the score can be
explained, which a cosine distance cannot. It also removes a dependency that
could fail silently: with no embedding model reachable, the old path returned
nothing and looked like "no similar incidents" rather than "not working".

Scoring is Jaccard overlap of rule ids, which is the strongest signal, plus
small bonuses for hitting the same entity and the same host. Resolved incidents
carrying notes are preferred, because an incident that was solved is worth more
to the reader than one that merely happened.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models import Finding, Incident, IncidentStatus

# How far back to look. Two years of operational history is plenty; beyond it
# the estate has usually changed enough that the resolution no longer applies.
LOOKBACK_DAYS = 730

# A match below this is noise - one rule in common out of six says nothing.
MIN_SCORE = 0.2

RESOLVED_BONUS = 0.10       # it was actually fixed, so the notes are worth reading
SAME_ENTITY_BONUS = 0.15    # the same pool or site, not just the same rule
SAME_HOST_BONUS = 0.05      # the same server: often the same underlying cause


@dataclass
class Match:
    score: float
    correlation_key: str
    title: str
    severity: str
    rules: list[str]
    opened_at: str | None
    resolution_notes: str | None
    outcome: str | None

    def as_dict(self) -> dict[str, Any]:
        return {"score": round(self.score, 3), "correlation_key": self.correlation_key,
                "title": self.title, "severity": self.severity, "rules": self.rules,
                "opened_at": self.opened_at, "resolution_notes": self.resolution_notes,
                "outcome": self.outcome}


def _entities(incident: Incident, kind: str) -> set[str]:
    return {str(e.get("name")) for e in (incident.affected_entities or [])
            if isinstance(e, dict) and e.get("type") == kind and e.get("name")}


def score(subject_rules: set[str], subject_hosts: set[str], subject_entities: set[str],
          other: Incident, other_rules: set[str]) -> float:
    """How alike are these two incidents, from 0 to a little over 1."""
    if not subject_rules or not other_rules:
        return 0.0
    overlap = len(subject_rules & other_rules) / len(subject_rules | other_rules)
    if overlap == 0:
        return 0.0

    total = overlap
    if subject_entities & _entities(other, "pool") or subject_entities & _entities(other, "site"):
        total += SAME_ENTITY_BONUS
    if subject_hosts & _entities(other, "node"):
        total += SAME_HOST_BONUS
    if other.status == IncidentStatus.resolved and other.resolution_notes:
        total += RESOLVED_BONUS
    return total


async def similar(session: AsyncSession, incident: Incident, limit: int = 5) -> list[Match]:
    """Past incidents that resemble this one, best first."""
    # select(Finding.rule_id) already yields strings, not Finding rows.
    subject_rules = set((await session.execute(
        select(Finding.rule_id).where(Finding.incident_id == incident.id)
    )).scalars().all())
    if not subject_rules:
        return []

    subject_hosts = _entities(incident, "node")
    subject_entities = _entities(incident, "pool") | _entities(incident, "site")

    since = datetime.now(timezone.utc) - timedelta(days=LOOKBACK_DAYS)
    candidates = (await session.execute(
        select(Incident)
        .where(Incident.id != incident.id, Incident.opened_at >= since)
        .order_by(Incident.opened_at.desc())
        .limit(500)
    )).scalars().all()
    rules_by_incident = await _rules_for(session, [c.id for c in candidates])

    matches: list[Match] = []
    for other in candidates:
        # The same correlation key is the same recurring incident, not a
        # similar one - showing it back to the reader is a mirror, not memory.
        if other.correlation_key == incident.correlation_key:
            continue
        other_rules = rules_by_incident.get(other.id, set())
        value = score(subject_rules, subject_hosts, subject_entities, other, other_rules)
        if value < MIN_SCORE:
            continue
        matches.append(Match(
            score=value, correlation_key=other.correlation_key, title=other.title_en,
            severity=other.severity.value, rules=sorted(other_rules),
            opened_at=other.opened_at.isoformat() if other.opened_at else None,
            resolution_notes=other.resolution_notes,
            outcome="resolved" if other.status == IncidentStatus.resolved else other.status.value,
        ))

    matches.sort(key=lambda m: m.score, reverse=True)
    return matches[:limit]


async def similar_by_key(session: AsyncSession, correlation_key: str,
                         rule_ids: list[str], hostname: str | None,
                         limit: int = 3) -> list[Match]:
    """The same search, for an incident that has not been written yet.

    The collector needs this while an incident is still being assembled, so
    there is no row to look up findings from.
    """
    since = datetime.now(timezone.utc) - timedelta(days=LOOKBACK_DAYS)
    candidates = (await session.execute(
        select(Incident)
        .where(Incident.opened_at >= since)
        .order_by(Incident.opened_at.desc())
        .limit(500)
    )).scalars().all()
    rules_by_incident = await _rules_for(session, [c.id for c in candidates])

    subject_rules = set(rule_ids)
    subject_hosts = {hostname} if hostname else set()

    matches: list[Match] = []
    for other in candidates:
        if other.correlation_key == correlation_key:
            continue
        other_rules = rules_by_incident.get(other.id, set())
        value = score(subject_rules, subject_hosts, set(), other, other_rules)
        if value < MIN_SCORE:
            continue
        matches.append(Match(
            score=value, correlation_key=other.correlation_key, title=other.title_en,
            severity=other.severity.value, rules=sorted(other_rules),
            opened_at=other.opened_at.isoformat() if other.opened_at else None,
            resolution_notes=other.resolution_notes,
            outcome="resolved" if other.status == IncidentStatus.resolved else other.status.value,
        ))
    matches.sort(key=lambda m: m.score, reverse=True)
    return matches[:limit]


async def _rules_for(session: AsyncSession, incident_ids: list[UUID]) -> dict[UUID, set[str]]:
    """Rule ids per incident, in one query.

    Incident has no ORM relationship to Finding - they are joined by foreign
    key only - so this fetches the pairs directly rather than adding a
    relationship purely to enable an eager load, which would also drag cascade
    semantics into a model that does not want them.
    """
    if not incident_ids:
        return {}
    rows = (await session.execute(
        select(Finding.incident_id, Finding.rule_id)
        .where(Finding.incident_id.in_(incident_ids))
    )).all()
    out: dict[UUID, set[str]] = {}
    for incident_id, rule_id in rows:
        out.setdefault(incident_id, set()).add(rule_id)
    return out
