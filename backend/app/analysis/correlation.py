"""
Tier 3: correlation.

Turns a burst of findings into one incident. Without this, a single sick node
produces thirty alerts - CPU, memory, queue depth, slow requests, pool crash -
and the operator has to work out that they are all one thing. That triage is
exactly the toil this product exists to remove.

Correlation keys are stable and shared-format, so a future link into
a sibling SQL Server monitor resolves without a schema change.
"""
from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timezone

from app.analysis.rules import RawFinding

SEVERITY_RANK = {"info": 0, "warning": 1, "critical": 2}

# Findings that are usually consequences of another finding. When the cause is
# present in the same window, the effect is folded in rather than raised alone.
CAUSAL_EDGES: dict[str, set[str]] = {
    "clr.gc_pressure":        {"host.cpu", "worker.memory"},
    "clr.thread_starvation":  {"aspnet.queue", "http.queue_depth", "request.slow_concentration"},
    "worker.memory":          {"clr.gc_pressure"},
    "http.queue_depth":       {"http.rejected", "httperr.queuefull"},
    "was.event_5009":         {"httperr.connection_abandoned_by_apppool", "http.rejected"},
    "was.event_5002":         {"was.event_5009", "site.not_started", "pool.not_started"},
    "host.disk_space":        {"was.event_5009"},
    "host.cpu":               {"request.slow_concentration", "aspnet.queue"},
}


@dataclass
class CorrelatedIncident:
    correlation_key: str
    severity: str
    title_en: str
    title_ar: str
    findings: list[RawFinding] = field(default_factory=list)
    affected_entities: list[dict] = field(default_factory=list)
    predicted_breach_at: datetime | None = None
    confidence: float | None = None
    root_finding: RawFinding | None = None


def correlate(cluster: str, per_node: dict[str, list[RawFinding]]) -> list[CorrelatedIncident]:
    incidents: list[CorrelatedIncident] = []

    # --- cluster-wide first: the same rule firing on every node is one story - #
    rule_hosts: dict[str, set[str]] = defaultdict(set)
    for host, findings in per_node.items():
        for f in findings:
            rule_hosts[f.rule_id].add(host)

    node_count = len(per_node)
    clusterwide_rules = {
        rid for rid, hosts in rule_hosts.items()
        if node_count >= 2 and len(hosts) >= max(2, int(node_count * 0.6))
    }

    for rid in clusterwide_rules:
        members = [f for host in per_node for f in per_node[host] if f.rule_id == rid]
        if not members:
            continue
        worst = max(members, key=lambda f: SEVERITY_RANK.get(f.severity, 0))
        hosts = sorted(rule_hosts[rid])
        incidents.append(
            CorrelatedIncident(
                correlation_key=f"iis:{cluster}:*:{rid}",
                severity=worst.severity,
                title_en=f"{worst.title_en.split(' on ')[0]} across {len(hosts)} nodes",
                title_ar=f"{worst.title_ar} على {len(hosts)} عقدة",
                findings=members,
                root_finding=worst,
                affected_entities=[{"type": "node", "name": h} for h in hosts],
                confidence=worst.confidence,
            )
        )

    # --- per-node: group, then collapse effects into their cause ------------- #
    for host, findings in per_node.items():
        local = [f for f in findings if f.rule_id not in clusterwide_rules]
        if not local:
            continue

        present = {f.rule_id for f in local}
        effects: set[str] = set()
        for cause, caused in CAUSAL_EDGES.items():
            if cause in present:
                effects |= (caused & present)

        # Peer-asymmetry findings are corroboration, not a separate problem.
        # If a node is already failing a rule, "and it also looks unlike its
        # peers" belongs inside that incident as supporting evidence - raising
        # it separately would recreate the alert storm correlation exists to
        # prevent. Asymmetry only stands alone when nothing else fired, which
        # is the genuinely interesting case: a node drifting before it breaches
        # any absolute threshold.
        asymmetry = [f for f in local if f.detector == "asymmetry"]
        substantive = [f for f in local if f.detector != "asymmetry"]
        if asymmetry and substantive:
            effects |= {f.rule_id for f in asymmetry}

        # A finding that is only ever an effect of something present is folded in.
        roots = [f for f in local if f.rule_id not in effects]
        if not roots:
            roots = local

        # Group roots by entity so a bad pool does not merge with a bad disk.
        by_entity: dict[tuple[str, str | None], list[RawFinding]] = defaultdict(list)
        for f in roots:
            by_entity[(f.entity_type, f.entity_name)].append(f)

        # --- one rule, many entities, one host: that is one story ----------- #
        #
        # Five application pools on the same server all idling out after twenty
        # minutes is one configuration decision, not five problems. Grouping
        # only by entity raised it five times, which is most of the incident
        # volume seen in production: hundreds opened and resolved a day, none of
        # them telling an administrator anything the first one had not.
        #
        # The key deliberately names the rule and the entity TYPE rather than
        # the members, so the incident survives a pool being added or removed
        # from the group. Keying on the membership would close the incident and
        # open a near-identical one every time the set changed - the exact
        # churn this is meant to end.
        grouped: dict[tuple[str, str], list[tuple[str | None, list[RawFinding]]]] = defaultdict(list)
        for (etype, ename), group in by_entity.items():
            if ename is None:
                continue     # host-level findings have nothing to group with
            primary = max(group, key=lambda f: SEVERITY_RANK.get(f.severity, 0))
            grouped[(etype, primary.rule_id)].append((ename, group))

        folded: set[tuple[str, str | None]] = set()
        for (etype, rule_id), members in grouped.items():
            if len(members) < 2:
                continue
            names = sorted(n for n, _ in members if n)
            all_findings = [f for _, group in members for f in group]
            primary = max(all_findings,
                          key=lambda f: (SEVERITY_RANK.get(f.severity, 0), f.confidence or 0))
            folded |= {(etype, n) for n, _ in members}

            incidents.append(
                CorrelatedIncident(
                    correlation_key=f"iis:{cluster}:{host}:{etype}s:{rule_id}",
                    severity=primary.severity,
                    title_en=_group_title_en(len(names), etype, primary.title_en, host),
                    title_ar=_group_title_ar(len(names), etype, primary.title_ar, host),
                    findings=_dedupe(all_findings),
                    root_finding=primary,
                    affected_entities=[
                        {"type": "node", "name": host},
                        *[{"type": etype, "name": n} for n in names],
                    ],
                    predicted_breach_at=primary.predicted_breach_at,
                    confidence=primary.confidence,
                )
            )

        for (etype, ename), group in by_entity.items():
            if (etype, ename) in folded:
                continue
            primary = max(group, key=lambda f: (SEVERITY_RANK.get(f.severity, 0), f.confidence or 0))
            attached = [f for f in local if f.entity_name == ename or f.rule_id in effects]
            entity_slug = ename or "host"

            incidents.append(
                CorrelatedIncident(
                    correlation_key=f"iis:{cluster}:{host}:{entity_slug}:{primary.rule_id}",
                    severity=primary.severity,
                    title_en=primary.title_en,
                    title_ar=primary.title_ar,
                    findings=_dedupe(group + attached),
                    root_finding=primary,
                    affected_entities=[
                        {"type": "node", "name": host},
                        *([{"type": etype, "name": ename}] if ename else []),
                    ],
                    predicted_breach_at=primary.predicted_breach_at,
                    confidence=primary.confidence,
                )
            )

    return incidents


def _dedupe(findings: list[RawFinding]) -> list[RawFinding]:
    seen: set[tuple] = set()
    out: list[RawFinding] = []
    for f in findings:
        key = (f.rule_id, f.entity_name, f.metric_value)
        if key in seen:
            continue
        seen.add(key)
        out.append(f)
    return out


# Plural nouns for the grouped titles. A closed map rather than appending "s",
# because "4 sites" and "4 application pools" are the words an administrator
# uses and "4 pools" / "4 sitess" are not.
_ENTITY_PLURAL_EN = {"pool": "application pools", "site": "websites",
                     "node": "nodes", "cluster": "clusters"}
_ENTITY_PLURAL_AR = {"pool": "مجمعات تطبيقات", "site": "مواقع",
                     "node": "عقد", "cluster": "مجموعات"}


def _group_title_en(count: int, etype: str, sample_title: str, host: str) -> str:
    """Turn one member's title into a statement about the group.

    The member title names its own entity - "Pool 'shaheensso' idles out after
    20 min" - which would be misleading as the headline for four of them. The
    shared part is whatever follows the entity name, so that is what is kept.
    """
    noun = _ENTITY_PLURAL_EN.get(etype, f"{etype}s")
    return f"{count} {noun} on {host}: {_shared_part(sample_title)}"


def _group_title_ar(count: int, etype: str, sample_title: str, host: str) -> str:
    noun = _ENTITY_PLURAL_AR.get(etype, etype)
    return f"{count} {noun} على {host}: {_shared_part(sample_title)}"


def _shared_part(title: str) -> str:
    """The part of a finding title that is not the entity's own name.

    Titles are written as "<Thing> '<name>' <what happened>", so dropping the
    quoted name leaves the shared predicate. Falls back to the whole title when
    it is not in that shape, which is safer than returning a fragment.
    """
    if "'" in title:
        closing = title.find("'", title.find("'") + 1)
        if closing != -1:
            remainder = title[closing + 1:].strip()
            if remainder:
                return remainder[0].lower() + remainder[1:] if len(remainder) > 1 else remainder
    return title
