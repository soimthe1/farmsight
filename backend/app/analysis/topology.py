"""The dependency map, from Postgres.

This used to be served by Neo4j, which the collector wrote the same shape into
on every inventory cycle. The graph was dropped because the shape it stored is
not actually a graph problem: four fixed layers - cluster, node, site, pool -
with no variable-depth traversal anywhere in the product. Every node and edge
below comes from tables that already existed to support the rest of the app,
so the graph database was storing a second copy of Postgres' own data and
charging a container to do it.

A graph store would start earning its keep the day dependencies become deep and
irregular - an application calling a service calling a database calling another
application - because that is when "what does this transitively affect" stops
being expressible as a join. The map now reaches one hop past the web tier, to
the databases and directories each pool actually holds connections to, and
that hop is still a join: a pool has dependencies, a dependency has a target.
If the estate ever asks what a SQL outage transitively costs three hops away,
that is the day to revisit this.
"""
from __future__ import annotations

from typing import Any
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models import AppDependency, AppPool, Cluster, Node, Site, WebApplication

# Nodes with no cluster still belong on the map - they are monitored, they just
# have no peers. They hang off this pseudo-cluster rather than being dropped.
UNASSIGNED = "unassigned"


async def build(session: AsyncSession, cluster_slug: str | None = None) -> dict[str, list[dict[str, Any]]]:
    """Flat nodes and edges, ready to draw.

    Flat rather than nested because it is a graph, not a tree: a pool is
    reached both from the node that hosts it and from every site that runs in
    it, and nesting would have to duplicate it.
    """
    clusters = {c.id: c for c in (await session.execute(select(Cluster))).scalars().all()}
    nodes = (await session.execute(select(Node).order_by(Node.hostname))).scalars().all()
    sites = (await session.execute(select(Site).order_by(Site.name))).scalars().all()
    pools = (await session.execute(select(AppPool).order_by(AppPool.name))).scalars().all()
    apps = (await session.execute(
        select(WebApplication).order_by(WebApplication.site_name, WebApplication.path)
    )).scalars().all()
    deps = (await session.execute(
        select(AppDependency).order_by(AppDependency.app_pool)
    )).scalars().all()

    sites_by_node: dict[UUID, list[Site]] = {}
    for s in sites:
        sites_by_node.setdefault(s.node_id, []).append(s)
    pools_by_node: dict[UUID, list[AppPool]] = {}
    for p in pools:
        pools_by_node.setdefault(p.node_id, []).append(p)
    apps_by_site: dict[tuple[UUID, str], list[WebApplication]] = {}
    for a in apps:
        apps_by_site.setdefault((a.node_id, a.site_name), []).append(a)
    deps_by_node: dict[UUID, list[AppDependency]] = {}
    for d in deps:
        deps_by_node.setdefault(d.node_id, []).append(d)

    out_nodes: dict[str, dict[str, Any]] = {}
    edges: list[dict[str, Any]] = []

    def add(node_id: str, kind: str, **attrs: Any) -> None:
        if node_id not in out_nodes:
            out_nodes[node_id] = {"id": node_id, "kind": kind, **attrs}

    for node in nodes:
        cluster = clusters.get(node.cluster_id) if node.cluster_id else None
        slug = cluster.slug if cluster else UNASSIGNED
        if cluster_slug and slug != cluster_slug:
            continue

        cluster_id = f"cluster:{slug}"
        add(cluster_id, "cluster",
            name=cluster.name if cluster else UNASSIGNED,
            state=None,
            detail=cluster.vip_hostname if cluster else None)

        host_id = f"node:{node.hostname}"
        add(host_id, "node", name=node.hostname, state=node.state.value,
            detail=node.iis_version)
        edges.append({"from": cluster_id, "to": host_id, "kind": "BALANCES"})

        # Pools are keyed by host as well as name: every member of a farm runs
        # identically named pools, and a shared key would collapse them into
        # one box that four different servers pointed at.
        for pool in pools_by_node.get(node.id, []):
            pool_id = f"pool:{node.hostname}:{pool.name}"
            add(pool_id, "pool", name=pool.name, state=pool.state,
                detail=pool.runtime_version)
            edges.append({"from": host_id, "to": pool_id, "kind": "HOSTS"})

        for site in sites_by_node.get(node.id, []):
            site_id = f"site:{node.hostname}:{site.name}"
            bindings = [str(b.get("binding_information")) for b in (site.bindings or [])
                        if isinstance(b, dict) and b.get("binding_information")]
            add(site_id, "site", name=site.name, state=site.state,
                detail=", ".join(bindings[:3]) or None)
            edges.append({"from": host_id, "to": site_id, "kind": "SERVES"})

            # Applications sit between the site and the pool, which is where
            # they belong: a site can hold several applications running in
            # several different pools, and drawing the site straight at one
            # pool hides exactly the case somebody is trying to see.
            site_apps = apps_by_site.get((node.id, site.name), [])
            for app in site_apps:
                app_id = f"app:{node.hostname}:{site.name}{app.path}"
                slowness = app.slowness or {}
                primary = slowness.get("primary_cause") or {}
                add(app_id, "application",
                    name=(app.path if app.path != "/" else site.name),
                    state=None,
                    detail=app.app_pool,
                    latency_ms=slowness.get("latency_ms"),
                    cause=primary.get("code"),
                    cause_title=primary.get("title_en"))
                edges.append({"from": site_id, "to": app_id, "kind": "CONTAINS"})
                if app.app_pool:
                    pool_id = f"pool:{node.hostname}:{app.app_pool}"
                    if pool_id in out_nodes:
                        edges.append({"from": app_id, "to": pool_id, "kind": "RUNS_IN"})

            # Fallback for a node whose applications have not been discovered
            # yet - the first inventory tick after an upgrade, or a host where
            # neither the IIS provider nor appcmd could be read. Better a
            # coarse edge than a site floating unattached.
            if not site_apps and site.app_pool:
                target = f"pool:{node.hostname}:{site.app_pool}"
                if target in out_nodes:
                    edges.append({"from": site_id, "to": target, "kind": "RUNS_IN"})

        # The hop past the web tier. Backends are keyed by target and port
        # WITHOUT the host, deliberately: four farm members talking to the same
        # SQL listener is one database, and drawing it four times would hide
        # the single point of failure that is the whole reason to look.
        for dep in deps_by_node.get(node.id, []):
            if dep.loopback:
                continue
            pool_id = f"pool:{node.hostname}:{dep.app_pool}"
            if pool_id not in out_nodes:
                continue
            label = dep.target or dep.address
            backend_id = f"backend:{label}:{dep.port}"
            add(backend_id, "backend", name=label, state=None,
                detail=f"{dep.kind} :{dep.port}", kind_detail=dep.kind)
            edges.append({
                "from": pool_id, "to": backend_id, "kind": "DEPENDS_ON",
                "label": dep.database or dep.kind,
                "connections": dep.connections,
                "declared": dep.declared,
            })

    return {"nodes": list(out_nodes.values()), "edges": edges}


async def blast_radius(session: AsyncSession, hostname: str) -> list[dict[str, Any]]:
    """What a given node carries: its sites, its pools, and its cluster.

    Same answer the graph gave, in the same shape, so nothing downstream
    changed when the graph went away.
    """
    node = (await session.execute(
        select(Node).where(Node.hostname == hostname)
    )).scalar_one_or_none()
    if node is None:
        return []

    out: list[dict[str, Any]] = []
    if node.cluster_id:
        cluster = await session.get(Cluster, node.cluster_id)
        if cluster:
            out.append({"relation": "BALANCED_BY", "kind": "Cluster",
                        "name": cluster.slug, "state": None})

    for pool in (await session.execute(
        select(AppPool).where(AppPool.node_id == node.id).order_by(AppPool.name)
    )).scalars().all():
        out.append({"relation": "HOSTS", "kind": "AppPool",
                    "name": pool.name, "state": pool.state})

    for site in (await session.execute(
        select(Site).where(Site.node_id == node.id).order_by(Site.name)
    )).scalars().all():
        out.append({"relation": "SERVES", "kind": "Site",
                    "name": site.name, "state": site.state})

    return out
