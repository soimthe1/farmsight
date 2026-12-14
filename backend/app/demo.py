"""Demo mode: the full UI on a fictional web farm, with no IIS servers, no Active
Directory and no outside services. Started by `docker compose -f
docker-compose.quickstart.yaml up` (entrypoint `demo`).

Everything here is invented (example.com names, made-up figures). Sign in as
demo / demo. The collector does not run, so nothing is ever contacted; the data
is seeded once, with timestamps relative to the moment it is seeded.

Refuses to start when APP_ENV=prod: a demo login must never reach a real estate.
"""
from __future__ import annotations

import asyncio
import math
import os
import re
import random
import uuid
from datetime import datetime, timedelta, timezone

from app.core.config import APP_ENV, settings

if APP_ENV == "prod":
    raise SystemExit("Demo mode refuses to run with APP_ENV=prod.")

settings.app.demo = True
settings.postgres.host = os.environ.get("DEMO_PG_HOST", "demo-db")
settings.postgres.port = int(os.environ.get("DEMO_PG_PORT", "5432"))
settings.postgres.database = os.environ.get("DEMO_PG_DB", "farmsight")
settings.postgres.user = os.environ.get("DEMO_PG_USER", "demo")
settings.postgres.password = os.environ.get("DEMO_PG_PASSWORD", "demo")
settings.security.admin_user = "demo"
settings.security.jwt_secret = os.environ.get("DEMO_JWT_SECRET") or os.urandom(32).hex()
# Influx stays 'enabled' so the metric views query it; FakeInflux below answers in-process.
for section in (settings.llm, settings.grafana, settings.synthetic, settings.remediation):
    section.enabled = False
settings.notifications.webhook_enabled = settings.notifications.smtp_enabled = False

from sqlalchemy import select  # noqa: E402

from app.analysis import exceptions  # noqa: E402
from app.db.models import (  # noqa: E402
    AppPool, Certificate, Cluster, Finding, Incident, IncidentStatus, Node, NodeState, NodeStateEvent,
    Severity, Site, SloTarget, SyntheticCheck, SyntheticResult, WebApplication,
)
from app.db.session import SessionLocal, engine, init_db  # noqa: E402

DEMO_PASSWORD = "demo"

# --------------------------------------------------------------------------- #
# Metrics without InfluxDB: answers the app's Influx SQL with invented series,
# so the peer comparison, health rings and sparklines have something to show.
# WEB03 is the deliberate outlier (hot CPU, deep queue, growing memory).
CLUSTER_HOSTS = {"shop": ["web01.example.com", "web02.example.com", "web03.example.com"],
                 "intranet": ["int01.example.com"]}
BASE = {  # field -> per-host level, in the order web01, web02, web03, int01
    "processor_time": (34, 31, 78, 12), "currentqueuesize": (2, 3, 41, 0),
    "private_bytes": (820, 790, 1650, 300), "time_in_gc": (3, 4, 19, 1),
    "requests_sec": (140, 150, 60, 20), "total_memory_mb": (16384, 16384, 16384, 8192),
    "free_memory_mb": (7000, 7400, 1900, 4100), "percent_free": (48, 52, 11, 63),
}
ALL_HOSTS = [h for hs in CLUSTER_HOSTS.values() for h in hs]


class FakeInflux:
    _sel = re.compile(r"SELECT\s+(.*?)\s+FROM", re.I | re.S)

    async def write(self, lines) -> bool:
        return True

    async def health(self) -> dict:
        return {"enabled": True, "reachable": True, "status": 200, "demo": True}

    async def aclose(self) -> None:
        return None

    def _value(self, field: str, host: str, t: float = 0.0) -> float:
        base = BASE.get(field, (10, 10, 10, 10))[ALL_HOSTS.index(host)]
        wave = 1 if field == "total_memory_mb" else 1 + 0.06 * math.sin(t * 6.3 + ALL_HOSTS.index(host))
        trend = 1 + (0.3 * t if host.startswith("web03") and field == "private_bytes" else 0)  # a leak
        return round(base * wave * trend, 2)

    async def query(self, sql: str) -> list[dict]:
        from datetime import datetime, timedelta, timezone
        host = re.search(r"host\s*=\s*'([^']+)'", sql)
        cluster = re.search(r"cluster\s*=\s*'([^']+)'", sql)
        hosts = [host.group(1)] if host else CLUSTER_HOSTS.get(cluster.group(1), []) if cluster else ALL_HOSTS
        hosts = [h for h in hosts if h in ALL_HOSTS]
        cols = []
        for item in self._sel.search(sql).group(1).split(","):
            m = re.search(r'"?(\w+)"?\)?\s+AS\s+(\w+)', item, re.I)
            src, out = (m.group(1), m.group(2)) if m else (item.strip().strip('"'),) * 2
            cols.append((src, out))
        series = bool(re.search(r"ORDER\s+BY\s+time", sql, re.I))
        minutes = int((re.search(r"interval '(\d+) (minute|hour)", sql) or [0, "60", "minute"])[1])
        if "hour" in sql and "interval" in sql and series:
            minutes *= 60
        now = datetime.now(timezone.utc)
        rows = []
        for h in hosts:
            for i in range(60 if series else 1):
                t = i / 59 if series else 1.0
                row = {}
                for src, out in cols:
                    row[out] = (h if src == "host" else "C:" if src == "drive"
                                else (now - timedelta(minutes=minutes * (1 - t))).isoformat() if src == "time"
                                else self._value(src, h, t))
                rows.append(row)
        return rows


def demo_authenticate(username: str, password: str) -> dict | None:
    """Stands in for Active Directory: one account, demo / demo, administrator."""
    if (username or "").strip().lower() != "demo" or password != DEMO_PASSWORD:
        return None
    return {"username": "demo", "role": "admin", "display_name": "Demo Admin", "source": "demo"}


SEC_GOOD = {"os_build": 20348, "protocols": {"SSL 3.0": {"enabled": 0}, "TLS 1.0": {"enabled": 0}, "TLS 1.1": {"enabled": 0}},
            "cipher_suites": ["TLS_AES_256_GCM_SHA384", "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"],
            "dotnet_strong_crypto": 1, "netfx_release": 533320, "dotnet_runtimes": ["8.0.11"]}
SEC_WEAK = {"os_build": 17763, "protocols": {"SSL 3.0": {"enabled": 1}, "TLS 1.0": {"enabled": 1}},
            "cipher_suites": ["TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", "TLS_RSA_WITH_3DES_EDE_CBC_SHA"],
            "netfx_release": 461814, "dotnet_runtimes": ["6.0.25"]}

EVENT_1309 = r"""Event code: 3005
Event message: An unhandled exception has occurred.
Application information:
    Application domain: /LM/W3SVC/2/ROOT/{app}-1-133781234567890123
    Application Virtual Path: /{app}
    Application Path: D:\Sites\Shop\{app}\
    Machine name: {host}
Process information:
    Process name: w3wp.exe
    Account name: IIS APPPOOL\{app}Pool
Exception information:
    Exception type: {etype}
    Exception message: {msg}
   at {frame}
   at Shop.{app}.Pages.Index.Page_Load(Object sender, EventArgs e)
Request information:
    Request URL: https://shop.example.com/{app}/{page}
    Request path: /{app}/{page}
"""


def _event(host, app, etype, msg, frame, page, t):
    text = EVENT_1309.format(host=host, app=app, etype=etype, msg=msg, frame=frame, page=page)
    return {"id": 1309, "provider": "ASP.NET 4.0.30319.0", "message": text, "time": t.isoformat(), "level": "Warning"}


def _rec(en, ar, why_en, why_ar, prio, disruptive=False):
    return {"action_en": en, "action_ar": ar, "rationale_en": why_en, "rationale_ar": why_ar,
            "disruptive": disruptive, "priority": prio}


async def seed() -> None:
    await init_db()
    now = datetime.now(timezone.utc)
    rnd = random.Random(7)
    async with SessionLocal() as s:
        if (await s.execute(select(Cluster).where(Cluster.slug == "shop"))).scalar_one_or_none():
            return  # already seeded
        shop = Cluster(slug="shop", name="Shop web farm", name_ar="مزرعة المتجر", vip_url="https://shop.example.com/")
        intra = Cluster(slug="intranet", name="Intranet", name_ar="الشبكة الداخلية", vip_url="https://intranet.example.com/")
        s.add_all([shop, intra]); await s.flush()

        nodes = {}
        for host, cl, state, os_v, sec in [
            ("WEB01", shop, NodeState.healthy, "Microsoft Windows Server 2022 Datacenter", SEC_GOOD),
            ("WEB02", shop, NodeState.healthy, "Microsoft Windows Server 2022 Datacenter", SEC_GOOD),
            ("WEB03", shop, NodeState.degraded, "Microsoft Windows Server 2019 Datacenter", SEC_WEAK),
            ("INT01", intra, NodeState.healthy, "Microsoft Windows Server 2019 Standard", SEC_WEAK),
        ]:
            n = Node(hostname=f"{host.lower()}.example.com", display_name=host, cluster_id=cl.id, state=state,
                     last_seen=now - timedelta(seconds=rnd.randint(5, 40)), os_version=os_v, iis_version="10.0",
                     security_facts=sec)
            s.add(n); await s.flush(); nodes[host] = n
            # 30 days of state history: healthy, with a few short outages
            s.add(NodeStateEvent(node_id=n.id, state=NodeState.healthy, occurred_at=now - timedelta(days=30)))
            for _ in range(rnd.randint(0, 3)):
                at = now - timedelta(hours=rnd.randint(2, 700))
                s.add(NodeStateEvent(node_id=n.id, state=NodeState.unreachable, occurred_at=at))
                s.add(NodeStateEvent(node_id=n.id, state=NodeState.healthy, occurred_at=at + timedelta(minutes=rnd.randint(3, 40))))

        for host in ("WEB01", "WEB02", "WEB03"):
            n = nodes[host]
            for app, rt in (("Orders", "v4.0"), ("Catalog", "v4.0"), ("Api", "")):
                pool_state = "Stopped" if (host, app) == ("WEB03", "Catalog") else "Started"
                s.add(AppPool(node_id=n.id, name=f"{app}Pool", state=pool_state, runtime_version=rt,
                              pipeline_mode="Integrated", identity_type="ApplicationPoolIdentity"))
                s.add(WebApplication(node_id=n.id, site_name="Shop", path=f"/{app}", app_pool=f"{app}Pool",
                                     runtime="4.8" if rt else "aspnetcore 8.0",
                                     last_deploy_at=now - timedelta(days=rnd.randint(1, 20)),
                                     config_facts={"debug_compilation": host == "WEB03" and app == "Orders",
                                                   "custom_errors": "RemoteOnly"}))
            s.add(Site(node_id=n.id, site_id_iis=2, name="Shop", state="Started", app_pool="OrdersPool",
                       bindings=[{"protocol": "https", "bindingInformation": "*:443:shop.example.com"}],
                       cert_subject="CN=shop.example.com", cert_expiry=now + timedelta(days=9)))
            s.add(Certificate(node_id=n.id, thumbprint=f"{rnd.getrandbits(160):040X}", subject="CN=shop.example.com",
                              issuer="CN=Example Issuing CA", not_before=now - timedelta(days=356),
                              not_after=now + timedelta(days=9), signature="sha256RSA", key_size=2048,
                              chain_ok=True, has_private_key=True, dns_names=["shop.example.com"]))
        n = nodes["INT01"]
        s.add(AppPool(node_id=n.id, name="IntranetPool", state="Started", runtime_version="v2.0", identity_type="LocalSystem"))
        s.add(Site(node_id=n.id, site_id_iis=1, name="Intranet", state="Started", app_pool="IntranetPool",
                   bindings=[{"protocol": "http", "bindingInformation": "*:80:intranet.example.com"}]))
        s.add(Certificate(node_id=n.id, thumbprint=f"{rnd.getrandbits(160):040X}", subject="CN=intranet.example.com",
                          issuer="CN=intranet.example.com", self_signed=True, not_before=now - timedelta(days=700),
                          not_after=now + timedelta(days=60), signature="sha1RSA", key_size=1024, chain_ok=False,
                          has_private_key=True, dns_names=["intranet.example.com"]))

        # HTTP checks with 30 days of hourly results
        for name, url, cl, base, warn, avail in [
            ("Shop home", "https://shop.example.com/", shop, 140, 800, 99.95),
            ("Checkout", "https://shop.example.com/Orders/Checkout", shop, 420, 1500, 99.4),
            ("Catalog API", "https://shop.example.com/Api/health", shop, 60, 500, 99.99),
            ("Intranet", "https://intranet.example.com/", intra, 210, 1000, 99.8),
        ]:
            c = SyntheticCheck(name=name, url=url, cluster_id=cl.id, latency_warn_ms=warn, last_status="up",
                               last_checked_at=now, last_latency_ms=base, last_http_status=200,
                               cert_expires_at=now + timedelta(days=9 if "shop" in url else 60),
                               response_headers={"server": "Microsoft-IIS/10.0", "x-powered-by": "ASP.NET",
                                                 "strict-transport-security": "max-age=31536000"} if "shop" in url
                               else {"server": "Microsoft-IIS/10.0", "x-powered-by": "ASP.NET"})
            s.add(c); await s.flush()
            for h in range(30 * 24):
                down = rnd.random() * 100 > avail
                slow = not down and rnd.random() < 0.015
                s.add(SyntheticResult(check_id=c.id, checked_at=now - timedelta(hours=h),
                                      status="down" if down else ("degraded" if slow else "up"),
                                      http_status=503 if down else 200,
                                      latency_ms=None if down else base * (2.5 if slow else rnd.uniform(0.7, 1.4)),
                                      error="HTTP 503, expected 200" if down else None))
            if name == "Checkout":
                c.last_status, c.last_latency_ms = "degraded", 1840
            s.add(SloTarget(name=f"{name} availability", kind="check", check_id=c.id,
                            objective_percent=99.5 if name == "Checkout" else 99.9))

        # Incidents, as the detection pipeline would have raised them
        findings = []
        def incident(cl, sev, status, key, t_en, t_ar, n_en, n_ar, recs, hours_ago, entities, rule, node, resolved=None):
            entities = [{"type": "node" if e[:3] in ("WEB", "INT") else "pool", "name": e} for e in entities]
            inc = Incident(id=uuid.uuid4(), correlation_key=key, cluster_id=cl.id, severity=sev, status=status, title_en=t_en,
                           title_ar=t_ar, narrative_en=n_en, narrative_ar=n_ar, recommendations=recs,
                           affected_entities=entities, opened_at=now - timedelta(hours=hours_ago),
                           last_firing_at=None if resolved else now - timedelta(minutes=2),
                           resolved_at=now - timedelta(hours=resolved) if resolved else None,
                           resolved_by="demo" if resolved else None)
            s.add(inc)
            findings.append(Finding(incident_id=inc.id, node_id=node.id, rule_id=rule, severity=sev, entity_type="pool",
                          entity_name=entities[-1]["name"], title_en=t_en, title_ar=t_ar,
                          detected_at=now - timedelta(hours=hours_ago)))

        incident(shop, Severity.critical, IncidentStatus.open, "iis:shop:web03:CatalogPool:pool.stopped",
                 "WEB03: application pool CatalogPool is stopped", "WEB03: مجمع التطبيقات CatalogPool متوقف",
                 "CatalogPool stopped after five worker-process crashes in four minutes (rapid-fail protection). WEB01 and WEB02 still serve /Catalog, so the farm runs on two of three servers.",
                 "توقف CatalogPool بعد خمسة أعطال لعملية العامل خلال أربع دقائق (حماية الفشل السريع). ما زال WEB01 وWEB02 يخدمان /Catalog، فالمزرعة تعمل على خادمين من ثلاثة.",
                 [_rec("Read the WAS and Application events on WEB03 for the crash reason.", "اقرأ أحداث WAS والتطبيق على WEB03 لمعرفة سبب العطل.",
                       "Restarting without the cause usually crashes it again.", "إعادة التشغيل دون معرفة السبب تعيد العطل غالباً.", 1),
                  _rec("Start CatalogPool once the cause is fixed.", "شغّل CatalogPool بعد إصلاح السبب.",
                       "Restores the third server to the farm.", "يعيد الخادم الثالث إلى المزرعة.", 2, True)],
                 0.6, ["WEB03", "CatalogPool"], "pool.stopped", nodes["WEB03"])
        incident(shop, Severity.warning, IncidentStatus.open, "iis:shop:*:OrdersPool:app.exception_burst",
                 "Orders: SqlException burst (Execution Timeout Expired)", "Orders: موجة استثناءات SqlException (انتهت مهلة التنفيذ)",
                 "Checkout calls are timing out on the order database on all three servers at once, which points at the database, not at IIS.",
                 "طلبات الدفع تنتهي مهلتها على قاعدة بيانات الطلبات في الخوادم الثلاثة معاً، ما يشير إلى قاعدة البيانات لا إلى IIS.",
                 [_rec("Check blocking and long-running queries on the order database.", "افحص الاستعلامات المحجوبة والطويلة على قاعدة بيانات الطلبات.",
                       "The same timeout on every node means a shared dependency.", "تكرار المهلة نفسها على كل الخوادم يعني اعتماداً مشتركاً.", 1)],
                 3, ["WEB01", "WEB02", "WEB03", "OrdersPool"], "app.exception_burst", nodes["WEB01"])
        incident(shop, Severity.warning, IncidentStatus.acknowledged, "iis:shop:*:shop:cert.expiry",
                 "Certificate for shop.example.com expires in 9 days", "شهادة shop.example.com تنتهي خلال 9 أيام",
                 "The TLS certificate bound to the Shop site on all three servers expires in 9 days.",
                 "تنتهي شهادة TLS المرتبطة بموقع Shop على الخوادم الثلاثة خلال 9 أيام.",
                 [_rec("Request the renewed certificate and bind it on WEB01-03.", "اطلب الشهادة المجددة واربطها على WEB01-03.",
                       "Browsers block the site the moment it expires.", "تحجب المتصفحات الموقع لحظة انتهائها.", 1)],
                 20, ["WEB01", "WEB02", "WEB03", "Shop"], "cert.expiry", nodes["WEB01"])
        incident(intra, Severity.warning, IncidentStatus.open, "iis:intranet:int01:IntranetPool:config.lint",
                 "INT01: IntranetPool runs as LocalSystem", "INT01: يعمل IntranetPool بحساب LocalSystem",
                 "A pool running as LocalSystem gives any code flaw in the site full control of the server.",
                 "تشغيل المجمع بحساب LocalSystem يمنح أي ثغرة في الموقع تحكماً كاملاً في الخادم.",
                 [_rec("Switch IntranetPool to ApplicationPoolIdentity.", "حوّل IntranetPool إلى ApplicationPoolIdentity.",
                       "Least privilege for the worker process.", "أقل صلاحية لعملية العامل.", 1)],
                 50, ["INT01", "IntranetPool"], "config.lint", nodes["INT01"])
        incident(shop, Severity.critical, IncidentStatus.resolved, "iis:shop:web02:OrdersPool:http.queue",
                 "WEB02: http.sys queue above 500 requests", "WEB02: طابور http.sys تجاوز 500 طلب",
                 "Requests queued in http.sys while OrdersPool recycled during peak traffic.",
                 "تكدست الطلبات في http.sys أثناء إعادة تدوير OrdersPool وقت الذروة.",
                 [], 70, ["WEB02", "OrdersPool"], "http.queue", nodes["WEB02"], resolved=68)

        await s.flush()
        s.add_all(findings)

        # Grouped ASP.NET exceptions
        sql = ("SqlException", "Execution Timeout Expired.", "Shop.Orders.Data.OrderRepository.Save()", "Checkout.aspx")
        nre = ("NullReferenceException", "Object reference not set to an instance of an object.",
               "Shop.Catalog.Pricing.Discount.Apply(Basket b)", "Product.aspx")
        for host in ("WEB01", "WEB02", "WEB03"):
            evs = [_event(host, "Orders", *sql, now - timedelta(minutes=m * 9 + rnd.randint(0, 5))) for m in range(30)]
            evs += [_event(host, "Catalog", *nre, now - timedelta(minutes=m * 47)) for m in range(6)]
            await exceptions.record(s, nodes[host].id, evs)
        await s.commit()


def main() -> None:
    async def run():
        await seed()
        await engine.dispose()
    asyncio.run(run())
    import uvicorn

    import app.api.routes as routes
    from app.main import app as api
    from app.storage import influx as influx_module
    fake = FakeInflux()
    for name in ("query", "write", "health", "aclose"):
        setattr(influx_module.influx, name, getattr(fake, name))
    routes.authenticate = demo_authenticate
    uvicorn.run(api, host=os.environ.get("DEMO_HOST", "0.0.0.0"), port=int(os.environ.get("DEMO_PORT", "8000")), proxy_headers=True)


if __name__ == "__main__":
    main()
