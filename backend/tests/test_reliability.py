"""Exceptions, synthetic checks, SLO arithmetic, security posture, reports.

Run: backend\\.venv\\Scripts\\python backend\\tests\\test_reliability.py
"""
import asyncio
import sys
import threading
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.analysis import exceptions, security, slo, synthetic  # noqa: E402
from app.analysis.rules import NodeSnapshot, r_app_exception_burst  # noqa: E402
from app.core import report_html  # noqa: E402

EVENT_1309 = r"""Event code: 3005
Event message: An unhandled exception has occurred.
Event time: 12/10/2026 10:14:22 AM
Application information:
    Application domain: /LM/W3SVC/2/ROOT/Orders-1-133781234567890123
    Trust level: Full
    Application Virtual Path: /Orders
    Application Path: D:\Sites\Portal\Orders\
    Machine name: WEB01
Process information:
    Process ID: 4412
    Process name: w3wp.exe
    Account name: IIS APPPOOL\OrdersPool
Exception information:
    Exception type: HttpUnhandledException
    Exception message: Exception of type 'System.Web.HttpUnhandledException' was thrown.
    Exception type: SqlException
    Exception message: Execution Timeout Expired.
   at System.Data.SqlClient.SqlConnection.OnError(SqlException exception)
   at Portal.Orders.Data.OrderRepository.<>c__DisplayClass4_0.<Save>b__0() in D:\src\OrderRepository.cs:line 88
   at Portal.Orders.Pages.Checkout.Submit_Click(Object sender, EventArgs e) in D:\src\Checkout.aspx.cs:line 41
Request information:
    Request URL: https://portal.local/Orders/Checkout.aspx
    Request path: /Orders/Checkout.aspx
    User host address: 192.0.2.3
"""

EVENT_1026 = """Application: w3wp.exe
Framework Version: v4.0.30319
Description: The process was terminated due to an unhandled exception.
Exception Info: System.StackOverflowException
   at Portal.Billing.Calc.Recurse(Int32)
"""


def ev(eid, msg, provider="ASP.NET 4.0.30319.0", t="2026-12-10T10:14:22.000Z"):
    return {"id": eid, "provider": provider, "message": msg, "time": t, "level": "Warning"}


def test_exception_parsing():
    p = exceptions.parse_event(ev(1309, EVENT_1309))
    assert p["exception_type"] == "SqlException", p  # the wrapper is skipped
    assert p["app_path"] == "/Orders" and p["site_id_iis"] == 2
    assert p["app_pool"] == "OrdersPool"
    assert p["request_url"] == "https://portal.local/Orders/Checkout.aspx"
    assert p["top_frame"].startswith("Portal.Orders.Data.OrderRepository"), p["top_frame"]
    assert p["message"] == "Execution Timeout Expired." or "Exception of type" in p["message"]

    # Same bug rebuilt: different line numbers and closure ordinals, same group.
    rebuilt = EVENT_1309.replace("line 88", "line 91").replace("DisplayClass4_0", "DisplayClass7_2")
    assert exceptions.parse_event(ev(1309, rebuilt))["signature"] == p["signature"]
    # Different application, different group.
    other = EVENT_1309.replace("Application Virtual Path: /Orders", "Application Virtual Path: /Billing")
    assert exceptions.parse_event(ev(1309, other))["signature"] != p["signature"]

    crash = exceptions.parse_event(ev(1026, EVENT_1026, provider=".NET Runtime"))
    assert crash["source"] == "clr_crash" and crash["exception_type"] == "System.StackOverflowException"
    assert exceptions.parse_event(ev(1026, "Application: svchost.exe", provider=".NET Runtime")) is None
    core = exceptions.parse_event(ev(1011, "Application '/LM/W3SVC/3/ROOT/api' failed to start.",
                                     provider="IIS AspNetCore Module V2"))
    assert core["source"] == "aspnetcore" and core["app_path"] == "/api" and core["site_id_iis"] == 3
    assert exceptions.parse_event(ev(5186, "pool recycled", provider="Microsoft-Windows-WAS")) is None


def test_exception_burst_rule():
    events = [ev(1309, EVENT_1309, t=f"2026-12-10T10:{m:02d}:00Z") for m in range(12)]
    snap = NodeSnapshot(hostname="WEB01", cluster="c", raw={"events": events})
    found = r_app_exception_burst(snap)
    assert len(found) == 1 and found[0].metric_value == 12.0, found
    assert "SqlException" in found[0].title_en and "/Orders" in found[0].title_en
    assert r_app_exception_burst(NodeSnapshot(hostname="W", cluster="c", raw={"events": events[:3]})) == []


def test_slo_budget():
    b = slo.budget(good=9990, total=10000, objective_percent=99.9)
    assert b["sli"] == 99.9 and b["budget_remaining_percent"] == 0.0 and b["status"] == "at_risk", b
    b = slo.budget(good=9995, total=10000, objective_percent=99.9)
    assert b["budget_remaining_percent"] == 50.0 and b["status"] == "met", b
    assert slo.budget(good=9900, total=10000, objective_percent=99.9)["status"] == "breached"
    assert slo.budget(0, 0, 99.9)["status"] == "no_data"
    assert slo.burn_rate(good=986, total=1000, objective_percent=99.9) == 14.0


def test_security_posture():
    weak = {
        "os_build": 17763,  # Server 2019: TLS 1.0/1.1 on unless disabled
        "protocols": {"SSL 3.0": {"enabled": 1}, "TLS 1.2": {"enabled": None}},
        "ciphers": {"RC4 128/128": None},
        "cipher_suites": ["TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", "TLS_RSA_WITH_3DES_EDE_CBC_SHA"],
        "dotnet_strong_crypto": None, "dotnet_system_tls": None,
    }
    checks = {c["id"]: c for c in security.tls_checks(weak)}
    assert checks["tls.ssl3.0"]["status"] == "fail" and checks["tls.ssl3.0"]["remediation"]
    assert checks["tls.tls1.0"]["status"] == "fail"  # OS default on 2019
    assert "build 17763 default" in checks["tls.tls1.0"]["detail"]
    assert checks["tls.tls12"]["status"] == "pass"
    assert checks["tls.weak_ciphers"]["status"] == "fail"
    assert checks["tls.forward_secrecy"]["status"] == "fail"
    assert checks["dotnet.strong_crypto"]["status"] == "unknown"

    hardened = {**weak, "os_build": 26100, "protocols": {"SSL 3.0": {"enabled": 0}},
                "cipher_suites": ["TLS_AES_256_GCM_SHA384"], "dotnet_strong_crypto": 1}
    checks = {c["id"]: c for c in security.tls_checks(hardened)}
    assert all(checks[k]["status"] == "pass" for k in
               ("tls.ssl3.0", "tls.tls1.0", "tls.weak_ciphers", "dotnet.strong_crypto")), checks

    config = """<configuration><system.webServer>
      <directoryBrowse enabled="false" />
      <httpProtocol><customHeaders><clear /><add name="X-Powered-By" value="ASP.NET" /></customHeaders></httpProtocol>
    </system.webServer>
    <location path="Intranet"><system.webServer><directoryBrowse enabled="true" />
      <security><authentication><basicAuthentication enabled="true" /></authentication></security>
    </system.webServer></location></configuration>"""
    sites = [{"name": "Intranet", "bindings": [{"protocol": "http"}]},
             {"name": "Portal", "bindings": [{"protocol": "https"}, {"protocol": "http"}]}]
    checks = {c["id"]: c for c in security.config_checks(config, sites, {})}
    assert checks["iis.directory_browsing"]["status"] == "fail" and "Intranet" in checks["iis.directory_browsing"]["detail"]
    assert checks["iis.basic_auth_plaintext"]["status"] == "fail"
    assert checks["iis.plain_http"]["status"] == "fail" and "Intranet" in checks["iis.plain_http"]["detail"]
    assert checks["iis.x_powered_by"]["status"] == "fail"
    assert checks["iis.server_header"]["status"] == "fail"
    assert checks["iis.server_header"]["id"] and security.config_checks(None, [], None)[0]["status"] == "unknown"

    headers = {"server": "Microsoft-IIS/10.0", "x-powered-by": "ASP.NET", "x-frame-options": "SAMEORIGIN"}
    hc = {c["id"]: c for c in security.header_checks("https://portal.local/", headers)}
    assert hc["hdr.hsts"]["status"] == "fail" and hc["hdr.framing"]["status"] == "pass"
    assert hc["hdr.disclosure"]["status"] == "fail" and "Microsoft-IIS/10.0" in hc["hdr.disclosure"]["detail"]

    s = security.score([{"severity": "critical", "status": "fail"}, {"severity": "info", "status": "pass"}]
                       + [{"severity": "warning", "status": "pass"}] * 20)
    assert s["score"] <= 79 and s["grade"] == "C" and s["critical"] == 1, s
    assert security.score([{"severity": "warning", "status": "pass"}])["grade"] == "A"


class _Handler(BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802
        code = 500 if self.path == "/broken" else 200
        body = b"<html>Welcome to the portal</html>"
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("X-Powered-By", "ASP.NET")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


def test_synthetic_run_check():
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{server.server_port}"
    try:
        ok = asyncio.run(synthetic.run_check({"url": base + "/", "contains": "portal"}))
        assert ok["status"] == "up" and ok["http_status"] == 200 and ok["latency_ms"] is not None, ok
        assert ok["headers"].get("x-powered-by") == "ASP.NET"
        bad = asyncio.run(synthetic.run_check({"url": base + "/broken"}))
        assert bad["status"] == "down" and "HTTP 500" in bad["error"], bad
        missing = asyncio.run(synthetic.run_check({"url": base + "/", "contains": "Dashboard"}))
        assert missing["status"] == "down" and "did not contain" in missing["error"]
        slow = asyncio.run(synthetic.run_check({"url": base + "/", "latency_warn_ms": 0.001}))
        assert slow["status"] == "degraded"
    finally:
        server.shutdown()
    refused = asyncio.run(synthetic.run_check({"url": "http://127.0.0.1:9/", "timeout_seconds": 3}))
    assert refused["status"] == "down" and refused["error"], refused


def test_report_render():
    meta = {"days": 30, "cluster": None, "lang": "ar", "autoprint": True, "app_name": "Farm <Sight>",
            "generated_at": datetime(2026, 12, 10, tzinfo=timezone.utc)}
    avail = {"checks": [{"name": "Portal <script>", "url": "https://p/", "last_status": "up",
                         "uptime": 99.95, "avg_ms": 120.0, "p95_ms": 300.0, "downtime_minutes": 2.0,
                         "daily": [{"date": "2026-12-09", "uptime": 100.0}, {"date": "2026-12-10", "uptime": 98.0}]}],
             "overall_uptime": 99.95}
    slos = [{"name": "Portal 99.9", "check": "Portal", "site": None, "objective_percent": 99.9,
             "sli": 99.95, "budget_remaining_percent": 50.0, "burn_rate_1h": 0.2, "status": "met"}]
    html = report_html.render("availability", {"availability": avail, "slos": slos}, meta)
    assert 'dir="rtl"' in html and "تقرير التوافر" in html and "window.print" in html
    assert "<script>" not in html.split("<style>")[0] and "Portal &lt;script&gt;" in html
    sec = {"score": 70, "grade": "C", "passed": 5, "failed": 2, "critical": 1, "nodes": [],
           "findings": [{"id": "tls.ssl3.0", "category": "TLS", "severity": "critical",
                         "title_en": "SSL 3.0 is disabled", "title_ar": "x", "failing": ["WEB01"],
                         "passing": 0, "remediation": "New-Item ..."}]}
    html = report_html.render("security", {"security": sec}, {**meta, "lang": "en", "autoprint": False})
    assert 'dir="ltr"' in html and "SSL 3.0 is disabled" in html and "WEB01" in html
    assert "window.addEventListener" not in html


def test_lifecycle():
    from datetime import date
    from app.analysis import lifecycle as lc
    today = date(2026, 12, 10)
    assert lc.os_name("Microsoft Windows Server 2012 R2 Standard", None) == "Windows Server 2012 R2"
    assert lc.os_name(None, 17763) == "Windows Server 2019"
    assert lc.os_name("Microsoft Windows 11 Enterprise", 26100) is None
    assert lc.netfx_version(528040) == "4.8" and lc.netfx_version(394254) == "4.6.1"
    items = lc.node_items("WEB01", "Windows Server 2016", {"netfx_release": 394254,
                          "dotnet_runtimes": ["Microsoft.NETCore.App 6.0.36", "Microsoft.NETCore.App 6.0.35",
                                              "Microsoft.AspNetCore.App 10.0.1"]}, today)
    by = {(i["kind"], i["version"]): i["status"] for i in items}
    assert by[("os", "2016")] == "ending"            # ends 2027-01-12
    assert by[("netfx", "4.6.1")] == "eol"
    assert by[("dotnet", "6.0")] == "eol"
    assert by[("dotnet", "10.0")] == "supported"
    assert sum(1 for i in items if i["kind"] == "dotnet") == 2   # 6.0 patch versions collapse
    st = {i["kind"]: i["status"] for i in lc.node_items("W", "Windows Server 2019", {"netfx_release": 528040}, today)}
    assert st == {"os": "extended", "netfx": "supported"}
    apps = lc.app_items("W", "Portal", "/Orders", "4.5.2", "v2.0", today)
    assert {a["kind"] for a in apps} == {"app_target", "pool_clr"}
    assert lc.app_items("W", "Portal", "", "4.8", "v4.0", today) == []


def test_alert_routing():
    from app.core import notify
    inc = {"correlation_key": "iis:prod-farm:WEB01:Portal:app.exception_burst", "severity": "warning",
           "title_en": "Exception burst in Portal/Orders"}
    assert notify.route_matches({"min_severity": "warning"}, inc)
    assert not notify.route_matches({"min_severity": "critical"}, inc)
    assert notify.route_matches({"cluster": "prod-farm", "match": "orders"}, inc)
    assert not notify.route_matches({"cluster": "stage"}, inc)
    assert not notify.route_matches({"match": "billing"}, inc)
    card = notify.teams_card({**inc, "narrative_en": "x", "recommendations": [{"action_en": "Recycle"}]})
    content = card["attachments"][0]["content"]
    assert content["type"] == "AdaptiveCard" and any("Recycle" in b["text"] for b in content["body"])


def test_remediation_script_quoting():
    from app.api.reliability import action_script
    script = action_script("stop_site", "x'; Remove-Item y; '")
    # Every quote doubled: the whole name stays one single-quoted literal.
    assert "Stop-Website -Name 'x''; Remove-Item y; ''' -ErrorAction Stop" in script


def test_exception_logging_broken_and_auth_hint():
    from app.analysis import rules
    snap = rules.NodeSnapshot(hostname="WEB01", cluster="c", raw={"security": {"aspnet_eventlog_failures": [
        {"time": "2026-12-10T09:53:45Z", "app": "/", "error": "0x80070057"}]}}, counters={},
        reachable=True, error=None, inventory_collected=True)
    found = [f for f in rules.evaluate(snap) if f.rule_id == "app.exception_logging_broken"]
    assert len(found) == 1 and found[0].evidence["error"] == "0x80070057"
    assert rules.needs_inventory("iis:c:WEB01:aspnet-eventlog:app.exception_logging_broken")
    snap.raw["security"]["aspnet_eventlog_failures"] = []
    assert not [f for f in rules.evaluate(snap) if f.rule_id == "app.exception_logging_broken"]

    from app.core.winrm_hints import hint_for
    h = hint_for("Failed to authenticate the user svc with ntlm")
    text = " ".join(c["cause"] for c in h["causes"]).lower()
    assert "local administrator" in text and "domain" in text and "loopback" in text


if __name__ == "__main__":
    test_exception_parsing()
    test_exception_burst_rule()
    test_slo_budget()
    test_security_posture()
    test_synthetic_run_check()
    test_report_render()
    test_lifecycle()
    test_alert_routing()
    test_remediation_script_quoting()
    test_exception_logging_broken_and_auth_hint()
    print("ok test_reliability")
