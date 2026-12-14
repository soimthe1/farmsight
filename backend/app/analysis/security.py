"""IIS security posture: what a scanner or an auditor would find, found first.

Every check here reads something the monitor already collects - the SCHANNEL
registry, applicationHost.config, each application's web.config facts, the
pool identities, the certificate store and the response headers the synthetic
checks receive. Nothing is installed and nothing is probed from outside.

Each check yields pass / fail / unknown with a severity, a plain-language
detail and the exact fix. The score is the severity-weighted share of checks
passed; a single critical failure caps the grade at C, because an estate
offering SSL 3.0 is not "B+ overall" in any sense an auditor would accept.

Pure functions only; the API gathers the inputs.
"""
from __future__ import annotations

import xml.etree.ElementTree as ET
from typing import Any
from urllib.parse import urlsplit

WEIGHT = {"critical": 10, "warning": 5, "info": 1}

_SCHANNEL = r"HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL"


def _check(cid: str, category: str, severity: str, ok: bool | None,
           title_en: str, title_ar: str, detail: str, remediation: str | None = None,
           entity: str | None = None) -> dict[str, Any]:
    return {
        "id": cid, "category": category, "severity": severity,
        "status": "unknown" if ok is None else ("pass" if ok else "fail"),
        "title_en": title_en, "title_ar": title_ar, "detail": detail,
        "remediation": remediation if ok is False else None, "entity": entity,
    }


# --------------------------------------------------------------------------- #
# TLS
# --------------------------------------------------------------------------- #
def _protocol_default(protocol: str, build: int) -> bool:
    """Whether Windows offers a protocol when the registry says nothing.

    SSL 2.0/3.0 are off by default from Windows Server 2016 (build 14393);
    TLS 1.0/1.1 stay on by default through Server 2022 and are off from
    Server 2025 (build 26100); TLS 1.3 is on from Server 2022 (20348)."""
    if protocol in ("SSL 2.0", "SSL 3.0"):
        return build < 14393
    if protocol in ("TLS 1.0", "TLS 1.1"):
        return build < 26100
    if protocol == "TLS 1.3":
        return build >= 20348
    return True  # TLS 1.2


def protocol_state(facts: dict[str, Any], protocol: str) -> tuple[bool, bool]:
    """(offered, explicitly_configured)."""
    entry = ((facts.get("protocols") or {}).get(protocol) or {})
    enabled = entry.get("enabled")
    if enabled is None:
        return _protocol_default(protocol, int(facts.get("os_build") or 0)), False
    try:
        return int(enabled) != 0, True
    except (TypeError, ValueError):
        return True, True


def _disable_protocol(protocol: str) -> str:
    key = f"{_SCHANNEL}\\Protocols\\{protocol}\\Server"
    return (f"New-Item '{key}' -Force | Out-Null; "
            f"New-ItemProperty '{key}' -Name Enabled -Value 0 -PropertyType DWord -Force; "
            f"New-ItemProperty '{key}' -Name DisabledByDefault -Value 1 -PropertyType DWord -Force  "
            f"# reboot required")


_WEAK_SUITE_MARKERS = ("RC4", "3DES", "_DES_", "NULL", "EXPORT", "_MD5")


def tls_checks(facts: dict[str, Any] | None) -> list[dict[str, Any]]:
    if not facts:
        return [_check("tls.facts", "TLS", "info", None,
                       "TLS configuration not collected yet",
                       "لم تُجمع إعدادات TLS بعد",
                       "Read on the next inventory cycle (every few minutes).")]
    out: list[dict[str, Any]] = []
    build = int(facts.get("os_build") or 0)
    for protocol, severity, ar in (("SSL 2.0", "critical", "SSL 2.0"), ("SSL 3.0", "critical", "SSL 3.0"),
                                   ("TLS 1.0", "warning", "TLS 1.0"), ("TLS 1.1", "warning", "TLS 1.1")):
        offered, explicit = protocol_state(facts, protocol)
        how = "set in the registry" if explicit else f"not set in the registry - the Windows build {build} default"
        out.append(_check(
            f"tls.{protocol.lower().replace(' ', '')}", "TLS", severity, not offered,
            f"{protocol} is disabled", f"البروتوكول {ar} معطّل",
            (f"{protocol} is {'offered' if offered else 'not offered'} ({how}). "
             + ("Deprecated protocols fail PCI DSS, CIS benchmarks and every external scan."
                if offered else "")).strip(),
            _disable_protocol(protocol),
        ))
    tls12, _ = protocol_state(facts, "TLS 1.2")
    out.append(_check("tls.tls12", "TLS", "critical", tls12,
                      "TLS 1.2 is enabled", "البروتوكول TLS 1.2 مفعّل",
                      "TLS 1.2 is the minimum every modern client and auditor expects."
                      if tls12 else "TLS 1.2 is disabled - modern clients cannot connect securely.",
                      f"Remove-Item '{_SCHANNEL}\\Protocols\\TLS 1.2\\Server' -Recurse  # reboot required"))
    tls13, _ = protocol_state(facts, "TLS 1.3")
    if build >= 20348:
        out.append(_check("tls.tls13", "TLS", "info", tls13,
                          "TLS 1.3 is available", "البروتوكول TLS 1.3 متاح",
                          "Windows Server 2022 and later support TLS 1.3."))

    weak_ciphers = [name for name, value in (facts.get("ciphers") or {}).items()
                    if value is not None and _nonzero(value)]
    suites = [str(s) for s in facts.get("cipher_suites") or []]
    weak_suites = [s for s in suites if any(m in s.upper() for m in _WEAK_SUITE_MARKERS)]
    weak = weak_ciphers + weak_suites
    out.append(_check(
        "tls.weak_ciphers", "TLS", "critical", (not weak) if (suites or facts.get("ciphers")) else None,
        "No weak ciphers (RC4, DES, 3DES, NULL, EXPORT)", "لا توجد شيفرات ضعيفة",
        ("Weak: " + ", ".join(weak[:8]) + (f" (+{len(weak) - 8})" if len(weak) > 8 else ""))
        if weak else "None of the broken cipher families are offered.",
        "foreach ($s in (Get-TlsCipherSuite | Where-Object { $_.Name -match 'RC4|3DES|_DES_|NULL|EXPORT|MD5' })) "
        "{ Disable-TlsCipherSuite -Name $s.Name }",
    ))
    no_pfs = [s for s in suites if s.upper().startswith("TLS_RSA_WITH_")]
    if suites:
        out.append(_check(
            "tls.forward_secrecy", "TLS", "warning", not no_pfs,
            "Only forward-secret cipher suites", "مجموعات تشفير تضمن السرية التامة فقط",
            (f"{len(no_pfs)} suites use static RSA key exchange (no forward secrecy), e.g. {no_pfs[0]}."
             if no_pfs else "Every offered suite uses ECDHE/DHE key exchange."),
            "foreach ($s in (Get-TlsCipherSuite | Where-Object { $_.Name -like 'TLS_RSA_WITH_*' })) "
            "{ Disable-TlsCipherSuite -Name $s.Name }",
        ))

    strong = facts.get("dotnet_strong_crypto")
    out.append(_check(
        "dotnet.strong_crypto", "TLS", "warning",
        None if strong is None and facts.get("dotnet_system_tls") is None
        else (_nonzero(strong) or _nonzero(facts.get("dotnet_system_tls"))),
        ".NET Framework uses strong cryptography", "يستخدم ‎.NET Framework تشفيرًا قويًا",
        "Without SchUseStrongCrypto/SystemDefaultTlsVersions, .NET Framework apps targeting "
        "4.6 or older call out with TLS 1.0 and fail against hardened APIs and databases.",
        "Set-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\.NETFramework\\v4.0.30319' -Name SchUseStrongCrypto -Value 1 -Type DWord; "
        "Set-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\.NETFramework\\v4.0.30319' -Name SystemDefaultTlsVersions -Value 1 -Type DWord; "
        "Set-ItemProperty 'HKLM:\\SOFTWARE\\WOW6432Node\\Microsoft\\.NETFramework\\v4.0.30319' -Name SchUseStrongCrypto -Value 1 -Type DWord",
    ))
    return out


def _nonzero(value: Any) -> bool:
    try:
        return int(value) != 0
    except (TypeError, ValueError):
        return False


# --------------------------------------------------------------------------- #
# applicationHost.config
# --------------------------------------------------------------------------- #
def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _iter_with_location(root: ET.Element):
    """Yield (location_path, element) for every element, where location_path
    is the enclosing <location path="..."> or '' for server-wide settings."""
    stack: list[tuple[ET.Element, str]] = [(root, "")]
    while stack:
        el, loc = stack.pop()
        here = el.get("path", loc) if _local(el.tag) == "location" else loc
        yield here, el
        for child in el:
            stack.append((child, here))


def config_checks(config_xml: str | None, sites: list[dict[str, Any]],
                  facts: dict[str, Any] | None) -> list[dict[str, Any]]:
    if not config_xml:
        return [_check("iis.config", "Hardening", "info", None,
                       "IIS configuration not collected yet", "لم تُجمع إعدادات IIS بعد",
                       "applicationHost.config is read on the inventory cycle.")]
    try:
        root = ET.fromstring(config_xml.encode("utf-8") if isinstance(config_xml, str) else config_xml)
    except ET.ParseError as exc:
        return [_check("iis.config", "Hardening", "info", None,
                       "IIS configuration could not be parsed", "تعذّر تحليل إعدادات IIS", str(exc))]

    browse_on: list[str] = []
    detailed_errors: list[str] = []
    basic_auth: list[str] = []
    powered_by = False
    powered_by_removed = False
    remove_server_header = False
    logging_off: list[str] = []

    for loc, el in _iter_with_location(root):
        tag = _local(el.tag)
        where = loc or "server-wide"
        if tag == "directoryBrowse" and el.get("enabled", "").lower() == "true":
            browse_on.append(where)
        elif tag == "httpErrors" and el.get("errorMode", "").lower() == "detailed":
            detailed_errors.append(where)
        elif tag == "basicAuthentication" and el.get("enabled", "").lower() == "true":
            basic_auth.append(loc)
        elif tag == "requestFiltering" and el.get("removeServerHeader", "").lower() == "true":
            remove_server_header = True
        elif tag == "httpLogging" and el.get("dontLog", "").lower() == "true":
            logging_off.append(where)
        elif tag == "customHeaders":
            for h in el:
                name = (h.get("name") or "").lower()
                if name != "x-powered-by":
                    continue
                if _local(h.tag) == "add":
                    powered_by = True
                elif _local(h.tag) == "remove":
                    powered_by_removed = True

    https_sites = {s["name"].lower() for s in sites
                   if any(str(b.get("protocol", "")).lower() == "https" for b in s.get("bindings") or [])}
    plain_only = sorted(s["name"] for s in sites
                        if s["name"].lower() not in https_sites
                        and any(str(b.get("protocol", "")).lower() == "http" for b in s.get("bindings") or []))
    basic_over_http = sorted({p for p in basic_auth
                              if not p or p.split("/")[0].lower() not in https_sites})

    server_header_off = remove_server_header or _nonzero((facts or {}).get("http_disable_server_header"))

    return [
        _check("iis.directory_browsing", "Hardening", "warning", not browse_on,
               "Directory browsing is off", "استعراض المجلدات معطّل",
               ("Enabled at: " + ", ".join(browse_on[:5])) if browse_on
               else "No site lists its folders to visitors.",
               "Set-WebConfigurationProperty -PSPath IIS:\\ -Filter system.webServer/directoryBrowse -Name enabled -Value False"),
        _check("iis.detailed_errors", "Disclosure", "warning", not detailed_errors,
               "Detailed errors are not shown to remote users", "لا تُعرض الأخطاء التفصيلية للمستخدمين",
               ("errorMode=Detailed at: " + ", ".join(detailed_errors[:5])) if detailed_errors
               else "Remote users get generic error pages, not stack traces and file paths.",
               "Set-WebConfigurationProperty -PSPath IIS:\\ -Filter system.webServer/httpErrors -Name errorMode -Value DetailedLocalOnly"),
        _check("iis.basic_auth_plaintext", "Authentication", "critical", not basic_over_http,
               "Basic authentication only over HTTPS", "المصادقة الأساسية عبر HTTPS فقط",
               ("Basic authentication is enabled on " + ", ".join(p or "server-wide" for p in basic_over_http[:5])
                + " without an HTTPS binding - passwords cross the network in clear text.")
               if basic_over_http else "Any Basic authentication is protected by TLS.",
               "Add an HTTPS binding and require SSL on the site, or switch it to Windows authentication."),
        _check("iis.plain_http", "TLS", "warning", not plain_only,
               "Every site is served over HTTPS", "كل المواقع تُخدَّم عبر HTTPS",
               ("HTTP only: " + ", ".join(plain_only[:6]) + (f" (+{len(plain_only) - 6})" if len(plain_only) > 6 else ""))
               if plain_only else "Each site with an HTTP binding also has HTTPS.",
               "Add an HTTPS binding with a certificate and redirect HTTP to it (URL Rewrite or HSTS)."),
        _check("iis.x_powered_by", "Disclosure", "info", not (powered_by and not powered_by_removed),
               "X-Powered-By header removed", "تمت إزالة ترويسة X-Powered-By",
               "IIS adds 'X-Powered-By: ASP.NET' by default, advertising the stack to anyone scanning."
               if powered_by and not powered_by_removed else "The header is not added server-wide.",
               "Remove-WebConfigurationProperty -PSPath IIS:\\ -Filter system.webServer/httpProtocol/customHeaders "
               "-Name . -AtElement @{name='X-Powered-By'}"),
        _check("iis.server_header", "Disclosure", "info", server_header_off,
               "Server version header suppressed", "إخفاء ترويسة إصدار الخادم",
               "IIS and http.sys announce 'Server: Microsoft-IIS/10.0' on every response."
               if not server_header_off else "removeServerHeader or DisableServerHeader is set.",
               "Set-WebConfigurationProperty -PSPath IIS:\\ -Filter system.webServer/security/requestFiltering "
               "-Name removeServerHeader -Value True   # IIS 10+"),
        _check("iis.logging", "Audit", "warning", not logging_off,
               "Request logging is on everywhere", "تسجيل الطلبات مفعّل في كل مكان",
               ("Logging disabled at: " + ", ".join(logging_off[:5])) if logging_off
               else "Every request leaves an audit trail.",
               "Set-WebConfigurationProperty -PSPath IIS:\\ -Filter system.webServer/httpLogging -Name dontLog -Value False"),
    ]


# --------------------------------------------------------------------------- #
# Pools, applications, certificates
# --------------------------------------------------------------------------- #
def pool_checks(pools: list[dict[str, Any]]) -> list[dict[str, Any]]:
    system = sorted(p["name"] for p in pools if str(p.get("identity_type") or "").lower() == "localsystem")
    return [_check(
        "pool.localsystem", "Hardening", "critical", not system if pools else None,
        "No application pool runs as LocalSystem", "لا يعمل أي مجمع تطبيقات بصلاحية LocalSystem",
        ("Runs as LocalSystem: " + ", ".join(system[:6])
         + " - a single exploited request owns the whole server.") if system
        else "Pools run with least-privilege identities.",
        "Set-ItemProperty IIS:\\AppPools\\<pool> -Name processModel.identityType -Value ApplicationPoolIdentity",
    )]


def app_checks(apps: list[dict[str, Any]]) -> list[dict[str, Any]]:
    def named(flag) -> list[str]:
        return sorted(a["name"] for a in apps if flag(a.get("config_facts") or {}))

    debug = named(lambda f: f.get("debug_compilation"))
    errors_off = named(lambda f: str(f.get("custom_errors") or "").lower() == "off")
    trace = named(lambda f: f.get("trace_enabled"))
    known = bool(apps)
    return [
        _check("app.custom_errors_off", "Disclosure", "warning", not errors_off if known else None,
               "Applications hide stack traces from users", "التطبيقات تخفي تفاصيل الأخطاء عن المستخدمين",
               ("customErrors mode=Off in: " + ", ".join(errors_off[:6])) if errors_off
               else "No application shows the yellow error page with source and stack to visitors.",
               "In web.config: <customErrors mode=\"RemoteOnly\" />"),
        _check("app.debug", "Hardening", "warning", not debug if known else None,
               "No application compiled in debug mode", "لا يوجد تطبيق مُجمّع في وضع التصحيح",
               ("debug=true in: " + ", ".join(debug[:6])) if debug else "All applications compile in release mode.",
               "In web.config: <compilation debug=\"false\" />"),
        _check("app.trace", "Disclosure", "warning", not trace if known else None,
               "ASP.NET tracing is off", "تتبّع ASP.NET معطّل",
               ("trace enabled in: " + ", ".join(trace[:6]) + " - trace.axd exposes request data.")
               if trace else "trace.axd is not exposing request details.",
               "In web.config: <trace enabled=\"false\" />"),
    ]


def cert_checks(certs: list[dict[str, Any]]) -> list[dict[str, Any]]:
    weak_key = sorted({c.get("subject") or c["thumbprint"] for c in certs
                       if c.get("key_size") and int(c["key_size"]) < 2048})
    sha1 = sorted({c.get("subject") or c["thumbprint"] for c in certs
                   if "sha1" in str(c.get("signature") or "").lower()})
    known = bool(certs)
    return [
        _check("cert.key_size", "Certificates", "critical", not weak_key if known else None,
               "Certificate keys are 2048-bit or stronger", "مفاتيح الشهادات بطول 2048 بت أو أكثر",
               ("Weak keys: " + ", ".join(weak_key[:4])) if weak_key else "Every key meets the 2048-bit minimum.",
               "Re-issue the certificate with a 2048-bit (or larger) RSA or a P-256 ECDSA key."),
        _check("cert.sha1", "Certificates", "warning", not sha1 if known else None,
               "No SHA-1 signed certificates", "لا توجد شهادات موقّعة بخوارزمية SHA-1",
               ("SHA-1: " + ", ".join(sha1[:4])) if sha1 else "Every certificate is signed with SHA-256 or better.",
               "Re-issue the certificate with a SHA-256 signature."),
    ]


# --------------------------------------------------------------------------- #
# What users actually receive (synthetic check responses)
# --------------------------------------------------------------------------- #
def header_checks(url: str, headers: dict[str, str]) -> list[dict[str, Any]]:
    h = {k.lower(): v for k, v in (headers or {}).items()}
    https = urlsplit(url).scheme == "https"
    csp = h.get("content-security-policy", "")
    server = h.get("server", "")
    leaks = [f"{k}: {h[k]}" for k in ("x-powered-by", "x-aspnet-version", "x-aspnetmvc-version") if k in h]
    if "/" in server:
        leaks.insert(0, f"server: {server}")
    out = []
    if https:
        out.append(_check("hdr.hsts", "Headers", "warning", "strict-transport-security" in h,
                          "HSTS is set", "ترويسة HSTS مضبوطة",
                          h.get("strict-transport-security") or "Browsers may still be downgraded to HTTP.",
                          "Add response header Strict-Transport-Security: max-age=31536000", entity=url))
    out += [
        _check("hdr.nosniff", "Headers", "info", h.get("x-content-type-options", "").lower() == "nosniff",
               "X-Content-Type-Options: nosniff", "ترويسة X-Content-Type-Options مضبوطة",
               "Stops browsers guessing content types (MIME sniffing).",
               "Add response header X-Content-Type-Options: nosniff", entity=url),
        _check("hdr.framing", "Headers", "warning",
               "x-frame-options" in h or "frame-ancestors" in csp.lower(),
               "Clickjacking protection", "حماية من هجمات Clickjacking",
               "X-Frame-Options or CSP frame-ancestors keeps the page out of hostile frames.",
               "Add response header X-Frame-Options: SAMEORIGIN", entity=url),
        _check("hdr.csp", "Headers", "info", bool(csp),
               "Content-Security-Policy is set", "سياسة أمان المحتوى مضبوطة",
               csp[:200] or "No CSP - injected scripts run unrestricted.",
               "Add a Content-Security-Policy header suited to the application.", entity=url),
        _check("hdr.disclosure", "Disclosure", "info", not leaks,
               "Responses do not reveal versions", "الاستجابات لا تكشف الإصدارات",
               ("Reveals: " + "; ".join(leaks)) if leaks else "No server or framework versions in the headers.",
               "Remove X-Powered-By, set <httpRuntime enableVersionHeader=\"false\" /> and removeServerHeader=\"true\".",
               entity=url),
    ]
    return out


# --------------------------------------------------------------------------- #
def score(checks: list[dict[str, Any]]) -> dict[str, Any]:
    passed = sum(WEIGHT[c["severity"]] for c in checks if c["status"] == "pass")
    failed = sum(WEIGHT[c["severity"]] for c in checks if c["status"] == "fail")
    critical = sum(1 for c in checks if c["status"] == "fail" and c["severity"] == "critical")
    if passed + failed == 0:
        return {"score": None, "grade": "-", "passed": 0, "failed": 0, "critical": 0, "unknown": len(checks)}
    value = round(passed / (passed + failed) * 100)
    if critical:
        value = min(value, 79)
    grade = "A" if value >= 90 else "B" if value >= 80 else "C" if value >= 70 else "D" if value >= 60 else "F"
    return {
        "score": value, "grade": grade,
        "passed": sum(1 for c in checks if c["status"] == "pass"),
        "failed": sum(1 for c in checks if c["status"] == "fail"),
        "critical": critical,
        "unknown": sum(1 for c in checks if c["status"] == "unknown"),
    }


def node_posture(*, facts: dict[str, Any] | None, config_xml: str | None,
                 sites: list[dict[str, Any]], pools: list[dict[str, Any]],
                 apps: list[dict[str, Any]], certs: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return (tls_checks(facts) + config_checks(config_xml, sites, facts)
            + pool_checks(pools) + app_checks(apps) + cert_checks(certs))
