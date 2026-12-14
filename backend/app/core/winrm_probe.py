"""Find out *why* WinRM will not connect, by testing rather than guessing.

`winrm_hints` translates an error string into a ranked list of causes. That is
the right thing when all we have is the error, but on a hardened estate the
worst error - `HTTP 400, Content: ''` - is genuinely ambiguous between four
unrelated faults, and handing an operator four playbooks is handing them a
morning of trial and error.

This module removes the guessing. It asks the node directly, in four stages,
each of which only runs if the one before it left the question open:

  1. Ports      Is anything listening on 5985/5986 at all?
  2. HTTP       Is the thing listening actually WinRM? An unauthenticated POST
                to /wsman is answered by http.sys with `401` and a set of
                `WWW-Authenticate` headers. Those headers are the server
                telling us, without any credential, exactly which
                authentication mechanisms it will accept - which is the single
                most useful fact in the whole diagnosis and costs one request.
  3. Transport  A small matrix of (auth x TLS x message-encryption), each
                running a trivial command. The first combination that returns
                the hostname is the answer; everything else is evidence.
  4. Payload    A working transport still says nothing about whether a 65 KB
                collection script fits inside the server's configured envelope.
                Sending a dummy payload of the real size separates "transport
                broken" from "MaxEnvelopeSizekb too small", which otherwise
                look identical from the UI: both fail only on real collection.

Everything here is deliberately safe to run against production: no state is
changed on the node, the only command executed is `$env:COMPUTERNAME`, and a
failed authentication attempt against a domain account is an ordinary logon
failure - which is why the matrix is ordered and stops on first success rather
than running all twenty combinations and risking an account lockout.
"""
from __future__ import annotations

import asyncio
import importlib.util
import re
import socket
import ssl
import time
from dataclasses import asdict, dataclass, field
from typing import Any

import structlog

log = structlog.get_logger(__name__)

# Short, because every one of these is a localhost-speed operation on a healthy
# network and a hang on a broken one. The matrix multiplies these, so generous
# timeouts here are minutes of staring at a spinner.
PORT_TIMEOUT = 2.5
HTTP_TIMEOUT = 6.0
ATTEMPT_TIMEOUT = 20.0

DEFAULT_PORTS = ((5985, False), (5986, True))

# Ranked. The user's configured auth is promoted to the front at plan time.
#
# `negotiate` first because it is the only mechanism that lets the *server*
# choose - Kerberos where a ticket can be obtained, NTLM where it cannot - and
# it is what a correctly configured domain node wants. `basic` last because it
# is almost always disabled, and sends the password in the clear when it isn't.
AUTH_ORDER = ("negotiate", "kerberos", "ntlm", "credssp", "basic")

# `auto` means "encrypt if the mechanism supports it"; pypsrp turns that into
# SPNEGO session encryption over HTTP. `never` sends the SOAP body in the clear
# and needs AllowUnencrypted=true on the node. Testing both is the whole point:
# an empty-bodied 400 on `auto` that succeeds on `never` is a server that
# cannot decrypt what we send - FIPS policy blocking NTLM's RC4 sealing being
# the usual reason - and no amount of reading the error text reveals that.
ENCRYPTION_ORDER = ("auto", "never")

_AUTH_SCHEME_RE = re.compile(r"(?:^|,)\s*([A-Za-z][A-Za-z0-9_\-]*)")


def auth_methods() -> list[dict[str, Any]]:
    """Which authentication methods this monitor can actually perform.

    pypsrp advertises five; this image can do three. Kerberos needs `gssapi`
    and CredSSP needs `requests-credssp`, and neither is installed - so
    choosing them in the UI produced a raw library error on a screen whose
    only visible setting was the node, and the operator went and investigated
    a server that was behaving perfectly. Both appear in the production log
    exactly that way.

    Offering a choice that cannot work is a defect in the form, not in the
    node. The list is computed rather than hard-coded so that adding the
    library to the image is all it takes to offer the option.
    """
    def present(module: str) -> bool:
        return importlib.util.find_spec(module) is not None

    return [
        {"value": "negotiate", "available": True,
         "note": "Lets the node choose Kerberos or NTLM. The right default on a domain."},
        {"value": "ntlm", "available": True, "note": ""},
        {"value": "kerberos", "available": present("gssapi"),
         "note": "" if present("gssapi")
                 else "Not available: this monitor's image has no gssapi library. Use Negotiate."},
        {"value": "credssp", "available": present("requests_credssp"),
         "note": "" if present("requests_credssp")
                 else "Not available: this monitor's image has no requests-credssp library."},
        {"value": "basic", "available": True,
         "note": "Sends the password in the clear unless HTTPS is on, and most nodes refuse it."},
    ]


def kerberos_available() -> bool:
    """Whether this monitor can speak Kerberos at all.

    pyspnego needs the `gssapi` library for Kerberos, and a slim container
    image will not have it. Without this check the matrix spends attempts on a
    mechanism that cannot work here and reports the resulting ImportError as
    though the node had refused something - which is how an operator ends up
    investigating a domain controller over a missing pip package.
    """
    return importlib.util.find_spec("gssapi") is not None


# --------------------------------------------------------------------------- #
# Stage 1: is anything listening?
# --------------------------------------------------------------------------- #
@dataclass
class PortResult:
    port: int
    ssl: bool
    open: bool
    latency_ms: float | None = None
    error: str | None = None


def probe_port(host: str, port: int, use_ssl: bool, timeout: float = PORT_TIMEOUT) -> PortResult:
    started = time.perf_counter()
    try:
        with socket.create_connection((host, port), timeout=timeout):
            pass
    except Exception as exc:  # noqa: BLE001 - every failure mode is a result, not an error
        return PortResult(port=port, ssl=use_ssl, open=False, error=_short(exc))
    return PortResult(port=port, ssl=use_ssl, open=True,
                      latency_ms=round((time.perf_counter() - started) * 1000, 1))


# --------------------------------------------------------------------------- #
# Stage 2: is it WinRM, and what will it accept?
# --------------------------------------------------------------------------- #
@dataclass
class HttpResult:
    port: int
    ssl: bool
    reached: bool
    status: int | None = None
    server: str | None = None
    auth_schemes: list[str] = field(default_factory=list)
    is_winrm: bool | None = None
    body_preview: str = ""
    error: str | None = None
    tls: dict[str, Any] | None = None


def parse_auth_schemes(header: str | None) -> list[str]:
    """Pull the mechanism names out of one or more WWW-Authenticate headers.

    requests folds repeated headers into one comma-joined string, so what
    arrives looks like `Negotiate, Kerberos, Basic realm="WSMAN"`. Splitting on
    commas alone would take `realm="WSMAN"` for a mechanism; anchoring on the
    token that follows a comma or the start of the string does not.
    """
    if not header:
        return []
    seen: list[str] = []
    for match in _AUTH_SCHEME_RE.finditer(header):
        name = match.group(1).lower()
        if name in {"realm", "charset", "qop", "nonce", "opaque", "stale", "algorithm"}:
            continue
        if name not in seen:
            seen.append(name)
    return seen


def classify_listener(status: int | None, server: str | None, schemes: list[str]) -> tuple[bool | None, str]:
    """Decide whether the thing answering on this port is a WinRM listener.

    `Microsoft-HTTPAPI/2.0` is http.sys answering directly, which on 5985/5986
    means WinRM owns the URL reservation. `Microsoft-IIS/...` on the same port
    means the port was given to a web site instead, which is a configuration
    mistake that looks exactly like a WinRM fault from the client side.
    """
    banner = (server or "").lower()
    if status == 401 and schemes:
        return True, "winrm"
    if "microsoft-iis" in banner:
        return False, "iis"
    if "microsoft-httpapi" in banner:
        # http.sys is there but did not challenge: the /wsman reservation is
        # missing, or the service is stopped while the reservation survives.
        return False, "httpsys_no_wsman" if status in (404, 503) else "httpsys_other"
    if status is None:
        return None, "unknown"
    if status == 400:
        # Nothing that speaks WSMan answers an unauthenticated POST with 400.
        # Something in the middle - a proxy, a load balancer, a TLS terminator
        # - is answering for the node.
        return False, "intermediary"
    return None, "unknown"


def probe_http(host: str, port: int, use_ssl: bool, timeout: float = HTTP_TIMEOUT) -> HttpResult:
    """POST nothing to /wsman and read the challenge.

    `trust_env=False` is load-bearing: requests otherwise honours HTTP_PROXY
    from the container environment and sends an internal WinRM call to a
    corporate proxy, which answers 400 with an empty body - indistinguishable
    from the node rejecting us, and a fault this probe would then blame on the
    node. Monitoring traffic never wants a proxy.
    """
    import requests
    import urllib3

    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
    scheme = "https" if use_ssl else "http"
    url = f"{scheme}://{host}:{port}/wsman"
    result = HttpResult(port=port, ssl=use_ssl, reached=False)

    if use_ssl:
        result.tls = tls_details(host, port)

    session = requests.Session()
    session.trust_env = False
    try:
        resp = session.post(
            url, data=b"", timeout=timeout, verify=False,
            headers={"Content-Type": 'application/soap+xml;charset=UTF-8',
                     "User-Agent": "farmsight/probe"},
        )
    except Exception as exc:  # noqa: BLE001
        result.error = _short(exc)
        return result
    finally:
        session.close()

    result.reached = True
    result.status = resp.status_code
    result.server = resp.headers.get("Server")
    result.auth_schemes = parse_auth_schemes(resp.headers.get("WWW-Authenticate"))
    result.body_preview = (resp.text or "")[:200]
    result.is_winrm, _ = classify_listener(result.status, result.server, result.auth_schemes)
    return result


def tls_details(host: str, port: int, timeout: float = PORT_TIMEOUT) -> dict[str, Any]:
    """What certificate and protocol the HTTPS listener presents.

    Read without validation on purpose: an expired or self-signed WinRM
    certificate is the thing being diagnosed, so refusing to look at it because
    it is invalid would hide the answer.
    """
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((host, port), timeout=timeout) as raw:
            with ctx.wrap_socket(raw, server_hostname=host) as tls:
                cert = tls.getpeercert(binary_form=True)
                return {
                    "protocol": tls.version(),
                    "cipher": (tls.cipher() or [None])[0],
                    "certificate_bytes": len(cert) if cert else 0,
                    "subject": _cert_subject(tls),
                }
    except Exception as exc:  # noqa: BLE001
        return {"error": _short(exc)}


def _cert_subject(tls: Any) -> str | None:
    try:
        cert = tls.getpeercert()
        if not cert:
            return None
        parts = [v for rdn in cert.get("subject", ()) for (k, v) in rdn if k == "commonName"]
        return parts[0] if parts else None
    except Exception:  # noqa: BLE001
        return None


# --------------------------------------------------------------------------- #
# Stage 3: which transport actually works?
# --------------------------------------------------------------------------- #
@dataclass
class Attempt:
    auth: str
    port: int
    ssl: bool
    encryption: str
    ok: bool = False
    duration_ms: int = 0
    error: str | None = None
    error_class: str | None = None
    result: str | None = None


def classify_error(error: str | None) -> str:
    """Bucket a transport error into something the ranking logic can reason on.

    Order matters: an authentication failure that happens to mention a port
    number must not be read as a connectivity failure.
    """
    if not error:
        return "unknown"
    text = error.lower()
    # "Failed to authenticate the user X with ntlm" is what pypsrp actually
    # raises on a rejected logon - observed, not assumed. Without it every
    # logon failure fell through to "unknown" and the verdict could not tell a
    # bad password from a broken transport.
    if "401" in text or "unauthorized" in text or "authentication failed" in text \
            or "failed to authenticate" in text \
            or "the specified credentials were rejected" in text:
        return "auth"
    if "400" in text and ("bad http response" in text or "content: ''" in text or "bad request" in text):
        return "http400"
    if "unencrypted" in text:
        return "unencrypted_refused"
    # Order matters: a protocol mismatch mentions SSL too, and it is a
    # different fault with a different fix (wrong port, not wrong certificate).
    if "wrong version number" in text or "record layer" in text or "unknown protocol" in text:
        return "tls_mismatch"
    if "certificate verify failed" in text or ("certificate" in text and "verify" in text):
        return "tls"
    # Two faults that live on THIS side of the wire and must never be reported
    # as the node misbehaving - the operator would go and change Group Policy
    # over a missing library or an empty password.
    if "gssapi library" in text or "no module named 'gssapi'" in text:
        return "monitor_no_kerberos"
    if "no username or password was specified" in text or "credential cache did not exist" in text:
        return "monitor_no_credential"
    if "kerberos" in text or "gssapi" in text or "kdc" in text or "spnego" in text:
        return "kerberos"
    if "credssp" in text:
        return "credssp"
    if "timed out" in text or "timeout" in text:
        return "timeout"
    if "refused" in text or "no route" in text or "unreachable" in text or "getaddrinfo" in text:
        return "network"
    if "envelope" in text or "maxenvelope" in text:
        return "envelope"
    return "unknown"


def plan_attempts(
    *,
    configured_auth: str,
    configured_port: int,
    configured_ssl: bool,
    configured_encryption: str = "auto",
    ports: list[PortResult],
    http: list[HttpResult],
    max_attempts: int = 12,
    kerberos_ok: bool = True,
) -> list[Attempt]:
    """Build the transport matrix, best candidate first.

    Three things shrink what would otherwise be twenty combinations into
    something that finishes while an operator is still watching:

      * a closed port contributes nothing;
      * when the listener told us its `WWW-Authenticate` schemes, mechanisms it
        did not offer are not tried at all - the server has already said no;
      * `encryption=never` is only meaningful over plain HTTP, since TLS is
        already encrypting the body over HTTPS.

    The configured combination is tried first even when the evidence is against
    it, so the report always contains the exact failure the operator saw.
    """
    open_ports = [p for p in ports if p.open]
    if not open_ports:
        return []

    offered: dict[int, list[str]] = {}
    for h in http:
        if h.auth_schemes:
            offered[h.port] = [s for s in h.auth_schemes]

    def allowed(port: int, auth: str) -> bool:
        schemes = offered.get(port)
        if not schemes:
            return True
        if auth in ("ntlm", "kerberos", "negotiate"):
            # All three ride SPNEGO; a server offering Negotiate accepts any of
            # them as far as the HTTP layer is concerned, and which ones the
            # SPNEGO exchange then permits is exactly what we are testing.
            return "negotiate" in schemes or "kerberos" in schemes or auth in schemes
        return auth in schemes

    auths = [configured_auth] + [a for a in AUTH_ORDER if a != configured_auth]
    if not kerberos_ok:
        # Keep it if it is what the operator configured, so the report still
        # explains the failure they are looking at; drop it as a candidate.
        auths = [a for a in auths if a != "kerberos" or a == configured_auth]
    attempts: list[Attempt] = []
    seen: set[tuple[str, int, bool, str]] = set()

    ordered_ports = sorted(
        open_ports,
        key=lambda p: (0 if (p.port == configured_port and p.ssl == configured_ssl) else 1, p.port),
    )

    for auth in auths:
        for p in ordered_ports:
            if not allowed(p.port, auth):
                continue
            encryptions = ENCRYPTION_ORDER if not p.ssl else ("auto",)
            if configured_encryption in encryptions:
                # The combination the operator already has must be tried first,
                # so the report always contains the exact failure they saw.
                encryptions = tuple([configured_encryption]
                                    + [e for e in encryptions if e != configured_encryption])
            for enc in encryptions:
                if auth == "basic" and enc == "auto" and not p.ssl:
                    # Basic cannot carry session encryption; `auto` over HTTP
                    # would just be `never` with a misleading label.
                    continue
                key = (auth, p.port, p.ssl, enc)
                if key in seen:
                    continue
                seen.add(key)
                attempts.append(Attempt(auth=auth, port=p.port, ssl=p.ssl, encryption=enc))

    return attempts[:max_attempts]


def _run_attempt(spec: Attempt, host: str, username: str, password: str) -> Attempt:
    """Execute one combination. Never raises; the failure is the datum."""
    from pypsrp.client import Client

    started = time.perf_counter()
    client = None
    try:
        client = Client(
            host, username=username, password=password,
            ssl=spec.ssl, port=spec.port, auth=spec.auth,
            cert_validation=False,
            connection_timeout=int(ATTEMPT_TIMEOUT),
            operation_timeout=int(ATTEMPT_TIMEOUT) - 5,
            encryption=spec.encryption,
            no_proxy=True,
        )
        stdout, _streams, had_errors = client.execute_ps("$env:COMPUTERNAME")
        if had_errors:
            spec.error = "remote shell returned an error stream"
            spec.error_class = "shell"
        else:
            spec.ok = True
            spec.result = (stdout or "").strip()[:64]
    except Exception as exc:  # noqa: BLE001 - the whole point is to record it
        spec.error = _short(exc)
        spec.error_class = classify_error(spec.error)
    finally:
        if client is not None:
            try:
                client.close()
            except Exception:  # noqa: BLE001
                pass
        spec.duration_ms = int((time.perf_counter() - started) * 1000)
    return spec


# --------------------------------------------------------------------------- #
# Stage 4: does the real script fit?
# --------------------------------------------------------------------------- #
@dataclass
class PayloadResult:
    tested_bytes: int
    ok: bool
    error: str | None = None
    error_class: str | None = None


def _run_payload(spec: Attempt, host: str, username: str, password: str,
                 payload_text: str) -> PayloadResult:
    """Push the real collection script through a transport we already know
    works - and do not run it.

    Defining a scriptblock sends every byte and executes none, which separates
    "the node refused our request" from "the node refused what our request
    did". A node can authenticate perfectly and still fail here: the script
    travels inside one SOAP envelope, and a hardened `MaxEnvelopeSizekb` or
    http.sys limit truncates it at the server. The symptom is a failure that
    only ever appears on real collection, never on "test connection".

    This sends the actual script rather than filler bytes. That distinction is
    not academic: on the production node this was written for, 65 KB of
    repeated "A" went through and the 65 KB script did not, so a filler test
    would have reported the node healthy and sent everyone back to the start.
    """
    from pypsrp.client import Client

    client = None
    filler = payload_text or "x"
    payload_bytes = len(filler.encode("utf-8"))
    try:
        client = Client(
            host, username=username, password=password,
            ssl=spec.ssl, port=spec.port, auth=spec.auth,
            cert_validation=False,
            connection_timeout=int(ATTEMPT_TIMEOUT),
            operation_timeout=int(ATTEMPT_TIMEOUT) - 5,
            encryption=spec.encryption,
            no_proxy=True,
        )
        stdout, _streams, had_errors = client.execute_ps(
            "$sb = {" + filler + "}; $sb.ToString().Length"
        )
        if had_errors:
            return PayloadResult(tested_bytes=payload_bytes, ok=False,
                                 error="the node could not parse the script it received",
                                 error_class="truncated")
        got = (stdout or "").strip()
        if got.isdigit() and int(got) >= len(filler) - 2:
            return PayloadResult(tested_bytes=payload_bytes, ok=True)
        return PayloadResult(tested_bytes=payload_bytes, ok=False,
                             error=f"payload came back as {got or 'nothing'}", error_class="truncated")
    except Exception as exc:  # noqa: BLE001
        msg = _short(exc)
        return PayloadResult(tested_bytes=payload_bytes, ok=False, error=msg, error_class=classify_error(msg))
    finally:
        if client is not None:
            try:
                client.close()
            except Exception:  # noqa: BLE001
                pass


# --------------------------------------------------------------------------- #
# Verdict
# --------------------------------------------------------------------------- #
def build_verdict(
    *,
    host: str,
    configured: dict[str, Any],
    ports: list[PortResult],
    http: list[HttpResult],
    attempts: list[Attempt],
    payload: PayloadResult | None,
) -> dict[str, Any]:
    """Turn the evidence into one sentence, one recommendation and one command
    list. Pure - every input is already collected, which is what makes this
    testable without a Windows host anywhere near it."""
    winner = next((a for a in attempts if a.ok), None)
    open_ports = [p for p in ports if p.open]
    listener = next((h for h in http if h.is_winrm), None)
    offered = listener.auth_schemes if listener else []

    recommend: dict[str, Any] | None = None
    if winner is not None:
        recommend = {
            "winrm_auth": winner.auth,
            "winrm_port": winner.port,
            "winrm_use_ssl": winner.ssl,
            "encryption": winner.encryption,
        }

    # ---- nothing is listening -------------------------------------------- #
    if not open_ports:
        return _verdict(
            "unreachable",
            f"Nothing is listening on {host} on either WinRM port.",
            "WinRM is not running, or a firewall between this monitor and the node is dropping "
            "the connection. This cannot be fixed over WinRM - it is the transport.",
            ["Enable-PSRemoting -Force -SkipNetworkProfileCheck",
             'Enable-NetFirewallRule -DisplayGroup "Windows Remote Management"'],
            run_on="node", recommend=None, offered=offered,
        )

    # ---- a port is open but it is not WinRM ------------------------------- #
    not_winrm = [h for h in http if h.reached and h.is_winrm is False]
    if winner is None and not_winrm and not any(h.is_winrm for h in http):
        h = not_winrm[0]
        banner = h.server or "an unidentified server"
        if "microsoft-iis" in banner.lower():
            return _verdict(
                "wrong_service",
                f"Port {h.port} on {host} is answering, but it is IIS, not WinRM ({banner}).",
                "A web site has been bound to the port this monitor is using for WinRM. Point the "
                "node at the real WinRM port, or move the site off it.",
                ["winrm enumerate winrm/config/listener"],
                run_on="node", recommend=None, offered=offered,
            )
        return _verdict(
            "intermediary",
            f"Port {h.port} on {host} answered with HTTP {h.status} from {banner}, which is not "
            "how a WinRM listener answers an unauthenticated request.",
            "Something is answering on the node's behalf - a proxy, a load balancer or a TLS "
            "terminator. Monitoring traffic must reach the node directly; check whether an "
            "HTTP_PROXY is set for this service and whether the name resolves to the node itself.",
            ["Resolve-DnsName " + host,
             "winrm enumerate winrm/config/listener"],
            run_on="node", recommend=None, offered=offered,
        )

    # ---- something worked -------------------------------------------------- #
    if winner is not None:
        configured_match = (
            winner.auth == configured.get("winrm_auth")
            and winner.port == configured.get("winrm_port")
            and winner.ssl == bool(configured.get("winrm_use_ssl"))
            # Encryption belongs in this comparison. Leaving it out reported
            # "the settings are fine" for a node where the only thing wrong was
            # the encryption setting - which is the exact failure this module
            # was written to find.
            and winner.encryption == (configured.get("winrm_encryption") or "auto")
        )
        if payload is not None and not payload.ok:
            return _verdict(
                "envelope_too_small",
                f"{winner.auth.upper()} on port {winner.port} authenticates and runs commands, but a "
                f"{round(payload.tested_bytes / 1024)} KB payload does not survive the round trip.",
                "The collection script travels in a single SOAP envelope. The node's MaxEnvelopeSizekb "
                "is smaller than the script, so short test commands succeed and every real collection "
                "fails. Raise it on the node.",
                ["winrm get winrm/config",
                 'winrm set winrm/config @{MaxEnvelopeSizekb="8192"}'],
                run_on="node", recommend=recommend, offered=offered,
            )
        if configured_match:
            return _verdict(
                "ok",
                f"WinRM on {host} accepted {winner.auth.upper()} on port {winner.port} with the "
                "settings this node is already using.",
                "The transport is sound. If collection is still failing, the fault is in the "
                "collection script or the account's rights on IIS, not in the connection.",
                [], run_on="node", recommend=recommend, offered=offered,
            )
        return _verdict(
            "settings_wrong",
            f"WinRM on {host} works, but not with the settings this node is configured for. "
            f"{winner.auth.upper()} on port {winner.port} "
            f"{'over HTTPS' if winner.ssl else 'over HTTP'} succeeded.",
            "Apply the settings below to this node and the connection will come up. Nothing needs "
            "to change on the server.",
            [], run_on="monitor", recommend=recommend, offered=offered,
        )

    # ---- it is a WinRM listener, and every combination was refused --------- #
    classes = [a.error_class for a in attempts if a.error_class]

    # These two come first because they are faults in this monitor, and every
    # node would show them. Ranking them below the node-side causes is how a
    # missing library gets diagnosed as a hardened domain.
    if classes and all(c == "monitor_no_credential" for c in classes):
        return _verdict(
            "no_credential",
            "This monitor had no password to authenticate with, so nothing was ever sent to "
            f"{host}.",
            "The stored credential decrypted to an empty password. That happens when "
            "FARMSIGHT_SECURITY_JWT_SECRET changed after the credential was saved - every stored "
            "password is encrypted with it and becomes unreadable. Re-enter the password on the "
            "credential and test again.",
            [], run_on="monitor", recommend=None, offered=offered,
        )
    if classes and all(c == "monitor_no_kerberos" for c in classes):
        return _verdict(
            "no_kerberos",
            "Kerberos is the only mechanism left to try, and this monitor cannot speak it.",
            "The container image does not carry the gssapi library, so Kerberos is unavailable "
            "here regardless of how the node is configured. Use Negotiate or NTLM, or add gssapi "
            "and a krb5 configuration to the image.",
            [], run_on="monitor", recommend=None, offered=offered,
        )

    if classes and all(c == "auth" for c in classes):
        return _verdict(
            "credentials",
            f"WinRM on {host} is listening and answered every attempt, but rejected the credential "
            "on all of them.",
            "The transport is fine; the account is the problem. Check the password, whether the "
            "account is locked out, and whether it is a member of the node's Remote Management Users "
            "or Administrators group.",
            ['Get-LocalGroupMember -Group "Remote Management Users"',
             'Get-LocalGroupMember -Group "Administrators"'],
            run_on="node", recommend=None, offered=offered,
        )

    if "http400" in classes:
        return _verdict(
            "rejected_400",
            f"WinRM on {host} is listening and challenged us for credentials, then rejected the "
            "authenticated request with an empty HTTP 400 on every combination tried.",
            "An empty 400 after a successful challenge means the node refused the shape of the "
            "request rather than the credential. The two causes that survive this evidence are a "
            "FIPS policy that blocks the RC4 sealing NTLM uses to encrypt the body, and a service "
            "configuration that refuses both encrypted and unencrypted traffic. Run the commands "
            "below on the node and send the output back.",
            ["winrm get winrm/config/service",
             "winrm get winrm/config",
             "(Get-ItemProperty 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Lsa\\FipsAlgorithmPolicy' -EA 0).Enabled",
             "Get-NetTCPConnection -LocalPort 5985 -State Listen | "
             "Select-Object OwningProcess, @{n='Proc';e={(Get-Process -Id $_.OwningProcess).Name}}"],
            run_on="node", recommend=None, offered=offered,
        )

    if "unencrypted_refused" in classes:
        return _verdict(
            "encryption",
            f"WinRM on {host} refuses unencrypted traffic, and the encrypted attempts were also "
            "refused.",
            "Configure an HTTPS listener on 5986, or allow the SPNEGO session encryption this "
            "monitor uses over HTTP.",
            ["winrm quickconfig -transport:https",
             'winrm get winrm/config/service'],
            run_on="node", recommend=None, offered=offered,
        )

    return _verdict(
        "unknown",
        f"WinRM on {host} is reachable but no combination of authentication, port and encryption "
        "completed a command.",
        "The attempt table below has the exact error for each combination. Run the commands on the "
        "node and compare its configuration against what the attempts report.",
        ["winrm enumerate winrm/config/listener",
         "winrm get winrm/config/service",
         "winrm get winrm/config"],
        run_on="node", recommend=None, offered=offered,
    )


def _verdict(code: str, cause: str, fix: str, commands: list[str], *,
             run_on: str, recommend: dict[str, Any] | None,
             offered: list[str]) -> dict[str, Any]:
    return {
        "code": code,
        "cause": cause,
        "fix": fix,
        "commands": commands,
        "run_on": run_on,
        "recommend": recommend,
        "offered_auth": offered,
    }


# --------------------------------------------------------------------------- #
# Orchestration
# --------------------------------------------------------------------------- #
async def diagnose(
    *,
    hostname: str,
    username: str,
    password: str,
    winrm_port: int = 5985,
    winrm_use_ssl: bool = False,
    winrm_auth: str = "ntlm",
    winrm_encryption: str = "auto",
    payload_text: str = "",
    max_attempts: int = 12,
    # The probe runs while somebody watches a spinner, behind a proxy that
    # gives up at 120 seconds. Twelve attempts at twenty seconds each would
    # exceed that on its own and hand the operator a 504 instead of the
    # diagnosis - the probe failing in exactly the way it exists to explain.
    deadline_seconds: float = 75.0,
) -> dict[str, Any]:
    started = time.perf_counter()
    configured = {"winrm_auth": winrm_auth, "winrm_port": winrm_port,
                  "winrm_use_ssl": winrm_use_ssl, "winrm_encryption": winrm_encryption}

    # --- stage 1: ports, in parallel ------------------------------------- #
    wanted: list[tuple[int, bool]] = [(winrm_port, winrm_use_ssl)]
    for port, is_ssl in DEFAULT_PORTS:
        if port != winrm_port:
            wanted.append((port, is_ssl))
    ports = list(await asyncio.gather(*[
        asyncio.to_thread(probe_port, hostname, port, is_ssl) for port, is_ssl in wanted
    ]))

    # --- stage 2: what is answering -------------------------------------- #
    http = list(await asyncio.gather(*[
        asyncio.to_thread(probe_http, hostname, p.port, p.ssl) for p in ports if p.open
    ]))

    # --- stage 3: the matrix, sequential and stopping on first success ---- #
    # Sequential on purpose. Twenty concurrent failed logons against one domain
    # account is how a diagnostic tool triggers the lockout policy it was meant
    # to help investigate.
    planned = plan_attempts(
        configured_auth=winrm_auth, configured_port=winrm_port, configured_ssl=winrm_use_ssl,
        configured_encryption=winrm_encryption,
        ports=ports, http=http, max_attempts=max_attempts,
        kerberos_ok=kerberos_available(),
    )
    attempts: list[Attempt] = []
    winner: Attempt | None = None
    out_of_time = False
    for spec in planned:
        if time.perf_counter() - started > deadline_seconds:
            # Report what was learned rather than nothing at all.
            out_of_time = True
            break
        done = await asyncio.to_thread(_run_attempt, spec, hostname, username, password)
        attempts.append(done)
        if done.ok:
            winner = done
            break
        if done.error_class == "auth" and len([a for a in attempts if a.error_class == "auth"]) >= 3:
            # Three rejected logons is enough to establish that the credential
            # is the problem; a fourth only moves the account closer to a
            # lockout without adding information.
            break

    # --- stage 4: does the real script fit ------------------------------- #
    payload: PayloadResult | None = None
    # The payload stage sends 65 KB and can take a while; skip it rather than
    # blow the deadline and lose the transport findings too.
    if time.perf_counter() - started > deadline_seconds:
        out_of_time = True
    elif winner is not None and payload_text:
        payload = await asyncio.to_thread(_run_payload, winner, hostname, username, password,
                                          payload_text)

    verdict = build_verdict(host=hostname, configured=configured, ports=ports,
                            http=http, attempts=attempts, payload=payload)

    return {
        "hostname": hostname,
        "configured": configured,
        "duration_ms": int((time.perf_counter() - started) * 1000),
        "ports": [asdict(p) for p in ports],
        "http": [asdict(h) for h in http],
        "attempts": [asdict(a) for a in attempts],
        "attempts_planned": len(planned),
        "attempts_abandoned": out_of_time,
        # What this monitor is capable of, so a mechanism that is missing here
        # is never mistaken for one the node refused.
        "monitor": {"kerberos": kerberos_available()},
        "payload": asdict(payload) if payload else None,
        "verdict": verdict,
    }


# --------------------------------------------------------------------------- #
def _short(exc: Any, limit: int = 300) -> str:
    text = str(exc).strip() or exc.__class__.__name__
    text = " ".join(text.split())
    return text[:limit]
