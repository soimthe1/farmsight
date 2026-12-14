"""Reachability and identity probes for the platform's own infrastructure.

Everything here answers one of two questions about one address: can this
process reach it, and how long did that take. Nothing is cached - the whole
point of a health page is that it tells you what is true when you open it, not
what was true when the container started.

Design notes worth keeping:

  * Every probe returns a dictionary and never raises. A health page that
    500s because one of the things it is reporting on is down is the exact
    failure it exists to prevent.
  * Timeouts are short and explicit. This is rendered on a page somebody opens
    while something is already wrong, and an estate with forty unreachable
    nodes must not take forty timeouts' worth of wall clock to say so - the
    probes run concurrently and each is capped.
  * A TCP connect is deliberately as far as this goes for a remote host. It
    proves the address resolves, the route exists and something is listening,
    which is what "reachable" means to an administrator. It does not
    authenticate, because a health page should never spend a credential.
"""
from __future__ import annotations

import asyncio
import socket
import time
from typing import Any
from urllib.parse import urlparse

DEFAULT_TIMEOUT = 2.5


async def resolve(hostname: str, *, timeout: float = DEFAULT_TIMEOUT) -> dict[str, Any]:
    """Resolve a hostname to its addresses without blocking the event loop.

    Reported separately from reachability because the two failures need
    different people: a name that does not resolve is a DNS or hosts-file
    problem, a name that resolves to an address nothing answers on is a
    firewall or a stopped service. Collapsing them into one red dot is how a
    team spends an afternoon looking in the wrong place.
    """
    if not hostname:
        return {"resolved": False, "error": "no hostname"}
    loop = asyncio.get_running_loop()
    started = time.perf_counter()
    try:
        infos = await asyncio.wait_for(
            loop.getaddrinfo(hostname, None, proto=socket.IPPROTO_TCP), timeout=timeout
        )
    except asyncio.TimeoutError:
        return {"resolved": False, "error": f"DNS lookup timed out after {timeout:g}s"}
    except (socket.gaierror, OSError) as exc:
        return {"resolved": False, "error": str(exc)}

    addresses: list[str] = []
    for info in infos:
        addr = info[4][0]
        if addr not in addresses:
            addresses.append(str(addr))
    return {
        "resolved": bool(addresses),
        "addresses": addresses,
        "address": addresses[0] if addresses else None,
        "lookup_ms": round((time.perf_counter() - started) * 1000, 1),
    }


async def tcp_probe(host: str, port: int, *, timeout: float = DEFAULT_TIMEOUT) -> dict[str, Any]:
    """Open and immediately close a TCP connection. Reports the round trip."""
    if not host or not port:
        return {"reachable": False, "error": "no address"}
    started = time.perf_counter()
    writer = None
    try:
        _reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host, int(port)), timeout=timeout
        )
        return {"reachable": True, "latency_ms": round((time.perf_counter() - started) * 1000, 1)}
    except asyncio.TimeoutError:
        return {"reachable": False, "error": f"timed out after {timeout:g}s"}
    except (OSError, ValueError) as exc:
        return {"reachable": False, "error": str(exc)}
    finally:
        if writer is not None:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:  # noqa: BLE001 - teardown is best effort
                pass


async def endpoint_probe(url: str, *, timeout: float = DEFAULT_TIMEOUT) -> dict[str, Any]:
    """Resolve and TCP-probe whatever a URL points at, in one answer."""
    parsed = urlparse(url if "//" in (url or "") else f"//{url or ''}")
    host = parsed.hostname or ""
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    dns = await resolve(host, timeout=timeout)
    out: dict[str, Any] = {"host": host, "port": port, **dns}
    if not dns.get("resolved"):
        out["reachable"] = False
        return out
    # Connect to the resolved address rather than the name: the name has
    # already been proved, and going through it again would hide a host that
    # resolves to two addresses of which only one answers.
    out.update(await tcp_probe(dns.get("address") or host, port, timeout=timeout))
    return out


def redact_url(url: str | None) -> str | None:
    """A URL safe to put on a screen: credentials in the authority removed.

    Connection URLs are shown on this page because an administrator needs to
    know WHICH server is being talked to, and that is impossible to check
    without seeing it. What they never need is the password that some tools
    embed in the authority, so it does not leave the process.
    """
    if not url:
        return url
    try:
        parsed = urlparse(url)
    except ValueError:
        return url
    if not parsed.netloc or "@" not in parsed.netloc:
        return url
    host_part = parsed.netloc.rsplit("@", 1)[1]
    user = parsed.netloc.rsplit("@", 1)[0].split(":", 1)[0]
    return parsed._replace(netloc=f"{user}:***@{host_part}").geturl()
