"""Support lifecycle (end-of-life) of what the fleet runs: Windows Server and
the IIS that ships with it, .NET Framework, side-by-side .NET runtimes, and
what each application targets.

Pure functions over facts the collector already gathers; no network, no
lookup service - an air-gapped estate needs the table in the code. The dates
are Microsoft's published lifecycle dates; update this table when Microsoft
changes them (it rarely does once a date is published).
"""
from __future__ import annotations

import re
from datetime import date
from typing import Any

# (mainstream end, extended end). IIS has no lifecycle of its own: it follows
# the Windows Server it ships with.
OS_LIFECYCLE: dict[str, tuple[str | None, str]] = {
    "Windows Server 2008": (None, "2020-01-14"),
    "Windows Server 2008 R2": (None, "2020-01-14"),
    "Windows Server 2012": (None, "2023-10-10"),
    "Windows Server 2012 R2": (None, "2023-10-10"),
    "Windows Server 2016": ("2022-01-11", "2027-01-12"),
    "Windows Server 2019": ("2024-01-09", "2029-01-09"),
    "Windows Server 2022": ("2026-10-13", "2031-10-14"),
    "Windows Server 2025": ("2029-11-13", "2034-11-14"),
}
_OS_BY_BUILD = {6001: "Windows Server 2008", 6002: "Windows Server 2008", 6003: "Windows Server 2008",
                7600: "Windows Server 2008 R2", 7601: "Windows Server 2008 R2",
                9200: "Windows Server 2012", 9600: "Windows Server 2012 R2",
                14393: "Windows Server 2016", 17763: "Windows Server 2019",
                20348: "Windows Server 2022", 26100: "Windows Server 2025"}
_IIS_BY_OS = {"Windows Server 2008": "7.0", "Windows Server 2008 R2": "7.5", "Windows Server 2012": "8.0",
              "Windows Server 2012 R2": "8.5"}

# .NET Framework 4.x "Release" registry value -> version (minimum per version).
_NETFX_RELEASES = [(533320, "4.8.1"), (528040, "4.8"), (461808, "4.7.2"), (461308, "4.7.1"),
                   (460798, "4.7"), (394802, "4.6.2"), (394254, "4.6.1"), (393295, "4.6"),
                   (379893, "4.5.2"), (378675, "4.5.1"), (378389, "4.5")]
# Fixed end dates; 4.6.2 and later follow the Windows they are installed on.
_NETFX_EOL = {"4.0": "2016-01-12", "4.5": "2016-01-12", "4.5.1": "2016-01-12",
              "4.5.2": "2022-04-26", "4.6": "2022-04-26", "4.6.1": "2022-04-26",
              "3.5": "2029-01-09", "2.0": "2029-01-09"}

DOTNET_EOL = {"2.1": "2021-08-21", "2.2": "2019-12-23", "3.0": "2020-03-03", "3.1": "2022-12-13",
              "5.0": "2022-05-10", "6.0": "2024-11-12", "7.0": "2024-05-14", "8.0": "2026-11-10",
              "9.0": "2026-11-10", "10.0": "2028-11-14"}

ENDING_DAYS = 365


def os_name(os_version: str | None, build: int | None) -> str | None:
    # Client Windows shares build numbers with Server (Windows 11 24H2 and
    # Server 2025 are both 26100), so a known non-Server caption wins.
    if os_version and "server" not in os_version.lower():
        return None
    if build and int(build) in _OS_BY_BUILD:
        return _OS_BY_BUILD[int(build)]
    m = re.search(r"Server\s+(20\d\d)(\s+R2)?", os_version or "", re.I)
    if m:
        name = f"Windows Server {m.group(1)}{' R2' if m.group(2) else ''}"
        return name if name in OS_LIFECYCLE else None
    return None


def netfx_version(release: Any) -> str | None:
    try:
        rel = int(release)
    except (TypeError, ValueError):
        return None
    return next((v for floor, v in _NETFX_RELEASES if rel >= floor), None)


def _status(end: str | None, today: date, mainstream: str | None = None) -> tuple[str, int | None]:
    if not end:
        return "unknown", None
    left = (date.fromisoformat(end) - today).days
    if left < 0:
        return "eol", left
    if left <= ENDING_DAYS:
        return "ending", left
    if mainstream and date.fromisoformat(mainstream) < today:
        return "extended", left
    return "supported", left


def _short(version: str) -> str:
    parts = version.split(".")
    return ".".join(parts[:2]) if len(parts) > 1 else f"{parts[0]}.0"


def node_items(host: str, os_version: str | None, facts: dict | None, today: date) -> list[dict]:
    facts = facts or {}
    items: list[dict] = []
    name = os_name(os_version, facts.get("os_build"))
    os_status = None
    if name:
        mainstream, end = OS_LIFECYCLE[name]
        os_status = _status(end, today, mainstream)
        items.append({"kind": "os", "host": host, "product": name, "version": name.split()[-1],
                      "end": end, "status": os_status[0], "days_left": os_status[1],
                      "advice": "Upgrade or migrate the server; IIS "
                                f"{_IIS_BY_OS.get(name, '10.0')} ends with it."})
    fx = netfx_version(facts.get("netfx_release"))
    if fx:
        end = _NETFX_EOL.get(fx) or (OS_LIFECYCLE[name][1] if name else None)
        st = _status(end, today)
        items.append({"kind": "netfx", "host": host, "product": ".NET Framework", "version": fx,
                      "end": end, "status": st[0], "days_left": st[1],
                      "advice": "Install .NET Framework 4.8.1 (or 4.8); it follows the OS lifecycle."
                      if fx in _NETFX_EOL else "Supported for as long as the operating system is."})
    seen: set[str] = set()
    for entry in facts.get("dotnet_runtimes") or []:
        fw, _, ver = str(entry).partition(" ")
        major = _short(ver) if ver else ""
        key = f"{fw}:{major}"
        if not major or key in seen:
            continue
        seen.add(key)
        end = DOTNET_EOL.get(major)
        st = _status(end, today)
        label = "ASP.NET Core" if "AspNetCore" in fw else ".NET"
        items.append({"kind": "dotnet", "host": host, "product": f"{label} runtime", "version": major,
                      "end": end, "status": st[0], "days_left": st[1],
                      "advice": "Move the apps to a supported .NET release, then remove this runtime."})
    return items


def app_items(host: str, site: str, path: str, target: str | None, pool_clr: str | None,
              today: date) -> list[dict]:
    items: list[dict] = []
    m = re.match(r"v?(\d+\.\d+(?:\.\d+)?)", (target or "").strip())
    if m and m.group(1) in _NETFX_EOL and m.group(1) not in ("3.5", "2.0"):
        st = _status(_NETFX_EOL[m.group(1)], today)
        items.append({"kind": "app_target", "host": host, "app": f"{site}{path}",
                      "product": ".NET Framework target", "version": m.group(1),
                      "end": _NETFX_EOL[m.group(1)], "status": st[0], "days_left": st[1],
                      "advice": "Retarget to 4.8 (targetFramework in web.config) and rebuild; "
                                "the app still runs on the installed framework today."})
    if (pool_clr or "").lower() == "v2.0":
        st = _status(_NETFX_EOL["3.5"], today)
        items.append({"kind": "pool_clr", "host": host, "app": f"{site}{path}",
                      "product": "CLR 2.0 (.NET 3.5)", "version": "3.5",
                      "end": _NETFX_EOL["3.5"], "status": st[0], "days_left": st[1],
                      "advice": "Plan the move to .NET Framework 4.8 (pool runtime v4.0)."})
    return items


SEVERITY = {"eol": "critical", "ending": "warning", "extended": "info", "supported": "ok", "unknown": "unknown"}


def summarise(items: list[dict]) -> dict:
    counts = {k: 0 for k in SEVERITY}
    for it in items:
        counts[it["status"]] = counts.get(it["status"], 0) + 1
    return counts
