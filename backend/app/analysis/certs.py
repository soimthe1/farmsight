"""Certificate intelligence.

Expiry is the fact everyone tracks and the least interesting one: a date in the
future is easy to see coming. The outages that actually happen are the ones
nobody was looking for - a certificate that is valid but issued for a different
hostname, one whose intermediate was never installed so half the clients fail,
one silently self-signed on a server somebody rebuilt, or one certificate
shared by six sites where renewing it touches all six at once.

Everything here is derived from what the node already reports about its own
store and bindings. Nothing is fetched over the network, which matters on an
air-gapped estate where the monitor cannot reach a public CA or an OCSP
responder - and where a check that silently fails open would be worse than no
check at all.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

# Signature algorithms no longer fit for purpose. Kept as substrings because
# the friendly name varies by Windows version ("sha1RSA", "sha1ECDSA").
WEAK_SIGNATURES = ("md2", "md4", "md5", "sha1")
MIN_KEY_BITS = 2048

EXPIRY_CRITICAL_DAYS = 14
EXPIRY_WARNING_DAYS = 30


@dataclass
class CertIssue:
    code: str
    severity: str            # info | warning | critical
    title: str
    detail: str
    thumbprint: str | None = None
    sites: list[str] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        return {"code": self.code, "severity": self.severity, "title": self.title,
                "detail": self.detail, "thumbprint": self.thumbprint, "sites": self.sites}


def _hostname_of(binding_information: str | None) -> str | None:
    """IIS binding strings are "ip:port:hostheader"; the host header is the
    third field and is empty for an IP-only binding."""
    if not binding_information:
        return None
    parts = str(binding_information).split(":")
    return parts[2].strip() if len(parts) >= 3 and parts[2].strip() else None


def _common_name(subject: str | None) -> str | None:
    if not subject:
        return None
    match = re.search(r"CN\s*=\s*([^,]+)", subject)
    return match.group(1).strip() if match else None


def matches_hostname(hostname: str, names: list[str]) -> bool:
    """Does a certificate cover this host header?

    Wildcards match exactly one label, which is the rule browsers apply:
    *.example.local covers sso.example.local but not a.sso.example.local. Getting this
    wrong in the lenient direction would mean reporting "all good" for a
    certificate that clients will reject, so it errs strict.
    """
    host = hostname.lower().rstrip(".")
    for raw in names:
        name = (raw or "").lower().strip().rstrip(".")
        if not name:
            continue
        if name == host:
            return True
        if name.startswith("*."):
            suffix = name[2:]
            if host.endswith("." + suffix) and host.count(".") == suffix.count(".") + 1:
                return True
    return False


def analyse(certificates: list[dict[str, Any]], sites: list[dict[str, Any]],
            *, now: datetime | None = None) -> list[CertIssue]:
    """Everything worth saying about this node's certificates."""
    now = now or datetime.now(timezone.utc)
    issues: list[CertIssue] = []

    by_thumb = {str(c.get("thumbprint") or "").lower(): c for c in certificates if c.get("thumbprint")}

    # Which sites use which certificate, and under what host header.
    usage: dict[str, list[tuple[str, str | None]]] = {}
    for site in sites:
        for binding in site.get("bindings") or []:
            cert_hash = str(binding.get("cert_hash") or "").lower()
            if not cert_hash:
                continue
            usage.setdefault(cert_hash, []).append(
                (str(site.get("name") or "?"), _hostname_of(binding.get("binding_information")))
            )

    for thumb, users in sorted(usage.items()):
        site_names = sorted({name for name, _ in users})
        cert = by_thumb.get(thumb)

        # --- bound to a certificate that is not in the store --------------- #
        if cert is None:
            issues.append(CertIssue(
                code="cert.missing", severity="critical",
                title="A binding references a certificate that is not installed",
                detail=f"Thumbprint {thumb[:16]}… is bound but was not found in the local "
                       f"machine store. HTTPS on these bindings will fail.",
                thumbprint=thumb, sites=site_names))
            continue

        subject = str(cert.get("subject") or "")
        label = _common_name(subject) or subject or thumb[:16]

        # --- expiry --------------------------------------------------------- #
        days = cert.get("days_left")
        if days is None and cert.get("not_after"):
            try:
                expiry = datetime.fromisoformat(str(cert["not_after"]).replace("Z", "+00:00"))
                days = int((expiry - now).total_seconds() // 86400)
            except ValueError:
                days = None
        if days is not None:
            if days < 0:
                issues.append(CertIssue(
                    code="cert.expired", severity="critical",
                    title=f"{label} has expired",
                    detail=f"Expired {abs(int(days))} days ago.",
                    thumbprint=thumb, sites=site_names))
            elif days <= EXPIRY_CRITICAL_DAYS:
                issues.append(CertIssue(
                    code="cert.expiring", severity="critical",
                    title=f"{label} expires in {int(days)} days",
                    detail="Renewal needs to be under way now.",
                    thumbprint=thumb, sites=site_names))
            elif days <= EXPIRY_WARNING_DAYS:
                issues.append(CertIssue(
                    code="cert.expiring", severity="warning",
                    title=f"{label} expires in {int(days)} days",
                    detail="Schedule the renewal.",
                    thumbprint=thumb, sites=site_names))

        # --- hostname cover -------------------------------------------------- #
        names = [n for n in (cert.get("dns_names") or []) if n]
        if not names:
            common = _common_name(subject)
            names = [common] if common else []
        for site_name, hostname in users:
            if not hostname or not names:
                continue     # IP-only binding, or nothing to compare against
            if not matches_hostname(hostname, names):
                issues.append(CertIssue(
                    code="cert.hostname_mismatch", severity="critical",
                    title=f"{hostname} is served by a certificate that does not cover it",
                    detail=f"The certificate is valid for {', '.join(names[:4])}"
                           f"{'…' if len(names) > 4 else ''}. Clients will see a name mismatch.",
                    thumbprint=thumb, sites=[site_name]))

        # --- trust ----------------------------------------------------------- #
        if cert.get("self_signed"):
            issues.append(CertIssue(
                code="cert.self_signed", severity="warning",
                title=f"{label} is self-signed",
                detail="No client trusts this unless the certificate has been distributed to "
                       "them by hand. Usually a leftover from server build or testing.",
                thumbprint=thumb, sites=site_names))
        elif cert.get("chain_ok") is False:
            status = ", ".join(str(s) for s in (cert.get("chain_status") or [])
                               if str(s) != "NoError") or "unknown"
            issues.append(CertIssue(
                code="cert.chain_broken", severity="critical",
                title=f"{label} does not chain to a trusted root on this server",
                detail=f"Chain status: {status}. The intermediate certificate is most often "
                       f"the missing piece - the site works in some clients and not others.",
                thumbprint=thumb, sites=site_names))

        # --- cryptographic strength ------------------------------------------ #
        signature = str(cert.get("signature") or "").lower()
        if any(weak in signature for weak in WEAK_SIGNATURES):
            issues.append(CertIssue(
                code="cert.weak_signature", severity="warning",
                title=f"{label} uses a weak signature algorithm",
                detail=f"Signed with {cert.get('signature')}. Modern clients reject or warn on this.",
                thumbprint=thumb, sites=site_names))

        key_size = cert.get("key_size")
        if isinstance(key_size, int) and 0 < key_size < MIN_KEY_BITS:
            issues.append(CertIssue(
                code="cert.weak_key", severity="warning",
                title=f"{label} has a {key_size}-bit key",
                detail=f"Below the {MIN_KEY_BITS}-bit minimum expected by current clients.",
                thumbprint=thumb, sites=site_names))

        if cert.get("has_private_key") is False:
            issues.append(CertIssue(
                code="cert.no_private_key", severity="critical",
                title=f"{label} has no private key on this server",
                detail="A certificate without its private key cannot complete a TLS handshake.",
                thumbprint=thumb, sites=site_names))

        # --- shared certificate ------------------------------------------------ #
        if len(site_names) > 1:
            issues.append(CertIssue(
                code="cert.shared", severity="info",
                title=f"{label} is shared by {len(site_names)} websites",
                detail="Renewing or replacing it affects all of them at once: "
                       + ", ".join(site_names),
                thumbprint=thumb, sites=site_names))

    return issues


def inventory(certificates: list[dict[str, Any]], sites: list[dict[str, Any]],
              *, now: datetime | None = None) -> list[dict[str, Any]]:
    """One row per certificate, with its issues and where it is used."""
    now = now or datetime.now(timezone.utc)
    issues = analyse(certificates, sites, now=now)
    by_thumb: dict[str, list[CertIssue]] = {}
    for issue in issues:
        if issue.thumbprint:
            by_thumb.setdefault(issue.thumbprint, []).append(issue)

    usage: dict[str, list[str]] = {}
    for site in sites:
        for binding in site.get("bindings") or []:
            cert_hash = str(binding.get("cert_hash") or "").lower()
            if cert_hash:
                usage.setdefault(cert_hash, [])
                if site.get("name") and site["name"] not in usage[cert_hash]:
                    usage[cert_hash].append(str(site["name"]))

    rows = []
    seen: set[str] = set()
    for cert in certificates:
        thumb = str(cert.get("thumbprint") or "").lower()
        seen.add(thumb)
        found = by_thumb.get(thumb, [])
        rows.append({
            "installed": True,
            "thumbprint": cert.get("thumbprint"),
            "subject": cert.get("subject"),
            "common_name": _common_name(str(cert.get("subject") or "")),
            "issuer": cert.get("issuer"),
            "not_after": cert.get("not_after"),
            "days_left": cert.get("days_left"),
            "dns_names": cert.get("dns_names") or [],
            "self_signed": bool(cert.get("self_signed")),
            "signature": cert.get("signature"),
            "key_size": cert.get("key_size"),
            "chain_ok": cert.get("chain_ok"),
            "sites": usage.get(thumb, []),
            "issues": [i.as_dict() for i in found],
            "severity": _worst([i.severity for i in found]),
        })

    # A binding can name a thumbprint that is not in the machine's store at
    # all. analyse() has always produced cert.missing for exactly that, and it
    # was then dropped on the floor here: every row was built by walking the
    # COLLECTED certificates, so an issue whose whole point is that there is no
    # certificate had nothing to attach to and never reached the page.
    #
    # That is the most serious thing this module can detect - the binding's TLS
    # handshake simply fails, and it is invisible from anywhere but the server
    # itself - so it gets a row of its own, flagged as not installed.
    for thumb, found in sorted(by_thumb.items()):
        if thumb in seen or not any(i.code == "cert.missing" for i in found):
            continue
        rows.append({
            "installed": False,
            "thumbprint": thumb,
            "subject": None,
            "common_name": None,
            "issuer": None,
            "not_after": None,
            "days_left": None,
            "dns_names": [],
            "self_signed": False,
            "signature": None,
            "key_size": None,
            "chain_ok": None,
            "sites": usage.get(thumb, []),
            "issues": [i.as_dict() for i in found],
            "severity": _worst([i.severity for i in found]),
        })

    # Not-installed first: it is unconditionally worse than any expiry date,
    # and sorting it by a date it does not have would bury it at the end.
    return sorted(rows, key=lambda r: (
        1 if r["installed"] else 0,
        r["days_left"] if r["days_left"] is not None else 99999,
    ))


def _worst(severities: list[str]) -> str:
    for level in ("critical", "warning", "info"):
        if level in severities:
            return level
    return "ok"
