"""
Incident notification dispatch: a generic webhook and/or SMTP email, fired
when a NEW incident opens above a configured severity floor.

This is deliberately dumb: it sends exactly what the deterministic/statistical
tiers detected and the narrative tier explained, unchanged. It never decides
whether an incident is real - only whether to relay it - and that one decision
is a single auditable config knob (notifications.min_severity), matching the
rest of the platform's approach to keeping "why did this page someone"
answerable after the fact.

No new dependency: SMTP uses the standard library, dispatched off the event
loop with asyncio.to_thread so a slow mail server cannot stall a collection
cycle.
"""
from __future__ import annotations

import asyncio
import smtplib
from email.mime.text import MIMEText
from typing import Any

import httpx
import structlog

from app.core.config import settings

log = structlog.get_logger(__name__)

_SEVERITY_RANK = {"info": 0, "warning": 1, "critical": 2}


def route_matches(route: dict[str, Any], incident: dict[str, Any]) -> bool:
    """A route takes an incident when every filter it sets agrees: severity at
    or above its floor, the incident's cluster (from the correlation key
    iis:{cluster}:...), and its text (an application, site or host name)."""
    if _SEVERITY_RANK.get(incident.get("severity", "info"), 0) < _SEVERITY_RANK.get(route.get("min_severity") or "warning", 1):
        return False
    key = str(incident.get("correlation_key") or "")
    if route.get("cluster") and key.split(":")[1:2] != [route["cluster"]]:
        return False
    needle = (route.get("match") or "").strip().lower()
    if needle and needle not in f"{incident.get('title_en', '')} {key}".lower():
        return False
    return True


async def send_to_route(route: dict[str, Any], incident: dict[str, Any]) -> str | None:
    """Deliver one incident over one route. Returns None, or what went wrong."""
    channel, target = route.get("channel"), (route.get("target") or "").strip()
    if channel == "teams":
        return await _post(target, teams_card(incident))
    if channel == "webhook":
        return await _send_webhook(target, incident)
    recipients = [r.strip() for r in target.split(",") if r.strip()]
    if not settings.notifications.smtp_host:
        return "No SMTP server is configured (notifications.smtp_host)."
    return await asyncio.to_thread(_send_email, incident, recipients)


async def notify_incident(incident: dict[str, Any], routes: list[dict[str, Any]] | None = None) -> None:
    """`incident` is a plain dict built by the caller from the ORM row (at
    minimum: title_en, severity, narrative_en, recommendations,
    affected_entities, correlation_key) so this module has no ORM dependency
    and can be unit tested without a database.

    Alert routes are additional to the global channels below, never instead
    of them: the operations channel keeps seeing everything, and an
    application's owners also hear about their own incidents."""
    for route in routes or []:
        if route_matches(route, incident):
            problem = await send_to_route(route, incident)
            if problem:
                log.warning("alert_route_failed", route=route.get("name"), error=problem)

    cfg = settings.notifications
    if not cfg.webhook_enabled and not cfg.smtp_enabled:
        return
    if _SEVERITY_RANK.get(incident.get("severity", "info"), 0) < _SEVERITY_RANK.get(cfg.min_severity, 2):
        return

    if cfg.webhook_enabled and cfg.webhook_url:
        await _send_webhook(cfg.webhook_url, incident)

    recipients = [r.strip() for r in (cfg.smtp_to or "").split(",") if r.strip()]
    if cfg.smtp_enabled and cfg.smtp_host and recipients:
        await asyncio.to_thread(_send_email, incident, recipients)


def teams_card(incident: dict[str, Any]) -> dict[str, Any]:
    """An Adaptive Card in the envelope a Teams Workflows ("When a Teams
    webhook request is received") incoming webhook expects."""
    sev = str(incident.get("severity", "info"))
    body: list[dict[str, Any]] = [
        {"type": "TextBlock", "text": f"{sev.upper()} - {settings.app.name}", "weight": "Bolder",
         "color": {"critical": "Attention", "warning": "Warning"}.get(sev, "Accent"), "size": "Small"},
        {"type": "TextBlock", "text": incident.get("title_en", ""), "weight": "Bolder", "size": "Medium", "wrap": True},
    ]
    if incident.get("narrative_en"):
        body.append({"type": "TextBlock", "text": incident["narrative_en"], "wrap": True})
    recs = [r.get("action_en", "") for r in (incident.get("recommendations") or [])[:3] if r.get("action_en")]
    if recs:
        body.append({"type": "TextBlock", "text": "\n".join(f"{i}. {r}" for i, r in enumerate(recs, 1)), "wrap": True})
    body.append({"type": "TextBlock", "text": str(incident.get("correlation_key", "")), "isSubtle": True,
                 "size": "Small", "wrap": True})
    return {"type": "message", "attachments": [{
        "contentType": "application/vnd.microsoft.card.adaptive",
        "content": {"$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
                    "type": "AdaptiveCard", "version": "1.4", "body": body}}]}


async def _post(url: str, body: dict[str, Any]) -> str | None:
    try:
        async with httpx.AsyncClient(timeout=10) as client:
            resp = await client.post(url, json=body)
        if resp.status_code >= 400:
            return f"HTTP {resp.status_code}: {resp.text[:200]}"
        return None
    except Exception as exc:  # noqa: BLE001 - a notification failure must never break the collection cycle
        return f"{type(exc).__name__}: {exc}"


async def _send_webhook(url: str, incident: dict[str, Any]) -> str | None:
    text = f"[{str(incident.get('severity', '')).upper()}] {incident.get('title_en', '')}\n{incident.get('narrative_en') or ''}"
    # "text" is a generic field most chat-relay webhooks (Teams/Slack via an
    # incoming-webhook relay, or any internal alerting endpoint) read directly.
    # The full incident is also included for anything that wants structure.
    problem = await _post(url, {"text": text, "incident": incident})
    if problem:
        log.warning("notify_webhook_failed", error=problem)
    return problem


def _send_email(incident: dict[str, Any], recipients: list[str]) -> str | None:
    cfg = settings.notifications
    subject = f"[{settings.app.name}] {str(incident.get('severity', '')).upper()}: {incident.get('title_en', '')}"
    lines = [incident.get("narrative_en") or incident.get("title_en", ""), ""]
    for i, rec in enumerate(incident.get("recommendations") or [], start=1):
        lines.append(f"{i}. {rec.get('action_en', '')}")
    body = "\n".join(lines)

    msg = MIMEText(body, "plain", "utf-8")
    msg["Subject"] = subject
    msg["From"] = cfg.smtp_from or cfg.smtp_user or "farmsight"
    msg["To"] = ", ".join(recipients)

    try:
        with smtplib.SMTP(cfg.smtp_host, cfg.smtp_port, timeout=10) as server:
            if cfg.smtp_use_tls:
                server.starttls()
            if cfg.smtp_user and cfg.smtp_password:
                server.login(cfg.smtp_user, cfg.smtp_password)
            server.sendmail(msg["From"], recipients, msg.as_string())
        return None
    except Exception as exc:  # noqa: BLE001
        log.warning("notify_email_failed", error=str(exc))
        return f"{type(exc).__name__}: {exc}"


async def email_reports(subject: str, body: str, attachments: list[tuple[str, str]]) -> bool:
    """Send scheduled reports to notifications.smtp_to. `attachments` are
    (filename, html) pairs. Returns whether a message was handed to SMTP."""
    cfg = settings.notifications
    recipients = [r.strip() for r in (cfg.smtp_to or "").split(",") if r.strip()]
    if not (cfg.smtp_enabled and cfg.smtp_host and recipients):
        log.info("report_email_skipped", reason="SMTP is not enabled or has no recipients")
        return False
    return await asyncio.to_thread(_send_report_email, subject, body, attachments, recipients)


def _send_report_email(subject: str, body: str, attachments: list[tuple[str, str]],
                       recipients: list[str]) -> bool:
    from email.message import EmailMessage

    cfg = settings.notifications
    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = cfg.smtp_from or cfg.smtp_user or "farmsight"
    msg["To"] = ", ".join(recipients)
    msg.set_content(body)
    for filename, html in attachments:
        msg.add_attachment(html.encode("utf-8"), maintype="text", subtype="html", filename=filename)
    try:
        with smtplib.SMTP(cfg.smtp_host, cfg.smtp_port, timeout=30) as server:
            if cfg.smtp_use_tls:
                server.starttls()
            if cfg.smtp_user and cfg.smtp_password:
                server.login(cfg.smtp_user, cfg.smtp_password)
            server.send_message(msg)
        return True
    except Exception as exc:  # noqa: BLE001
        log.warning("report_email_failed", error=str(exc))
        return False
