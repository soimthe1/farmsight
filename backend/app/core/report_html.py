"""Print-ready HTML reports: executive, availability/SLA and security.

Rendered on the server as one self-contained document - inline CSS, inline
SVG, system fonts, no script except an optional print() - so it opens the
same in any browser on an air-gapped network, prints to PDF with correct
Arabic shaping and right-to-left layout, and survives being e-mailed.
Every string from the database goes through esc().
"""
from __future__ import annotations

from datetime import datetime
from html import escape
from typing import Any

L: dict[str, dict[str, str]] = {
    "en": {
        "executive": "Executive summary", "availability": "Availability & SLA report",
        "security": "Security posture report", "period": "Last {days} days",
        "lifecycle": "Support lifecycle report", "product": "Product", "version": "Version",
        "ends": "Support ends", "status": "Status", "advice": "What to do", "where": "Where",
        "eol": "Out of support", "ending": "Ends within a year", "extended": "Extended support only",
        "supported": "Supported", "lifecycle_note": "Dates are Microsoft's published lifecycle dates.",
        "scope": "Scope", "all": "All clusters", "generated": "Generated",
        "nodes": "Servers monitored", "healthy": "Healthy now", "uptime": "Availability",
        "incidents": "Incidents opened", "critical": "Critical", "resolved": "Resolved",
        "mttr": "Mean time to resolve", "minutes": "min", "grade": "Security grade",
        "score": "Score", "checks": "HTTP checks", "check": "Check", "url": "URL",
        "status": "Status", "avg": "Avg response", "p95": "p95 response", "downtime": "Downtime",
        "daily": "Daily availability", "slos": "Service level objectives", "objective": "Objective",
        "actual": "Actual", "budget": "Error budget left", "burn": "Burn rate (1 h)",
        "no_checks": "No HTTP checks are configured.", "no_slos": "No objectives are defined.",
        "top_incidents": "Most significant incidents", "title": "Title", "severity": "Severity",
        "opened": "Opened", "certs": "Certificates expiring within 30 days", "server": "Server",
        "expires": "Expires", "subject": "Certificate", "exceptions": "Top application exceptions",
        "exception": "Exception", "application": "Application", "count": "Occurrences",
        "fleet_summary": "Fleet narrative", "findings": "Findings", "failing": "Failing on",
        "fix": "Fix", "passed": "Passed", "failed": "Failed", "per_server": "Score by server",
        "web": "What users receive (response headers)", "none": "None",
        "met": "Met", "at_risk": "At risk", "breached": "Breached", "no_data": "No data",
        "up": "Up", "degraded": "Degraded", "down": "Down", "pending": "Pending",
        "pass": "Pass", "fail": "Fail", "unknown": "Unknown",
        "info": "Info", "warning": "Warning", "critical_sev": "Critical",
        "footer": "Detection is deterministic: every figure is computed from collected data. "
                  "Narrative text, where present, explains those figures and adds none.",
        "print": "Print / Save as PDF",
    },
    "ar": {
        "executive": "الملخص التنفيذي", "availability": "تقرير التوافر ومستوى الخدمة",
        "security": "تقرير الوضع الأمني", "period": "آخر {days} يومًا",
        "lifecycle": "تقرير دورة حياة الدعم", "product": "المنتج", "version": "الإصدار",
        "ends": "انتهاء الدعم", "status": "الحالة", "advice": "الإجراء المطلوب", "where": "الموقع",
        "eol": "خارج الدعم", "ending": "ينتهي خلال سنة", "extended": "دعم ممتد فقط",
        "supported": "مدعوم", "lifecycle_note": "التواريخ هي تواريخ دورة الحياة المنشورة من Microsoft.",
        "scope": "النطاق", "all": "جميع المجموعات", "generated": "تاريخ الإنشاء",
        "nodes": "الخوادم المراقبة", "healthy": "السليمة الآن", "uptime": "التوافر",
        "incidents": "الحوادث المفتوحة", "critical": "حرجة", "resolved": "المحلولة",
        "mttr": "متوسط زمن الحل", "minutes": "دقيقة", "grade": "التقييم الأمني",
        "score": "الدرجة", "checks": "فحوصات HTTP", "check": "الفحص", "url": "العنوان",
        "status": "الحالة", "avg": "متوسط الاستجابة", "p95": "استجابة p95", "downtime": "مدة التوقف",
        "daily": "التوافر اليومي", "slos": "أهداف مستوى الخدمة", "objective": "الهدف",
        "actual": "الفعلي", "budget": "المتبقي من ميزانية الأخطاء", "burn": "معدل الاستهلاك (ساعة)",
        "no_checks": "لا توجد فحوصات HTTP مُعدّة.", "no_slos": "لا توجد أهداف معرّفة.",
        "top_incidents": "أهم الحوادث", "title": "العنوان", "severity": "الخطورة",
        "opened": "وقت الفتح", "certs": "شهادات تنتهي خلال 30 يومًا", "server": "الخادم",
        "expires": "تاريخ الانتهاء", "subject": "الشهادة", "exceptions": "أكثر استثناءات التطبيقات",
        "exception": "الاستثناء", "application": "التطبيق", "count": "عدد المرات",
        "fleet_summary": "السرد العام", "findings": "النتائج", "failing": "يفشل على",
        "fix": "المعالجة", "passed": "ناجح", "failed": "فاشل", "per_server": "الدرجة حسب الخادم",
        "web": "ما يستلمه المستخدمون (ترويسات الاستجابة)", "none": "لا شيء",
        "met": "متحقق", "at_risk": "معرّض للخطر", "breached": "غير متحقق", "no_data": "لا بيانات",
        "up": "يعمل", "degraded": "متدهور", "down": "متوقف", "pending": "قيد الانتظار",
        "pass": "ناجح", "fail": "فاشل", "unknown": "غير معروف",
        "info": "معلومة", "warning": "تحذير", "critical_sev": "حرج",
        "footer": "الكشف حتمي: كل رقم محسوب من البيانات المجمعة. "
                  "النص السردي، إن وجد، يشرح هذه الأرقام ولا يضيف إليها.",
        "print": "طباعة / حفظ PDF",
    },
}

CSS = """
@page { size: A4; margin: 14mm 12mm; }
* { box-sizing: border-box; }
body { font-family: 'Segoe UI', Tahoma, 'Noto Sans Arabic', Arial, sans-serif; color: #1b2430;
       margin: 0; padding: 24px; font-size: 12.5px; line-height: 1.45; background: #fff; }
header { display: flex; justify-content: space-between; align-items: flex-end;
         border-block-end: 3px solid #0f4c81; padding-block-end: 10px; margin-block-end: 18px; }
h1 { font-size: 22px; margin: 0; color: #0f4c81; }
h2 { font-size: 15px; margin: 22px 0 8px; color: #0f4c81; border-block-end: 1px solid #d6dde6;
     padding-block-end: 4px; break-after: avoid; }
.meta { color: #5b6878; font-size: 11.5px; text-align: end; }
.kpis { display: grid; grid-template-columns: repeat(4, 1fr); gap: 10px; }
.kpi { border: 1px solid #d6dde6; border-radius: 6px; padding: 10px 12px; }
.kpi .v { font-size: 22px; font-weight: 700; }
.kpi .l { color: #5b6878; font-size: 11px; }
table { width: 100%; border-collapse: collapse; margin-block-start: 4px; }
th, td { text-align: start; padding: 5px 6px; border-block-end: 1px solid #e6eaf0; vertical-align: top; }
th { background: #f2f5f9; font-weight: 600; font-size: 11.5px; }
tr { break-inside: avoid; }
.mono { font-family: Consolas, 'Courier New', monospace; font-size: 11px; direction: ltr;
        unicode-bidi: embed; word-break: break-all; }
.pill { display: inline-block; padding: 1px 8px; border-radius: 10px; font-size: 11px; font-weight: 600; }
.ok { background: #e3f4e8; color: #1d6b36; } .warn { background: #fff3d6; color: #8a5a00; }
.crit { background: #fde4e4; color: #a12020; } .info { background: #e3eefc; color: #1f4f8f; } .muted { background: #eef1f5; color: #5b6878; }
.grade { font-size: 40px; font-weight: 800; }
.note { color: #5b6878; }
.narrative { background: #f7f9fc; border-inline-start: 3px solid #0f4c81; padding: 10px 12px; }
footer { margin-block-start: 26px; color: #8592a3; font-size: 10.5px; border-block-start: 1px solid #e6eaf0;
         padding-block-start: 8px; }
.toolbar { position: fixed; inset-block-start: 10px; inset-inline-end: 10px; }
.toolbar button { background: #0f4c81; color: #fff; border: 0; border-radius: 4px; padding: 7px 12px;
                  font: inherit; cursor: pointer; }
@media print { .toolbar { display: none; } body { padding: 0; } }
"""


def esc(value: Any) -> str:
    return escape("" if value is None else str(value))


def _pct(value: float | None, digits: int = 3) -> str:
    return "—" if value is None else f"{value:.{digits}f}%"


def _ms(value: float | None) -> str:
    return "—" if value is None else f"{value:,.0f} ms"


def _date(value: str | None) -> str:
    return (value or "")[:16].replace("T", " ") or "—"


_TONE = {"up": "ok", "met": "ok", "pass": "ok", "degraded": "warn", "at_risk": "warn",
         "warning": "warn", "eol": "crit", "ending": "warn", "extended": "info", "supported": "ok", "down": "crit", "breached": "crit", "fail": "crit", "critical": "crit"}


def _pill(t: dict[str, str], key: str | None) -> str:
    label = t.get("critical_sev" if key == "critical" else (key or ""), key or "—")
    return f'<span class="pill {_TONE.get(key or "", "muted")}">{esc(label)}</span>'


def _bars(daily: list[dict[str, Any]], key: str = "uptime", floor: float = 95.0) -> str:
    """Daily availability as a strip of bars. Anything at or below `floor`
    reaches the bottom, so a 99.5% day and a 100% day are visibly different."""
    if not daily:
        return '<span class="note">—</span>'
    width, height, gap = 6, 26, 2
    parts = []
    for i, d in enumerate(daily):
        v = d.get(key)
        if v is None:
            color, h = "#d6dde6", 4
        else:
            h = max(3, (max(floor, v) - floor) / (100 - floor) * height)
            color = "#2e9e5b" if v >= 99.9 else "#d99a00" if v >= 99 else "#c43c3c"
        parts.append(f'<rect x="{i * (width + gap)}" y="{height - h:.1f}" width="{width}" '
                     f'height="{h:.1f}" fill="{color}"><title>{esc(d.get("date"))}: {_pct(v)}</title></rect>')
    total = len(daily) * (width + gap)
    return (f'<svg width="{total}" height="{height}" viewBox="0 0 {total} {height}" '
            f'style="direction:ltr">{"".join(parts)}</svg>')


def _kpi(value: Any, label: str) -> str:
    return f'<div class="kpi"><div class="v">{esc(value)}</div><div class="l">{esc(label)}</div></div>'


# --------------------------------------------------------------------------- #
def _availability_section(t: dict[str, str], avail: dict[str, Any], slos: list[dict[str, Any]]) -> str:
    rows = []
    for c in avail.get("checks") or []:
        rows.append(
            f"<tr><td><b>{esc(c['name'])}</b><div class='mono'>{esc(c['url'])}</div></td>"
            f"<td>{_pill(t, c['last_status'])}</td><td>{_pct(c['uptime'])}</td>"
            f"<td>{_ms(c['avg_ms'])}</td><td>{_ms(c['p95_ms'])}</td>"
            f"<td>{esc(c['downtime_minutes'])} {esc(t['minutes'])}</td>"
            f"<td>{_bars(c['daily'])}</td></tr>")
    checks_html = (
        f"<table><tr><th>{t['check']}</th><th>{t['status']}</th><th>{t['uptime']}</th><th>{t['avg']}</th>"
        f"<th>{t['p95']}</th><th>{t['downtime']}</th><th>{t['daily']}</th></tr>{''.join(rows)}</table>"
        if rows else f"<p class='note'>{t['no_checks']}</p>")

    srows = []
    for s in slos:
        target = s.get("check") or s.get("site") or "—"
        srows.append(
            f"<tr><td><b>{esc(s['name'])}</b><div class='note'>{esc(target)}</div></td>"
            f"<td>{s['objective_percent']}%</td><td>{_pct(s.get('sli'))}</td>"
            f"<td>{_pct(s.get('budget_remaining_percent'), 1)}</td>"
            f"<td>{esc(s.get('burn_rate_1h') if s.get('burn_rate_1h') is not None else '—')}</td>"
            f"<td>{_pill(t, s.get('status'))}</td></tr>")
    slo_html = (
        f"<table><tr><th>{t['objective']}</th><th>%</th><th>{t['actual']}</th><th>{t['budget']}</th>"
        f"<th>{t['burn']}</th><th>{t['status']}</th></tr>{''.join(srows)}</table>"
        if srows else f"<p class='note'>{t['no_slos']}</p>")
    return f"<h2>{t['checks']}</h2>{checks_html}<h2>{t['slos']}</h2>{slo_html}"


def _security_section(t: dict[str, str], security: dict[str, Any], lang: str, *, full: bool) -> str:
    title_key = "title_ar" if lang == "ar" else "title_en"
    grade = security.get("grade") or "-"
    tone = "ok" if grade in ("A", "B") else "warn" if grade == "C" else "crit"
    head = (f"<div class='kpis'><div class='kpi'><div class='grade pill {tone}'>{esc(grade)}</div>"
            f"<div class='l'>{t['grade']}</div></div>"
            + _kpi(security.get("score") if security.get("score") is not None else "—", t["score"])
            + _kpi(security.get("passed", 0), t["passed"]) + _kpi(security.get("failed", 0), t["failed"])
            + "</div>")
    failing = [f for f in security.get("findings") or [] if f["failing"]]
    if not full:
        failing = failing[:8]
    rows = []
    for f in failing:
        fix = f"<div class='mono'>{esc(f['remediation'])}</div>" if full and f.get("remediation") else ""
        extra = f" +{len(f['failing']) - 8}" if len(f["failing"]) > 8 else ""
        rows.append(f"<tr><td>{_pill(t, f['severity'])}</td><td><b>{esc(f[title_key])}</b>{fix}</td>"
                    f"<td>{esc(', '.join(f['failing'][:8]) + extra)}</td></tr>")
    table = (f"<table><tr><th>{t['severity']}</th><th>{t['findings']}</th><th>{t['failing']}</th></tr>"
             f"{''.join(rows)}</table>" if rows else f"<p class='note'>{t['none']}</p>")
    out = f"{head}<h2>{t['findings']}</h2>{table}"
    if full:
        nrows = "".join(
            f"<tr><td>{esc(n['hostname'])}</td><td>{esc(n.get('os_version'))}</td>"
            f"<td>{esc(n['grade'])}</td><td>{esc(n['score'] if n['score'] is not None else '—')}</td>"
            f"<td>{n['passed']}</td><td>{n['failed']}</td></tr>" for n in security.get("nodes") or [])
        if nrows:
            out += (f"<h2>{t['per_server']}</h2><table><tr><th>{t['server']}</th><th>OS</th>"
                    f"<th>{t['grade']}</th><th>{t['score']}</th><th>{t['passed']}</th><th>{t['failed']}</th>"
                    f"</tr>{nrows}</table>")
    return out


def _executive_section(t: dict[str, str], data: dict[str, Any], lang: str) -> str:
    ex = data["executive"]
    avail = data["availability"]
    sec = data["security"]
    mttr = f"{ex['mttr_minutes']:.0f} {t['minutes']}" if ex.get("mttr_minutes") is not None else "—"
    kpis = ("<div class='kpis'>"
            + _kpi(ex["nodes"], t["nodes"]) + _kpi(ex["healthy"], t["healthy"])
            + _kpi(_pct(avail.get("overall_uptime")), t["uptime"]) + _kpi(sec.get("grade", "-"), t["grade"])
            + _kpi(ex["incidents_opened"], t["incidents"]) + _kpi(ex["incidents_critical"], t["critical"])
            + _kpi(ex["incidents_resolved"], t["resolved"]) + _kpi(mttr, t["mttr"])
            + "</div>")
    narrative = ex.get("fleet_summary_ar" if lang == "ar" else "fleet_summary_en")
    out = kpis
    if narrative:
        out += f"<h2>{t['fleet_summary']}</h2><div class='narrative'>{esc(narrative)}</div>"
    title_key = "title_ar" if lang == "ar" else "title"
    irows = "".join(
        f"<tr><td>{_pill(t, i['severity'])}</td><td>{esc(i.get(title_key) or i['title'])}</td>"
        f"<td>{_date(i['opened_at'])}</td></tr>" for i in ex["top_incidents"])
    if irows:
        out += (f"<h2>{t['top_incidents']}</h2><table><tr><th>{t['severity']}</th><th>{t['title']}</th>"
                f"<th>{t['opened']}</th></tr>{irows}</table>")
    out += _availability_section(t, avail, data["slos"])
    erows = "".join(
        f"<tr><td class='mono'>{esc(g['exception_type'])}</td><td>{esc(g['app_path'])}</td>"
        f"<td>{esc(g['hostname'])}</td><td>{g['in_window']}</td></tr>"
        for g in (data["exceptions"].get("groups") or [])[:10])
    if erows:
        out += (f"<h2>{t['exceptions']}</h2><table><tr><th>{t['exception']}</th><th>{t['application']}</th>"
                f"<th>{t['server']}</th><th>{t['count']}</th></tr>{erows}</table>")
    out += f"<h2>{t['security']}</h2>" + _security_section(t, sec, lang, full=False)
    crows = "".join(f"<tr><td>{esc(c['subject'])}</td><td>{esc(c['hostname'])}</td>"
                    f"<td>{_date(c['not_after'])}</td></tr>" for c in ex["certs_expiring"])
    if crows:
        out += (f"<h2>{t['certs']}</h2><table><tr><th>{t['subject']}</th><th>{t['server']}</th>"
                f"<th>{t['expires']}</th></tr>{crows}</table>")
    return out


def _lifecycle_section(t: dict[str, str], lc: dict[str, Any]) -> str:
    c = lc["counts"]
    head = ("<div class='kpis'>" + _kpi(c.get("eol", 0), t["eol"]) + _kpi(c.get("ending", 0), t["ending"])
            + _kpi(c.get("extended", 0), t["extended"]) + _kpi(c.get("supported", 0), t["supported"]) + "</div>")
    rows = "".join(
        f"<tr><td>{_pill(t, i['status'])}</td><td><b>{esc(i['product'])}</b> {esc(i['version'])}</td>"
        f"<td>{esc(i.get('app') or i['host'])}</td><td>{esc(i['end'])}</td><td>{esc(i['advice'])}</td></tr>"
        for i in lc["items"] if i["status"] != "supported")
    table = (f"<table><tr><th>{t['status']}</th><th>{t['product']}</th><th>{t['where']}</th>"
             f"<th>{t['ends']}</th><th>{t['advice']}</th></tr>{rows}</table>" if rows
             else f"<p class='note'>{t['none']}</p>")
    return f"{head}{table}<p class='note'>{t['lifecycle_note']}</p>"


def render(kind: str, data: dict[str, Any], meta: dict[str, Any]) -> str:
    lang = meta.get("lang", "en")
    t = L["ar" if lang == "ar" else "en"]
    if kind == "executive":
        body = _executive_section(t, data, lang)
    elif kind == "availability":
        body = _availability_section(t, data["availability"], data["slos"])
    elif kind == "lifecycle":
        body = _lifecycle_section(t, data["lifecycle"])
    else:
        body = _security_section(t, data["security"], lang, full=True)

    generated: datetime = meta["generated_at"]
    script = "<script>window.addEventListener('load',()=>setTimeout(()=>window.print(),300))</script>" \
        if meta.get("autoprint") else ""
    return f"""<!DOCTYPE html>
<html lang="{lang}" dir="{'rtl' if lang == 'ar' else 'ltr'}">
<head><meta charset="utf-8"><title>{esc(meta['app_name'])} - {esc(t[kind])}</title>
<style>{CSS}</style></head>
<body>
<div class="toolbar"><button onclick="window.print()">{t['print']}</button></div>
<header>
  <div><div class="note">{esc(meta['app_name'])}</div><h1>{esc(t[kind])}</h1></div>
  <div class="meta">{esc(t['period'].format(days=meta['days']))}<br>
    {esc(t['scope'])}: {esc(meta.get('cluster') or t['all'])}<br>
    {esc(t['generated'])}: {generated.strftime('%Y-%m-%d %H:%M')} UTC</div>
</header>
{body}
<footer>{esc(t['footer'])}</footer>
{script}
</body></html>"""
