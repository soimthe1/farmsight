"""Configuration drift: turning two applicationHost.config snapshots into a
list of settings an administrator would recognise.

The snapshots were already being captured - full body plus SHA-256, on every
change - and never compared. A raw XML diff is not much better than nothing:
it reports that line 412 changed, when the question is "what setting, on what
pool, from what to what".

So this walks the XML into flat, addressable paths and diffs those instead.
A path looks like:

    system.applicationHost/applicationPools/add[DefaultAppPool]/@managedRuntimeVersion

which reduces to "DefaultAppPool: managedRuntimeVersion v4.0 -> v2.0". That is
a sentence someone can act on, and it is stable across reformatting, attribute
reordering and whitespace - none of which are changes, and all of which a
textual diff reports as changes.
"""
from __future__ import annotations

import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from typing import Any

# Elements identified by an attribute rather than position. Without this, a
# pool added at the top of the list shifts every subsequent index and the diff
# claims that every pool changed.
_KEY_ATTRS = ("name", "path", "value", "fileExtension", "verb", "id", "provider")

# Settings worth calling out by name, with what they actually govern. Anything
# not listed still appears in the diff - this only decides what gets promoted
# into the human summary and how loudly.
SIGNIFICANT: dict[str, tuple[str, str]] = {
    "managedRuntimeVersion": ("warning", ".NET runtime version"),
    "managedPipelineMode": ("warning", "Pipeline mode"),
    "identityType": ("critical", "Application pool identity"),
    "userName": ("critical", "Application pool account"),
    "idleTimeout": ("warning", "Idle timeout"),
    "rapidFailProtection": ("critical", "Rapid-fail protection"),
    "privateMemory": ("warning", "Private memory recycle threshold"),
    "requestLimit": ("info", "Request recycle limit"),
    "enable32BitAppOnWin64": ("warning", "32-bit mode"),
    "maxProcesses": ("warning", "Web garden size"),
    "queueLength": ("warning", "Queue length"),
    "startMode": ("info", "Start mode"),
    "bindingInformation": ("critical", "Site binding"),
    "protocol": ("critical", "Binding protocol"),
    "certificateHash": ("critical", "TLS certificate"),
    "sslFlags": ("warning", "TLS flags"),
    "physicalPath": ("warning", "Physical path"),
    "applicationPool": ("warning", "Assigned application pool"),
    "enabled": ("warning", "Enabled"),
    "mode": ("warning", "Mode"),
}


@dataclass
class Change:
    path: str
    setting: str
    entity: str | None
    before: str | None
    after: str | None
    severity: str = "info"
    label: str | None = None

    def describe(self) -> str:
        where = f"{self.entity}: " if self.entity else ""
        what = self.label or self.setting
        if self.before is None:
            return f"{where}{what} set to {self.after}"
        if self.after is None:
            return f"{where}{what} removed (was {self.before})"
        return f"{where}{what} {self.before} -> {self.after}"

    def as_dict(self) -> dict[str, Any]:
        return {"path": self.path, "setting": self.setting, "entity": self.entity,
                "before": self.before, "after": self.after, "severity": self.severity,
                "label": self.label, "summary": self.describe()}


@dataclass
class DriftReport:
    changes: list[Change] = field(default_factory=list)
    parse_error: str | None = None

    @property
    def severity(self) -> str:
        for level in ("critical", "warning"):
            if any(c.severity == level for c in self.changes):
                return level
        return "info"

    def summary(self) -> str:
        if self.parse_error:
            return f"Configuration changed, but could not be parsed: {self.parse_error}"
        if not self.changes:
            return "applicationHost.config changed with no effect on settings"
        ranked = sorted(self.changes,
                        key=lambda c: {"critical": 0, "warning": 1}.get(c.severity, 2))
        head = ranked[0].describe()
        extra = len(self.changes) - 1
        return f"{head}" + (f" (and {extra} other change{'s' if extra > 1 else ''})" if extra else "")


def _tag(element: ET.Element) -> str:
    return element.tag.split("}")[-1]


def _key(element: ET.Element) -> str:
    for attr in _KEY_ATTRS:
        if attr in element.attrib:
            return element.attrib[attr]
    return ""


def flatten(xml: str) -> dict[str, str]:
    """XML to {path: value}, where a path addresses one attribute.

    Keyed by the element's identifying attribute rather than its position, so
    reordering is not mistaken for change.
    """
    root = ET.fromstring(xml)
    flat: dict[str, str] = {}

    def walk(node: ET.Element, prefix: str) -> None:
        seen: dict[str, int] = {}
        for child in node:
            if not isinstance(child.tag, str):
                continue           # comments and processing instructions
            name = _tag(child)
            key = _key(child)
            if key:
                path = f"{prefix}/{name}[{key}]"
            else:
                index = seen.get(name, 0)
                seen[name] = index + 1
                path = f"{prefix}/{name}" + (f"[{index}]" if index else "")
            for attr, value in child.attrib.items():
                flat[f"{path}/@{attr}"] = value
            walk(child, path)

    walk(root, _tag(root))
    return flat


def _entity_of(path: str) -> str | None:
    """The named thing a path belongs to - the pool or site in brackets."""
    for part in reversed(path.split("/")):
        if "[" in part and part.endswith("]"):
            inner = part[part.index("[") + 1:-1]
            if inner and not inner.isdigit():
                return inner
    return None


def compare(before_xml: str, after_xml: str) -> DriftReport:
    """What changed between two snapshots."""
    try:
        before = flatten(before_xml)
        after = flatten(after_xml)
    except ET.ParseError as exc:
        return DriftReport(parse_error=str(exc))

    report = DriftReport()
    for path in sorted(set(before) | set(after)):
        old = before.get(path)
        new = after.get(path)
        if old == new:
            continue
        setting = path.rsplit("/@", 1)[-1]
        severity, label = SIGNIFICANT.get(setting, ("info", None))
        report.changes.append(Change(
            path=path, setting=setting, entity=_entity_of(path),
            before=old, after=new, severity=severity, label=label,
        ))
    return report
