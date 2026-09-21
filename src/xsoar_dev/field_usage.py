"""Which alert or incident fields a playbook or an automation reads, and which it sets.

The audit of correlation rules (``scripts/audit_correlation_mappings.py``)
knows what rules *fill*. Nothing knew what is *consumed*: a playbook that reads
``alert.targeteduser`` gets an empty string from every rule that does not map
it, takes the "no user" branch, and looks exactly like a playbook working.

This reads content, not events, and it is evidence rather than proof. What is
recognised, because it is what this platform's content actually does:

Playbooks — every string in the task tree is looked at.

* ``${alert.username}``, ``alert.username``, and the same under ``incident.``
  and ``issue.`` — the three names the platform has had for the same root.
* A "complex" value: ``{"root": "incident", "accessor": "username"}``, or the
  field carried on the root itself (``"root": "incident.labels"``).
* Set by a ``setAlert`` / ``setIncident`` / ``setIssue`` task: each script
  argument is a field, and ``customFields`` is a JSON object of more.
* Set by a task's ``fieldMapping``, which is how a command's output or a data
  collection answer lands on a field.

Automations — the code is matched, not parsed; two of them are JavaScript.

* ``["CustomFields"]["x"]`` and ``.get("CustomFields", {}).get("x")``.
* A variable assigned from something ending in ``CustomFields`` — ``context =
  demisto.incidents()[0]['CustomFields']`` is the house style — and then
  ``context["x"]`` or ``context.get("x")``. The same for a variable holding the
  incident itself, for the fields that are not custom.
* Set by ``executeCommand("setIncident", {...})``: the keys of the literal.

What this cannot see: a field name built at run time, a field read by a pack's
sub-playbook on the caller's behalf, and — on the XSOAR side — anything a
mapper fills, because this key cannot read mappers. A name found here is
checked against the tenant's field catalog by the caller; one that is not a
field is reported as that rather than dropped, since a playbook reading a
field that does not exist is the finding, not the noise.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterator
from dataclasses import dataclass, field
from typing import Any

# The same root under the three names the platform has given it.
ROOTS = ("incident", "alert", "issue")
_ROOT = r"(?:incident|alert|issue)"

# ${alert.username}, alert.username, ${incident.labels.Email/from}. The name
# stops at the first thing a machine name cannot contain.
DOTTED = re.compile(rf"(?<![\w.]){_ROOT}\.([A-Za-z][A-Za-z0-9]*)")

SETTERS = ("setincident", "setalert", "setissue")

# Arguments of the set commands that are not fields.
SETTER_CONTROLS = frozenset({"id", "customfields", "using", "extend-context", "execution-timeout"})

READ = "read"
WRITE = "write"


@dataclass
class Usage:
    """Fields one piece of content touches. Names are lowercased machine names."""

    kind: str  # "playbook" | "automation"
    name: str
    reads: set[str] = field(default_factory=set)
    writes: set[str] = field(default_factory=set)

    def __bool__(self) -> bool:
        return bool(self.reads or self.writes)


def _clean(name: str) -> str:
    return name.strip().lower()


# --------------------------------------------------------------------------
# Playbooks


def _strings(obj: Any) -> Iterator[str]:
    if isinstance(obj, str):
        yield obj
    elif isinstance(obj, dict):
        for value in obj.values():
            yield from _strings(value)
    elif isinstance(obj, list):
        for value in obj:
            yield from _strings(value)


def _complex_reads(obj: Any) -> Iterator[str]:
    """``{"root": "incident", "accessor": "username"}``, wherever it sits."""
    if isinstance(obj, dict):
        root = obj.get("root")
        if isinstance(root, str):
            head, _, rest = root.partition(".")
            if head in ROOTS:
                accessor = rest or str(obj.get("accessor") or "")
                first = re.match(r"[A-Za-z][A-Za-z0-9]*", accessor)
                if first:
                    yield first.group(0)
        for value in obj.values():
            yield from _complex_reads(value)
    elif isinstance(obj, list):
        for value in obj:
            yield from _complex_reads(value)


def _simple(value: Any) -> str:
    """The literal of a script argument, which is ``{"simple": ...}`` or a complex."""
    if isinstance(value, dict):
        return str(value.get("simple") or "")
    return value if isinstance(value, str) else ""


def _task_writes(task: dict) -> Iterator[str]:
    inner = task.get("task") or {}
    script = str(inner.get("scriptName") or inner.get("script") or "").lower()
    if script.rsplit("|", 1)[-1] in SETTERS:
        arguments = task.get("scriptArguments") or task.get("scriptarguments") or {}
        for key, value in arguments.items():
            if key.lower() == "customfields":
                yield from _json_keys(_simple(value))
            elif key.lower() not in SETTER_CONTROLS and value not in (None, "", {}):
                yield key
    for mapping in task.get("fieldMapping") or []:
        if isinstance(mapping, dict) and mapping.get("incidentfield"):
            yield str(mapping["incidentfield"])


def _json_keys(text: str) -> list[str]:
    try:
        parsed = json.loads(text)
    except (TypeError, ValueError):
        return re.findall(r"[\"']([A-Za-z][A-Za-z0-9]*)[\"']\s*:", text or "")
    if isinstance(parsed, list):
        return [k for item in parsed if isinstance(item, dict) for k in item]
    return list(parsed) if isinstance(parsed, dict) else []


def playbook_usage(playbook: dict) -> Usage:
    usage = Usage("playbook", str(playbook.get("name") or playbook.get("id") or "?"))
    tasks = playbook.get("tasks") or {}
    for task in tasks.values() if isinstance(tasks, dict) else tasks:
        if not isinstance(task, dict):
            continue
        usage.writes.update(_clean(name) for name in _task_writes(task))
    body = {"tasks": tasks, "inputs": playbook.get("inputs"), "outputs": playbook.get("outputs")}
    for text in _strings(body):
        usage.reads.update(_clean(name) for name in DOTTED.findall(text))
    usage.reads.update(_clean(name) for name in _complex_reads(body))
    return usage


# --------------------------------------------------------------------------
# Automations

_Q = r"[\"']"
_KEY = rf"{_Q}([A-Za-z][A-Za-z0-9]*){_Q}"

# ["CustomFields"]["x"]   ["CustomFields"].get("x")   .get("CustomFields", {}).get("x")
CUSTOM_READ = re.compile(
    rf"CustomFields{_Q}\s*(?:\]|,\s*\{{\s*\}}\s*\)|\))\s*(?:\[\s*{_KEY}\s*\]|\.get\(\s*{_KEY})"
)

# name = <anything>CustomFields'] / CustomFields", {})   — to the end of the line
CUSTOM_ALIAS = re.compile(
    rf"^\s*([A-Za-z_]\w*)\s*=\s*[^\n#]*CustomFields{_Q}\s*(?:\]|,\s*\{{\s*\}}\s*\)|\))\s*(?:#.*)?$",
    re.M,
)

# name = demisto.incident()  /  demisto.incidents()[0]  /  demisto.alert…
INCIDENT_ALIAS = re.compile(
    r"^\s*([A-Za-z_]\w*)\s*=\s*demisto\.(?:incidents?|alerts?)\(\)\s*(?:\[\s*0\s*\])?\s*(?:#.*)?$",
    re.M,
)

# demisto.incident()["x"], demisto.incidents()[0].get("x")
INCIDENT_READ = re.compile(
    rf"demisto\.(?:incidents?|alerts?)\(\)\s*(?:\[\s*0\s*\])?\s*(?:\[\s*{_KEY}\s*\]|\.get\(\s*{_KEY})"
)

SETTER_CALL = re.compile(rf"{_Q}(?:setIncident|setAlert|setIssue){_Q}\s*,\s*\{{", re.I)


def _alias_reads(script: str, alias: re.Pattern) -> Iterator[str]:
    for name in set(alias.findall(script)):
        use = re.compile(rf"(?<![\w.]){re.escape(name)}\s*(?:\[\s*{_KEY}\s*\]|\.get\(\s*{_KEY})")
        for a, b in use.findall(script):
            yield a or b


def _literal(script: str, start: int) -> str:
    """The dict literal whose ``{`` is just before ``start``, braces balanced."""
    depth, i = 1, start
    while i < len(script) and depth:
        depth += {"{": 1, "}": -1}.get(script[i], 0)
        i += 1
    return script[start : i - 1]


def _top_level_keys(literal: str) -> Iterator[tuple[str, str]]:
    """``(key, the text after its colon)`` for the keys at depth 0 of a dict literal."""
    depth = 0
    for match in re.finditer(rf"[{{}}\[\]()]|{_KEY}\s*:", literal):
        token = match.group(0)
        if token in "{[(":
            depth += 1
        elif token in "}])":
            depth -= 1
        elif depth == 0:
            yield match.group(1), literal[match.end() :]


def _setter_writes(script: str) -> Iterator[str]:
    for call in SETTER_CALL.finditer(script):
        for key, rest in _top_level_keys(_literal(script, call.end())):
            if key.lower() == "customfields":
                opened = rest.find("{")
                if opened >= 0:
                    yield from (k for k, _ in _top_level_keys(_literal(rest, opened + 1)))
            elif key.lower() not in SETTER_CONTROLS:
                yield key


def automation_usage(automation: dict) -> Usage:
    usage = Usage("automation", str(automation.get("name") or automation.get("id") or "?"))
    script = str(automation.get("script") or "")
    if not script:
        return usage
    found = [a or b for a, b in CUSTOM_READ.findall(script)]
    found += [a or b for a, b in INCIDENT_READ.findall(script)]
    found += list(_alias_reads(script, CUSTOM_ALIAS))
    found += list(_alias_reads(script, INCIDENT_ALIAS))
    usage.reads.update(_clean(name) for name in found if name != "CustomFields")
    usage.writes.update(_clean(name) for name in _setter_writes(script))
    return usage


# --------------------------------------------------------------------------
# Putting it together


@dataclass
class FieldUse:
    """Everything that touches one field."""

    name: str
    read_by: list[str] = field(default_factory=list)
    written_by: list[str] = field(default_factory=list)


def by_field(usages: list[Usage]) -> dict[str, FieldUse]:
    found: dict[str, FieldUse] = {}
    for usage in usages:
        label = f"{usage.kind}: {usage.name}"
        for name in sorted(usage.reads):
            found.setdefault(name, FieldUse(name)).read_by.append(label)
        for name in sorted(usage.writes):
            found.setdefault(name, FieldUse(name)).written_by.append(label)
    return found
