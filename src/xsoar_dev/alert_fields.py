"""The tenant's alert-field catalog: which fields exist, and which a column fits.

A correlation rule's ``alert_fields`` names fields by machine name, and nothing
on the write path checks the name. A field that does not exist is accepted and
the value goes nowhere. The only other evidence that a field exists is that
some rule already maps it — which flags every real field nobody has used yet,
and stops flagging a typo the moment one rule carries it.

The catalog is the definition itself. ``/xsoar/public/v1/incidentfields``
answers with every field definition on the tenant; the ``incident_*`` ones are
what an alert can carry (the same reply holds indicator, case, evidence and
relationship fields, which it cannot).

What it is used for, in order of how far it is trusted:

* **Validation.** A custom field either is in the catalog or is not. Native
  XDR columns (``agent_hostname``, ``action_remote_ip``) are not field
  definitions and are never in it; they are recognised by their underscore —
  a machine name never has one — and left alone.
* **Exact proposals.** A query column whose name, case and punctuation
  removed, is a field's machine name or display name. Only among fields a
  correlation rule could sensibly fill: writable, visible, scalar, not one the
  platform owns (``type``, ``severity``, ``owner`` — a column called ``type``
  is not the alert's type), and either associated to every alert type or
  defined on this tenant rather than shipped by a vendor pack.
  ``logpointusername`` exists; it is not where ``user_name`` belongs.
* **Near misses.** A name one typo away, or a column that ends with a field's
  name (``Base_user_name`` and ``username``), is offered as a candidate for a
  person to pick from, and as "did you mean" on a field that does not exist.
  Never applied, and deliberately narrow: on the tenant this was written
  against a looser ratio paired ``roleName`` with ``rulename``, and matching a
  leading name put every ``action_*`` column under ``action``.
"""

from __future__ import annotations

import difflib
import re
from dataclasses import dataclass
from typing import Any

ENDPOINT = "/xsoar/public/v1/incidentfields"

# Definition ids are "<kind>_<cliName>"; only this kind lands on an alert.
ALERT_PREFIX = "incident_"

# Shorter field names than this end too many columns to mean anything.
MIN_CONTAINED = 6

# Types a single query column can fill. A grid wants rows, html and markdown
# want a rendered document, and the rest are set by the platform.
SCALAR_TYPES = frozenset(
    {"shortText", "longText", "number", "boolean", "singleSelect", "multiSelect", "url", "date"}
)


# The write path is the singular of the read path, and takes one definition.
SAVE_ENDPOINT = "/xsoar/public/v1/incidentfield"

# What the server takes as "this is new": any other version is an update of a
# definition that has to exist already.
NEW_VERSION = -1


def norm(name: str) -> str:
    """A name with case and punctuation removed, for comparing."""
    return re.sub(r"[^a-z0-9]", "", name.lower())


def definition(label: str, *, type: str = "shortText", description: str = "") -> dict[str, Any]:
    """The definition of a new alert field, shaped like the ones made in the console.

    The machine name is the display name with case and punctuation removed,
    which is what the console derives and what the audit already looks for:
    ``Local Host`` is ``localhost``. The label goes in both name keys: the
    console shows ``pretty_name`` (see ``Catalog.from_reply``), and the server
    fills it from ``name`` when it is left out, but sending both leaves nothing
    to derive. Associated to every alert type, because a
    correlation rule's alert has whatever type the rule gives it and a field
    tied to some types is silently empty on the rest.
    """
    cli_name = norm(label)
    if not cli_name or not cli_name[0].isalpha():
        raise ValueError(f"{label!r} does not make a machine name; it has to start with a letter")
    if type not in SCALAR_TYPES:
        raise ValueError(f"{type} is not a type one query column can fill: {sorted(SCALAR_TYPES)}")
    return {
        "id": f"{ALERT_PREFIX}{cli_name}",
        "version": NEW_VERSION,
        "cliName": cli_name,
        "name": label,
        "pretty_name": label,
        "type": type,
        "description": description,
        "associatedToAll": True,
        "associatedTypes": None,
        "group": 0,
        "caseInsensitive": True,
        "editForm": True,
        "closeForm": False,
        "required": False,
        "hidden": False,
        "isReadOnly": False,
        "unsearchable": False,
        "useAsKpi": False,
        "locked": False,
        "system": False,
        "content": False,
        # A multiSelect a rule fills has no fixed list of values to pick from.
        "openEnded": type == "multiSelect",
    }


# What a field definition carries that is the field's own, as against what
# the server stamps on it (version, ids, timestamps, pack provenance).
COPIED_KEYS = (
    "cliName",
    "name",
    "pretty_name",
    "type",
    "description",
    "associatedToAll",
    "associatedTypes",
    "selectValues",
    "x2_fields",
    "group",
    "caseInsensitive",
    "editForm",
    "closeForm",
    "required",
    "hidden",
    "isReadOnly",
    "unsearchable",
    "useAsKpi",
    "openEnded",
    "placeholder",
    "validationRegex",
    "columns",
    "defaultRows",
)


def copy_definition(raw: dict[str, Any]) -> dict[str, Any]:
    """A tenant-made field's definition as it can be created on another tenant.

    The field's own properties travel; the server's stamps do not, and
    ``version: -1`` makes it a create. A field a content pack ships is not
    copied — the pack, installed on the other tenant, is where it comes from
    — and is refused so that a vendor field is never re-created as a custom one.
    """
    if raw.get("packID") or raw.get("content"):
        raise ValueError(
            f"{raw.get('cliName')} comes from the {raw.get('packName') or raw.get('packID')} "
            "pack; install the pack on the target instead of copying the field"
        )
    if not raw.get("cliName"):
        raise ValueError("a definition without a cliName")
    body = {k: raw[k] for k in COPIED_KEYS if k in raw}
    body.update(
        {
            "id": f"{ALERT_PREFIX}{raw['cliName']}",
            "version": NEW_VERSION,
            "locked": False,
            "system": False,
            "content": False,
        }
    )
    return body


def create(client: Any, body: dict[str, Any]) -> Any:
    """Send one new definition. The reply is the definition as the tenant stored it."""
    return client.post_json(SAVE_ENDPOINT, body)


def is_native(name: str) -> bool:
    """A native XDR column, not a field definition. Machine names have no underscore."""
    return "_" in name


@dataclass(frozen=True)
class AlertField:
    cli_name: str
    # The name the console shows: the definition's pretty_name.
    name: str
    type: str
    read_only: bool
    system: bool
    hidden: bool
    associated_to_all: bool
    pack: str
    alias_to: str
    # The native XDR column the platform fills this field from, if it does.
    native: str = ""

    @property
    def rule_key(self) -> str:
        """The key a correlation rule's ``alert_fields`` maps this field under.

        The native column where there is one: the console writes
        ``agent_hostname`` for Host Name, and shows a rule keyed ``hostname``
        the bare key instead of the label.
        """
        return self.native or self.cli_name

    @property
    def proposable(self) -> bool:
        """Could a correlation rule sensibly fill this from one column?"""
        return (
            not self.read_only
            and not self.system
            and not self.hidden
            and self.type in SCALAR_TYPES
            and (self.associated_to_all or not self.pack)
        )


class Catalog:
    """Alert-field definitions, by machine name."""

    def __init__(self, fields: list[AlertField]):
        self.fields = {f.cli_name: f for f in fields}
        # Machine name first, so a display name never shadows a real cliName.
        self._by_norm: dict[str, AlertField] = {}
        for field in fields:
            if field.proposable:
                self._by_norm.setdefault(norm(field.cli_name), field)
        for field in fields:
            if field.proposable and field.name:
                self._by_norm.setdefault(norm(field.name), field)

    @classmethod
    def from_reply(cls, reply: Any) -> Catalog:
        """Build from the endpoint's reply: a list of definitions of every kind."""
        if not isinstance(reply, list):
            raise ValueError(f"expected a list of field definitions, got {type(reply).__name__}")
        fields = []
        for raw in reply:
            if not str(raw.get("id") or "").startswith(ALERT_PREFIX) or not raw.get("cliName"):
                continue
            fields.append(
                AlertField(
                    cli_name=raw["cliName"],
                    # The console shows pretty_name. name is the raw internal
                    # name on the platform's own fields (closeNotes for
                    # "Resolution Comment", details for "Description") and
                    # empty on some three hundred more; Hostname's pretty_name
                    # is Host Name. Only a reply that predates pretty_name
                    # falls back to name.
                    name=raw.get("pretty_name") or raw.get("name") or "",
                    type=raw.get("type") or "",
                    read_only=bool(raw.get("isReadOnly")),
                    system=bool(raw.get("system")),
                    hidden=bool(raw.get("hidden")),
                    associated_to_all=bool(raw.get("associatedToAll")),
                    pack=raw.get("packID") or "",
                    alias_to=raw.get("aliasTo") or "",
                    native=raw.get("x2_fields") or "",
                )
            )
        return cls(fields)

    @classmethod
    def fetch(cls, client: Any) -> Catalog:
        return cls.from_reply(client.get(ENDPOINT))

    def __len__(self) -> int:
        return len(self.fields)

    def __contains__(self, name: str) -> bool:
        return name in self.fields

    def named(self, label: str) -> AlertField | None:
        """The field with this machine name or display name, proposable or not.

        What a new field has to be checked against: a hidden or read-only field
        holds its name as firmly as any other.
        """
        key = norm(label)
        return (
            self.fields.get(label)
            or self.fields.get(key)
            or next((f for f in self.fields.values() if norm(f.name) == key), None)
        )

    def canonical(self, name: str) -> str:
        """The field a name ends up on: through an alias, or from a native column.

        ``sourceip`` is an alias of ``localip`` and ``action_local_ip`` is the
        column ``localip`` is filled from, so a rule mapping any of the three
        and a playbook reading any of them are talking about one value. A name
        that is none of these comes back as it was, lowercased.
        """
        if is_native(name):
            return next((f.cli_name for f in self.fields.values() if f.native == name), name)
        seen = set()
        current = name if name in self.fields else name.lower()
        while current in self.fields and self.fields[current].alias_to and current not in seen:
            seen.add(current)
            current = self.fields[current].alias_to
        return current

    def exact(self, column: str) -> AlertField | None:
        """The proposable field this column is named after, if there is one."""
        return self._by_norm.get(norm(column))

    def close(self, name: str, limit: int = 3, cutoff: float = 0.9) -> list[str]:
        """Proposable fields with a similar name, best first. Candidates, not answers."""
        key = norm(name)
        matches = difflib.get_close_matches(key, list(self._by_norm), n=limit, cutoff=cutoff)
        # A qualified spelling of the field: Base_user_name ends with username.
        matches += sorted(
            (
                other
                for other in self._by_norm
                if other != key and len(other) >= MIN_CONTAINED and key.endswith(other)
            ),
            key=len,
            reverse=True,
        )
        found = dict.fromkeys(self._by_norm[m].cli_name for m in matches)
        return list(found)[:limit]

    def problems(self, name: str) -> tuple[list[str], list[str]]:
        """(errors, warnings) about mapping a column onto the field ``name``."""
        if is_native(name):
            return [], []
        field = self.fields.get(name)
        if field is None:
            near = self.close(name)
            hint = f"; did you mean {', '.join(near)}?" if near else ""
            return [f"no alert field named {name} on the tenant{hint}"], []
        warnings = []
        if field.read_only:
            warnings.append(f"{name} is read-only; the tenant may ignore the mapping")
        if field.type not in SCALAR_TYPES:
            warnings.append(f"{name} is a {field.type} field; one column will not fill it")
        if field.alias_to:
            warnings.append(f"{name} is an alias of {field.alias_to}")
        return [], warnings
