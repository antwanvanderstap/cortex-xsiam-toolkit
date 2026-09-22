"""The mapping ledger: every alert-field mapping decided through this toolkit, and what each fits.

A mapping is a decision — ``Host_Name`` is the Host Name — and one made for
rule 1766 is as true for every other rule whose query ends with ``Host_Name``.
The tenant does not connect them: each rule keeps its own ``alert_fields``,
and a column mapped in one rule proposes nothing in the next. The ledger is
where the decision is kept once it is made, so that:

* **the next audit proposes it.** ``audit_correlation_mappings.py`` reads the
  ledger as decided ``column -> field`` pairs, after the convention file's
  ``columns:``, and a rule that ends with the column and lacks the field gets
  the mapping proposed with the ledger as its reason.
* **the commit that makes it says what else it fits.** After a mapping is
  written, ``update_correlation.py`` lists the other rules on the tenant that
  end with the same column and do not map the field: the same change, waiting
  to be made there.
* **a contradiction is visible.** Two entries mapping one column to two
  fields is a disagreement the ledger reports rather than hides.

The file is JSON, kept in the repository under ``config/`` beside the
convention it extends. It holds field and column names, rule ids and
profile names, never a rule's name or a value.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from datetime import date
from pathlib import Path

from .xql_edit import norm, output_columns, strip_comments

DEFAULT_PATH = Path(__file__).resolve().parents[2] / "config" / "mapping_ledger.json"

VERSION = 1


@dataclass
class Entry:
    """One decision: this column is this field, made on these rules."""

    field: str
    column: str
    decided: str = ""
    reason: str = ""
    rules: dict[str, list[int]] = field(default_factory=dict)  # profile -> rule ids

    @property
    def key(self) -> tuple[str, str]:
        return self.field, norm(self.column)

    def to_json(self) -> dict:
        return {
            "field": self.field,
            "column": self.column,
            "decided": self.decided,
            "reason": self.reason,
            "rules": {k: sorted(v) for k, v in self.rules.items()},
        }

    @classmethod
    def from_json(cls, data: dict) -> Entry:
        return cls(
            field=str(data.get("field") or ""),
            column=str(data.get("column") or ""),
            decided=str(data.get("decided") or ""),
            reason=str(data.get("reason") or ""),
            rules={str(k): [int(i) for i in v] for k, v in (data.get("rules") or {}).items()},
        )


def load(path: Path = DEFAULT_PATH) -> list[Entry]:
    """The ledger's entries; an absent file is an empty ledger."""
    if not path.exists():
        return []
    data = json.loads(path.read_text(encoding="utf-8"))
    entries = [Entry.from_json(e) for e in (data.get("mappings") or [])]
    return [e for e in entries if e.field and e.column]


def save(path: Path, entries: list[Entry]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    body = {"version": VERSION, "mappings": [e.to_json() for e in entries]}
    path.write_text(json.dumps(body, indent=2) + "\n", encoding="utf-8")


def record(
    path: Path,
    field_name: str,
    column: str,
    rule_id: int,
    profile: str,
    reason: str = "",
    today: date | None = None,
) -> tuple[Entry, bool]:
    """Add a mapping to the ledger, or add the rule to the entry that has it.

    Returns the entry and whether it was new. The decision date and reason
    are the first ones recorded; later rules join the entry without changing
    them.
    """
    entries = load(path)
    wanted = (field_name, norm(column))
    hit = next((e for e in entries if e.key == wanted), None)
    new = hit is None
    if hit is None:
        hit = Entry(
            field=field_name,
            column=column,
            decided=(today or date.today()).isoformat(),
            reason=reason,
        )
        entries.append(hit)
    listed = hit.rules.setdefault(profile, [])
    if int(rule_id) not in listed:
        listed.append(int(rule_id))
    save(path, entries)
    return hit, new


def decisions(entries: list[Entry]) -> dict[str, tuple[str, str]]:
    """``{normalised column: (field, why)}`` for the audit's overrides.

    A column two entries map to different fields decides nothing; see
    :func:`conflicts`.
    """
    by_column: dict[str, list[Entry]] = {}
    for entry in entries:
        by_column.setdefault(norm(entry.column), []).append(entry)
    decided = {}
    for column, listed in by_column.items():
        fields = {e.field for e in listed}
        if len(fields) == 1:
            first = listed[0]
            on = sum(len(v) for v in first.rules.values())
            decided[column] = (first.field, f"ledger: decided {first.decided} on {on} rule(s)")
    return decided


def conflicts(entries: list[Entry]) -> list[tuple[str, list[str]]]:
    """(column, fields) where the ledger maps one column to more than one field."""
    by_column: dict[str, set[str]] = {}
    for entry in entries:
        by_column.setdefault(norm(entry.column), set()).add(entry.field)
    return sorted((c, sorted(f)) for c, f in by_column.items() if len(f) > 1)


TOKEN = re.compile(r"(?<![\w\.])[A-Za-z_][\w\.]*(?![\w\.])")


def provides(query: str, column: str) -> bool:
    """Does the query end with ``column``: defined and kept, or — while nothing
    has replaced the column set — named anywhere in it?"""
    columns, replaced, dropped = output_columns(query)
    wanted = norm(column)
    if wanted in {norm(c) for c in columns}:
        return True
    if replaced or wanted in dropped:
        return False
    return any(norm(t) == wanted for t in TOKEN.findall(strip_comments(query)))


def maps_field(rule: dict, field_name: str, also: tuple[str, ...] = ()) -> bool:
    fields = rule.get("alert_fields") or {}
    return any(fields.get(k) for k in (field_name, *also))


def also_fits(
    rules: list[dict],
    field_name: str,
    column: str,
    also: tuple[str, ...] = (),
    skip: int | None = None,
) -> list[dict]:
    """The other alert rules whose query ends with ``column`` and that do not
    map ``field_name`` (under any of its keys): where the same decision applies."""
    found = []
    seen: set = set()
    for rule in rules:
        rid = rule.get("rule_id")
        if rid in seen or rid == skip or rule.get("action") != "ALERTS":
            continue
        seen.add(rid)
        if maps_field(rule, field_name, also):
            continue
        if provides(rule.get("xql_query") or "", column):
            found.append(rule)
    return found
