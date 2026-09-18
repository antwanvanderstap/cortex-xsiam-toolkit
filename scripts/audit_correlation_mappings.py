"""Find the alert-field mappings correlation rules are missing, and propose them.

    # the whole tenant: how many rules, how many gaps, which columns need a decision
    python scripts/audit_correlation_mappings.py

    # one rule: what it maps today, what it should add, and the command to add it
    python scripts/audit_correlation_mappings.py --rule 565

    # the convention the proposals are drawn from, as YAML to review and keep
    python scripts/audit_correlation_mappings.py --emit-convention

    # with the reviewed convention deciding the columns the tenant disagrees on
    python scripts/audit_correlation_mappings.py --convention ~/xsiam/alert_fields.yaml

    # the review loop: write the proposals out, approve rows in Excel, check, apply
    python scripts/audit_correlation_mappings.py --csv ~/xsiam/output/mappings.csv
    python scripts/audit_correlation_mappings.py --check-csv ~/xsiam/output/mappings.csv

    # offline, against a saved correlations/get reply
    python scripts/audit_correlation_mappings.py --from-file ~/xsiam/output/rules.json

What a mapping is, and what "missing" means here
------------------------------------------------
A correlation rule's ``alert_fields`` is ``{alert field: query column}``. The
field is the machine name the alert — and, downstream, the XSOAR incident —
carries (``destinationtla``); the column is whatever the rule's author called
it in XQL (``dst_tla``, ``destinationTLA``). It is the XSIAM counterpart of an
incoming mapper, stored per rule, and nothing checks one rule against another.

So the gap is rarely a rule with no mappings. On the tenant this was written
against, 14 of 344 alert-generating rules had none; far more had *some*. The
common case is a rule whose query does the ServiceNow enrichment, computes
``sourceTLA``, ``destinationOwner`` and ``destinationENV``, and then maps four
fields out of twelve. The value is computed on every run and dropped on every
alert. That is what this looks for: a column the query ends with, that the
tenant already has an agreed field for, that this rule does not map.

Where the proposals come from
-----------------------------
Not from a table written here. The tenant's mapped rules are the convention:
every existing ``field <- column`` pair is a vote, columns are compared with
case and punctuation removed (``dst_tla`` and ``dstTLA`` are one column), and a
column proposes a field only when the vote is decisive — ``--min-votes`` rules
and ``--min-share`` of them agreeing. A column named exactly like a field
proposes that field without a vote.

The tenant's alert-field catalog (``xsoar_dev.alert_fields``) comes after the
votes, never before them. Usage cannot propose a field nobody maps yet, so a
column named after such a field — ``User_Name`` and ``username`` — is proposed
from the catalog, with a reason that says so. A column that is only *close* to
a field (``Base_user_name``) is listed as ``undecided`` with the candidates
named, and is never proposed. The catalog also settles whether a field exists:
an existing mapping onto one that does not is reported ``broken``, and
``--check-csv`` turns the same finding into an error. ``--no-catalog`` runs on
votes alone; ``--fields-file`` reads a saved reply instead of the tenant.

Columns the tenant disagrees on are reported, not guessed. ``agent_hostname``
is the destination in 85 rules and the source in 28, and both are right: it
depends on what the rule detects. Those are listed under "needs a decision",
and a reviewed ``--convention`` file is where the decision goes::

    columns:
      sourceapp: sourceapplication     # decide a split vote
      amount: null                     # never propose this column

Mandatory fields
----------------
Some fields every alert has to carry, whatever the rule detects — the ones the
XSOAR side routes or reports on. Name them with ``--require FIELD`` or in the
convention file::

    mandatory:
      - sourcetla
      - destinationtla

A rule that does not map one is flagged: in the summary, by field and by rule;
under ``--rule``; and in the CSV, where a mandatory field the audit can propose
a column for is a ``proposed`` row marked mandatory, and one it cannot is a
``missing`` row with the column left blank for whoever knows the query. A field
mapped to nothing does not count as mapped. A native column under the AUTO
strategy does: the tenant fills those itself. With the catalog loaded, a
mandatory field the tenant does not have is refused outright — a misspelt
requirement would flag every rule, for ever.

What it will not do
-------------------
* **Change or remove an existing mapping.** Proposals are additions to fields
  the rule does not map yet. A mapping someone chose is not second-guessed.
* **Propose native XDR columns on AUTO rules.** Under the AUTO strategy the
  tenant fills host, user and process fields from ``xdr_data`` itself; checked
  against a live alert from an AUTO rule that maps two fields and carries
  eleven. Proposing them would be noise.
* **Write anything.** ``--rule`` prints the ``update_correlation.py`` command
  that applies the additions, by round-trip, dry-run first, with that script's
  guards. Dataset-action rules are skipped entirely: they raise no alert.

The CSV
-------
``--csv`` writes the rules out for review, and is meant to be sent to the
people who own them. Each rule starts with rows about the rule itself —
``name``, ``alert_name``, ``description``, ``alert_description`` and
``enabled`` — with today's value under ``current``; a reviewer types the new
one under ``correction``.
``description`` and ``alert_description`` are there too, with today's text under
``current``. An alert's description (and its name) is a template: ``$column``
is replaced on every alert with that column of the query's output, which is how
"$username was seen accessing $vault" becomes a sentence an analyst can act on.
The row's ``reason`` lists the columns that rule's query ends with, so a
reviewer can see what there is to say; ``--check-csv`` warns about a variable
the query does not end with, since the tenant accepts it and the alert shows
the literal ``$vault``. It is a warning and not an error because the XQL
reader errs toward too little — see below — and on the tenant this was written
against it cannot place about one existing variable in ten.

Then one row per mapping: the ones the rule has (``mapped``), the additions
(``proposed``), the columns waiting on a decision (``undecided``, field left
blank, the tenant's votes or the catalog's candidates in ``reason``), mappings
that carry nothing (``broken``: mapped to no column, or onto a field the tenant
does not have — ``reason`` says which) and mandatory fields with nothing to
propose (``missing``, column left blank).

The ``apply`` column is written empty. A reviewer fills in the blanks they can,
types ``yes`` against what should change, and may add rows of their own;
``mapped`` rows are context and are never applied. What the CSV cannot carry is
a change to the query or to a mapping somebody already chose: the first is not
something to take from a spreadsheet cell unvalidated, and the second is a job
for the console.

The file is an approval, not an instruction to be trusted: it was edited by
hand, possibly days ago, against rules that have since changed. ``--check-csv``
re-reads the tenant and holds every approved row to the same standard as a
proposal — the rule still exists, the alert field exists and is still free, the
column still survives to the end of the query, a correction is well formed and
is still a change — before printing the one ``update_correlation.py --csv``
command that applies the file. This script never writes; that one does, dry run
first. Rule names are tenant data, so the CSV is refused anywhere inside this
repository.

On reading XQL
--------------
The columns a query ends with are derived by walking its stages: ``alter``
adds, ``fields -`` removes, ``comp`` and a plain ``fields`` replace. It is a
reader, not a parser — it does not resolve ``*``, or what a ``join`` brings in
beyond what a later ``alter`` renames. That errs toward proposing too little,
which is the right way round for something that ends in a write to detection
content. Null-source mappings (a field mapped to nothing) are reported too;
those are broken today, whatever the convention says.
"""

from __future__ import annotations

import argparse
import collections
import csv
import difflib
import json
import re
import shlex
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from update_correlation import (  # noqa: E402
    RULE_STATUSES,
    Refused,
    approved_rows,
    csv_changes,
    fetch_rules,
)

from xsoar_dev.alert_fields import Catalog, is_native  # noqa: E402
from xsoar_dev.client import CortexApiError, CortexClient  # noqa: E402
from xsoar_dev.config import load_profile  # noqa: E402

# Only rules with this action raise an alert; the rest write rows to a dataset
# and have no alert for a mapping to land on.
ALERT_ACTION = "ALERTS"

IDENT = r"[A-Za-z_][\w\.]*"

# A native XDR column as it appears in a query: snake_case, at least one
# underscore. Custom alert fields are machine names and never contain one,
# which is what lets the two be told apart without a list of either.
NATIVE_TOKEN = re.compile(r"(?<![\w\.])[a-z]+(?:_[a-z0-9]+)+(?![\w\.])")


# A variable in an alert's name or description: $column, or ${column}. Dots
# join a path (xdm.source.user.username) and never end one, so the full stop
# after "$_time." stays a full stop.
VARIABLE = re.compile(r"\$\{?([A-Za-z_]\w*(?:\.\w+)*)\}?")

# Keys whose text the tenant fills in per alert.
TEMPLATED = ("alert_name", "alert_description")


def norm(name: str) -> str:
    """A column name with case and punctuation removed, for comparing."""
    return re.sub(r"[^a-z0-9]", "", name.lower())


# --------------------------------------------------------------------------
# reading XQL


def strip_comments(query: str) -> str:
    """Drop ``/* */`` and ``//`` comments, leaving ``//`` inside strings alone.

    Rule descriptions quote URLs, and a commented-out ``| alter`` is not a
    column the query ends with.
    """
    query = re.sub(r"/\*.*?\*/", " ", query, flags=re.S)
    out = []
    for line in query.splitlines():
        in_string = False
        cut = len(line)
        for i in range(len(line) - 1):
            if line[i] == '"':
                in_string = not in_string
            elif not in_string and line[i : i + 2] == "//":
                cut = i
                break
        out.append(line[:cut])
    return "\n".join(out)


def split_top(text: str, sep: str) -> list[str]:
    """Split on ``sep`` outside strings and brackets, so a join's subquery
    stays one stage and a function's arguments stay one expression."""
    parts: list[str] = []
    current: list[str] = []
    depth = 0
    in_string = False
    for ch in text:
        if ch == '"':
            in_string = not in_string
        elif not in_string:
            if ch in "([":
                depth += 1
            elif ch in ")]":
                depth -= 1
            elif ch == sep and depth == 0:
                parts.append("".join(current))
                current = []
                continue
        current.append(ch)
    parts.append("".join(current))
    return parts


def output_columns(query: str) -> tuple[list[str], bool, set[str]]:
    """(columns the query defines and ends with, replaced?, dropped).

    ``replaced`` is true once a ``comp`` or a plain ``fields`` has run: from
    there on the dataset's own columns are gone and only what is listed
    survives. ``dropped`` holds normalised names removed with ``fields -``.
    """
    columns: list[str] = []
    dropped: set[str] = set()
    replaced = False

    for stage in split_top(strip_comments(query), "|"):
        match = re.match(r"\s*(\w+)\b(.*)", stage, re.S)
        if not match:
            continue
        keyword, rest = match.group(1).lower(), match.group(2)

        if keyword == "alter":
            for part in split_top(rest, ","):
                named = re.match(rf"\s*({IDENT})\s*=", part)
                if named:
                    columns.append(named.group(1))
                    dropped.discard(norm(named.group(1)))

        elif keyword == "comp":
            halves = re.split(r"\bby\b", rest, flags=re.I)
            survivors = re.findall(rf"\bas\s+({IDENT})", halves[0], flags=re.I)
            if len(halves) > 1:
                group_by = re.split(r"\b(?:addrawdata|span)\b", halves[-1], flags=re.I)[0]
                survivors += [
                    p.strip() for p in split_top(group_by, ",") if re.fullmatch(IDENT, p.strip())
                ]
            columns, replaced = survivors, True

        elif keyword == "fields":
            if rest.strip().startswith("-"):
                gone = {norm(p) for p in split_top(rest.strip()[1:], ",")}
                dropped |= gone
                columns = [c for c in columns if norm(c) not in gone]
            elif "*" not in rest:
                kept = []
                for part in split_top(rest, ","):
                    named = re.match(rf"\s*({IDENT})(?:\s+as\s+({IDENT}))?\s*$", part, flags=re.I)
                    if named:
                        kept.append(named.group(2) or named.group(1))
                columns, replaced = kept, True

    return list(dict.fromkeys(columns)), replaced, dropped


# --------------------------------------------------------------------------
# the convention


def alert_rules(rules: list[dict]) -> list[dict]:
    """Alert-generating rules, one per rule_id — get returns some twice."""
    unique: dict = {}
    for rule in rules:
        if rule.get("action") == ALERT_ACTION:
            unique.setdefault(rule.get("rule_id"), rule)
    return list(unique.values())


def mapped_pairs(rule: dict) -> dict[str, str]:
    """The rule's usable mappings; a null or empty source is not one."""
    return {f: c for f, c in (rule.get("alert_fields") or {}).items() if isinstance(c, str) and c}


def tally(rules: list[dict]) -> tuple[dict[str, collections.Counter], set[str]]:
    """Every existing mapping as a vote: normalised column -> field -> rules."""
    votes: dict[str, collections.Counter] = collections.defaultdict(collections.Counter)
    fields: set[str] = set()
    for rule in rules:
        fields.update(rule.get("alert_fields") or {})
        for field, column in mapped_pairs(rule).items():
            votes[norm(column)][field] += 1
    return votes, fields


def decide(
    votes: dict[str, collections.Counter],
    min_votes: int,
    min_share: float,
    overrides: dict[str, str | None] | None = None,
) -> tuple[dict[str, tuple[str, str]], dict[str, collections.Counter]]:
    """(decided column -> (field, why), undecided column -> its votes).

    An override wins over any vote, and ``None`` bans a column outright —
    it lands in neither dict.
    """
    decided: dict[str, tuple[str, str]] = {}
    undecided: dict[str, collections.Counter] = {}
    for column, counter in votes.items():
        field, count = counter.most_common(1)[0]
        total = sum(counter.values())
        if total >= min_votes and count / total >= min_share:
            decided[column] = (field, f"{count} of {total} rules map it this way")
        elif total >= min_votes:
            undecided[column] = counter
    for column, field in (overrides or {}).items():
        key = norm(column)
        undecided.pop(key, None)
        decided.pop(key, None)
        if field:
            decided[key] = (field, "convention file")
    return decided, undecided


def load_convention(path: Path) -> tuple[dict[str, str | None], list[str]]:
    """(column -> field decisions, mandatory fields) from the convention file."""
    import yaml

    data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    mandatory = data.pop("mandatory", None) or [] if isinstance(data, dict) else []
    columns = data.get("columns", data) or {}
    if not isinstance(columns, dict):
        raise SystemExit(f"{path}: expected a 'columns:' mapping of column -> field")
    if not isinstance(mandatory, list) or not all(isinstance(f, str) for f in mandatory):
        raise SystemExit(f"{path}: expected 'mandatory:' to be a list of alert field names")
    return columns, mandatory


def mandatory_fields(named: list[str], catalog: Catalog | None) -> tuple[str, ...]:
    """The required fields, once each, refused if the tenant has no such field.

    A misspelt requirement would flag every rule on the tenant, for ever.
    """
    fields = tuple(dict.fromkeys(f.strip() for f in named if f.strip()))
    if catalog:
        bad = [text for f in fields for text in catalog.problems(f)[0]]
        if bad:
            raise SystemExit("mandatory fields: " + "; ".join(bad))
    return fields


# --------------------------------------------------------------------------
# the audit


def audit_rule(
    rule: dict,
    decided: dict[str, tuple[str, str]],
    undecided: dict[str, collections.Counter],
    fields: set[str],
    catalog: Catalog | None = None,
    mandatory: tuple[str, ...] = (),
) -> dict:
    """What one rule is missing. Additions only; existing keys are never touched.

    The tenant's own usage is asked first and the catalog last: a column the
    rules disagree on stays a decision even where a field shares its name.
    """
    query = rule.get("xql_query") or ""
    columns, replaced, dropped = output_columns(query)
    existing = rule.get("alert_fields") or {}
    in_use = {norm(c) for c in mapped_pairs(rule).values()}
    by_name = {norm(f): f for f in fields}

    proposals: dict[str, tuple[str, str]] = {}
    needs_decision: dict[str, collections.Counter] = {}
    candidates: dict[str, list[str]] = {}

    for column in columns:
        key = norm(column)
        if key in in_use:
            continue
        if key in by_name:
            field, why = by_name[key], "same name as the alert field"
        elif key in decided:
            field, why = decided[key]
        elif key in undecided:
            needs_decision[column] = undecided[key]
            continue
        elif catalog and catalog.exact(column):
            field = catalog.exact(column).cli_name
            why = "alert field of this name; no rule maps it yet"
        else:
            if catalog:
                near = [f for f in catalog.close(column) if f not in existing]
                if near:
                    candidates[column] = near
            continue
        if field not in existing and field not in proposals:
            proposals[field] = (column, why)

    # Native columns survive only while nothing has replaced the column set,
    # and only matter where the tenant is not already filling them in.
    if not replaced and rule.get("mapping_strategy") != "AUTO":
        native = {f for f in fields if "_" in f and not f.startswith("_")}
        for token in sorted(set(NATIVE_TOKEN.findall(strip_comments(query)))):
            if token not in native or token in existing or token in proposals:
                continue
            if norm(token) in in_use or norm(token) in dropped:
                continue
            proposals[token] = (token, "native column the query reads; CUSTOM strategy")

    # Under AUTO the tenant fills native columns itself, so a mandatory one is
    # met without a mapping. A custom field never is.
    auto = rule.get("mapping_strategy") == "AUTO"
    missing = [f for f in mandatory if f not in mapped_pairs(rule) and not (auto and is_native(f))]

    return {
        "rule_id": rule.get("rule_id"),
        "name": rule.get("name"),
        "is_enabled": rule.get("is_enabled"),
        "mapping_strategy": rule.get("mapping_strategy"),
        "mapped": len(existing),
        "null_sources": sorted(f for f in existing if f not in mapped_pairs(rule)),
        "unknown_fields": sorted(f for f in existing if catalog and catalog.problems(f)[0]),
        "missing_mandatory": missing,
        "unresolved_variables": {
            key: names for key in TEMPLATED if (names := unresolved_variables(rule, rule.get(key)))
        },
        "proposals": proposals,
        "needs_decision": needs_decision,
        "candidates": candidates,
    }


def audit(
    rules: list[dict],
    min_votes: int = 5,
    min_share: float = 0.8,
    overrides: dict[str, str | None] | None = None,
    catalog: Catalog | None = None,
    mandatory: tuple[str, ...] = (),
) -> tuple[list[dict], dict[str, tuple[str, str]], dict[str, collections.Counter]]:
    scoped = alert_rules(rules)
    votes, fields = tally(scoped)
    decided, undecided = decide(votes, min_votes, min_share, overrides)
    fields |= {field for field, _ in decided.values()}
    results = [audit_rule(r, decided, undecided, fields, catalog, mandatory) for r in scoped]
    return results, decided, undecided


# --------------------------------------------------------------------------
# the CSV

CSV_COLUMNS = (
    "rule_id",
    "rule_name",
    "enabled",
    "status",
    "alert_field",
    "xql_column",
    "reason",
    "current",
    "correction",
    "apply",
)

# What the reviewer is told on the rows about the rule itself.
RULE_ROW_HELP = {
    "name": "the rule's name in the console",
    "alert_name": "what its alerts and incidents are called; renaming has reach",
    "description": "what the rule is for, for whoever maintains it",
    "alert_description": "what the analyst reads on each alert",
    "enabled": "true or false",
}


def current_value(rule: dict, status: str) -> str:
    """What a rule-level row's attribute holds today; blank on mapping rows."""
    key = RULE_STATUSES.get(status)
    value = rule.get(key) if key else None
    return "" if value is None else str(value)


def rule_row_reason(status: str, rule: dict) -> str:
    """The help text, and for text the tenant fills in, what it can be filled with."""
    text = RULE_ROW_HELP[status]
    if status not in TEMPLATED:
        return text
    columns, replaced, _ = output_columns(rule.get("xql_query") or "")
    names = [*columns, *([] if replaced else ["_time"])]
    if names:
        text += f"; may use {', '.join('$' + c for c in dict.fromkeys(names))}"
    stale = unresolved_variables(rule, rule.get(RULE_STATUSES[status]))
    if stale:
        text += f"; today {', '.join('$' + n for n in stale)} may not resolve"
    return text


def existing_status(result: dict, field: str) -> tuple[str, str]:
    """(status, reason) for a mapping the rule already has."""
    must = "mandatory; " if field in result["missing_mandatory"] else ""
    if field in result["null_sources"]:
        return "broken", must + "mapped to nothing"
    if field in result["unknown_fields"]:
        return "broken", "no such alert field on the tenant"
    return "mapped", ""


def csv_rows(results: list[dict], rules: list[dict]) -> list[dict]:
    """One row per mapping: what each rule has, should add, and cannot decide."""
    by_id = {r.get("rule_id"): r for r in alert_rules(rules)}
    rows = []
    for result in results:
        source = by_id[result["rule_id"]]
        existing = source.get("alert_fields") or {}
        must = result["missing_mandatory"]
        found = (
            [(status, rule_row_reason(status, source), "", "") for status in RULE_STATUSES]
            + [(*existing_status(result, f), f, c or "") for f, c in existing.items()]
            + [
                ("proposed", ("mandatory; " if f in must else "") + why, f, c)
                for f, (c, why) in result["proposals"].items()
            ]
            + [
                ("missing", "mandatory; not mapped, and no column here suggests itself", f, "")
                for f in must
                if f not in existing and f not in result["proposals"]
            ]
            + [("undecided", votes_text(v), "", c) for c, v in result["needs_decision"].items()]
            + [
                ("undecided", f"no rule maps it; close to {', '.join(near)}", "", c)
                for c, near in result["candidates"].items()
            ]
        )
        for status, reason, field, column in found:
            rows.append(
                {
                    "rule_id": result["rule_id"],
                    "rule_name": result["name"],
                    "enabled": result["is_enabled"],
                    "status": status,
                    "alert_field": field,
                    "xql_column": column,
                    "reason": reason,
                    "current": current_value(source, status),
                    "correction": "",
                    "apply": "",
                }
            )
    return rows


def safe_csv_path(raw: Path) -> Path:
    """Resolve --csv, refusing anywhere inside this repository."""
    out = raw.expanduser().resolve()
    repo = Path(__file__).resolve().parent.parent
    if repo in out.parents:
        raise SystemExit(
            f"refusing to write tenant data inside the repository ({out}).\n"
            "Rule names are tenant data — write outside the working tree, e.g. ~/xsiam/output/"
        )
    out.parent.mkdir(parents=True, exist_ok=True)
    return out


def write_csv(path: Path, rows: list[dict]) -> None:
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=CSV_COLUMNS)
        writer.writeheader()
        writer.writerows(rows)
    path.chmod(0o600)


def column_survives(rule: dict, column: str) -> bool:
    """Can a mapping to ``column`` resolve? Defined and kept, or — while nothing
    has replaced the column set — at least named by the query."""
    query = rule.get("xql_query") or ""
    columns, replaced, dropped = output_columns(query)
    if norm(column) in {norm(c) for c in columns}:
        return True
    if replaced or norm(column) in dropped:
        return False
    return (
        re.search(rf"(?<![\w\.]){re.escape(column)}(?![\w\.])", strip_comments(query)) is not None
    )


def unresolved_variables(rule: dict, text: str) -> list[str]:
    """``$variables`` in ``text`` the rule's query does not end with.

    A system column (``_time``) is there without being named, until a ``comp``
    or a plain ``fields`` replaces the column set.
    """
    _, replaced, _ = output_columns(rule.get("xql_query") or "")
    missing = []
    for name in dict.fromkeys(VARIABLE.findall(text or "")):
        if name.startswith("_") and not replaced:
            continue
        if not column_survives(rule, name):
            missing.append(name)
    return missing


def variable_hint(rule: dict, name: str) -> str:
    columns, _, _ = output_columns(rule.get("xql_query") or "")
    by_norm = {norm(c): c for c in columns}
    near = difflib.get_close_matches(norm(name), list(by_norm), n=2, cutoff=0.75)
    return f" (did you mean {', '.join('$' + by_norm[n] for n in near)}?)" if near else ""


def check_rows(
    approved: list[dict], rules: list[dict], catalog: Catalog | None = None
) -> tuple[list[str], list[str]]:
    """(errors, warnings) for the approved rows, judged against the rules as they are now.

    With a catalog a field either exists or it does not. Without one, the only
    evidence is whether some rule already uses it, and that is only a warning.
    """
    by_id = {str(r.get("rule_id")): r for r in alert_rules(rules)}
    _, known_fields = tally(list(by_id.values()))
    errors: list[str] = []
    warnings: list[str] = []
    taken: set[tuple[str, str]] = set()

    for row in approved:
        rule_id, field, column = row["rule_id"], row["alert_field"], row["xql_column"]
        where = f"rule {rule_id}: {field or '?'} <- {column or '?'}"
        rule = by_id.get(rule_id)
        key = RULE_STATUSES.get(row.get("status", "").lower())
        if key:
            where = f"rule {rule_id}: {row['status'].lower()}"
        if rule is None:
            errors.append(f"{where} — no alert-generating rule with that id")
            continue
        if key:
            errors_, warnings_ = check_correction(rule, key, row, approved)
            errors += [f"{where} — {text}" for text in errors_]
            warnings += [f"{where} — {text}" for text in warnings_]
            continue
        if not field or not column:
            errors.append(f"{where} — approved with a blank field or column")
            continue
        if (rule_id, field) in taken:
            errors.append(f"{where} — {field} is approved twice for this rule")
        taken.add((rule_id, field))
        if mapped_pairs(rule).get(field):
            errors.append(
                f"{where} — already mapped to {mapped_pairs(rule)[field]!r} on the tenant"
            )
        if not column_survives(rule, column):
            errors.append(f"{where} — the query does not end with a column named {column}")
        if catalog:
            field_errors, field_warnings = catalog.problems(field)
            errors += [f"{where} — {text}" for text in field_errors]
            warnings += [f"{where} — {text}" for text in field_warnings]
        elif field not in known_fields:
            warnings.append(f"{where} — no rule uses {field} today; check the alert field exists")
    return errors, warnings


def check_correction(
    rule: dict, key: str, row: dict, approved: list[dict]
) -> tuple[list[str], list[str]]:
    """(errors, warnings) for an approved row about the rule itself."""
    try:
        value = csv_changes([row], row["rule_id"])[key]
        csv_changes(approved, row["rule_id"])
    except Refused as exc:
        return [str(exc)], []
    if value == rule.get(key):
        return [], [f"already {value!r} on the tenant; nothing to change"]
    warnings = []
    if row.get("rule_name") and row["rule_name"] != (rule.get("name") or ""):
        warnings.append(
            f"the rule was called {row['rule_name']!r} when this was exported and is "
            f"{rule.get('name')!r} now; check the correction still applies"
        )
    if key in TEMPLATED:
        for name in unresolved_variables(rule, value):
            warnings.append(
                f"${name} is not a column this rule's query ends with{variable_hint(rule, name)}; "
                "the alert would show it as written"
            )
    if key == "alert_name":
        warnings.append(
            f"renames its alerts {rule.get(key)!r} -> {value!r}; whatever matches on the "
            "old name stops matching"
        )
    return [], warnings


def check_csv(
    path: Path, rules: list[dict], profile: str | None, catalog: Catalog | None = None
) -> int:
    approved = approved_rows(path)
    errors, warnings = check_rows(approved, rules, catalog)
    rule_ids = list(dict.fromkeys(row["rule_id"] for row in approved))
    print(f"{path}: {len(approved)} approved row(s) across {len(rule_ids)} rule(s)\n")
    for line in warnings:
        print(f"  warning  {line}")
    for line in errors:
        print(f"  ERROR    {line}")
    if errors:
        print(f"\n{len(errors)} error(s). Fix the CSV; nothing should be applied from it as it is.")
        return 1
    if not approved:
        print("Nothing is approved. Type yes in the apply column against the rows to add.")
        return 0
    flag = f" --profile {shlex.quote(profile)}" if profile else ""
    apply = f"python scripts/update_correlation.py{flag} --csv {shlex.quote(str(path))}"
    print("\nclean. To see every change it makes, without sending anything:\n")
    print(f"  {apply}")
    print("\nand to make them, stopping at the first rule that fails or does not verify:\n")
    print(f"  {apply} --endpoint /public_api/v1/correlations/insert --commit")
    print(f"\nAdd --rule ID to either for one rule at a time: {', '.join(rule_ids)}")
    return 0


# --------------------------------------------------------------------------
# output


def votes_text(counter: collections.Counter) -> str:
    return ", ".join(f"{field} x{n}" for field, n in counter.most_common(4))


def apply_command(result: dict, profile: str | None) -> str:
    head = "python scripts/update_correlation.py"
    if profile:
        head += f" --profile {shlex.quote(profile)}"
    head += f" --rule {result['rule_id']}"
    flags = [
        f"--add-mapping {shlex.quote(f'{field}={column}')}"
        for field, (column, _) in result["proposals"].items()
    ]
    return " \\\n    ".join([head, *flags])


def print_rule(result: dict, rule: dict, profile: str | None) -> None:
    print(f"rule {result['rule_id']}: {result['name']}")
    print(
        f"  enabled: {result['is_enabled']}   strategy: {result['mapping_strategy']}   "
        f"mapped today: {result['mapped']}\n"
    )
    for field, column in (rule.get("alert_fields") or {}).items():
        print(f"    = {field:30} <- {column}")
    for field, (column, why) in result["proposals"].items():
        print(f"    + {field:30} <- {column:28} {why}")
    for field in result["null_sources"]:
        print(f"    ! {field:30} mapped to nothing — broken today")
    for field in result["unknown_fields"]:
        print(f"    ! {field:30} no such alert field on the tenant — broken today")
    for key, names in result["unresolved_variables"].items():
        shown = ", ".join("$" + n for n in names)
        print(f"    ! {key:30} {shown} — not a column the query ends with")
    for field in result["missing_mandatory"]:
        state = "proposed above" if field in result["proposals"] else "nothing here suggests itself"
        print(f"    ! {field:30} mandatory and not mapped — {state}")
    for column, counter in result["needs_decision"].items():
        print(f"    ? {column:30} tenant disagrees: {votes_text(counter)}")
    for column, near in result["candidates"].items():
        print(f"    ~ {column:30} no rule maps it; close to: {', '.join(near)}")
    if result["proposals"]:
        print("\n  to apply (dry run until --commit):\n")
        print("    " + apply_command(result, profile).replace("\n", "\n    "))


def print_summary(results: list[dict], undecided: dict[str, collections.Counter]) -> None:
    gaps = [r for r in results if r["proposals"]]
    empty = [r for r in results if not r["mapped"]]
    broken = [r for r in results if r["null_sources"]]
    unknown = [r for r in results if r["unknown_fields"]]
    print(f"alert-generating rules      : {len(results)}")
    print(f"  with no mappings at all   : {len(empty)}")
    print(f"  with a field mapped to nothing: {len(broken)}  {[r['rule_id'] for r in broken]}")
    if unknown:
        names = sorted({f for r in unknown for f in r["unknown_fields"]})
        print(f"  mapping a field that does not exist: {len(unknown)}  {', '.join(names)}")
    dangling = [r for r in results if r["unresolved_variables"]]
    if dangling:
        print(
            f"  with a $variable that may not resolve: {len(dangling)}  (see --rule ID, or the CSV)"
        )
    print(
        f"  with additions to propose : {len(gaps)} "
        f"({sum(1 for r in gaps if r['is_enabled'])} enabled), "
        f"{sum(len(r['proposals']) for r in gaps)} mappings\n"
    )

    lacking = [r for r in results if r["missing_mandatory"]]
    if lacking:
        print("mandatory fields not mapped:")
        per_field = collections.Counter(f for r in lacking for f in r["missing_mandatory"])
        for field, n in per_field.most_common():
            rules_ = [r for r in lacking if field in r["missing_mandatory"]]
            fixable = sum(1 for r in rules_ if field in r["proposals"])
            live = sum(1 for r in rules_ if r["is_enabled"])
            print(f"  {field:28} {n:>3} rule(s), {live} enabled; {fixable} have a proposal")
        print(f"\n  rules missing at least one: {len(lacking)} of {len(results)}")
        for r in sorted(lacking, key=lambda r: (-len(r["missing_mandatory"]), r["rule_id"])):
            state = "" if r["is_enabled"] else "  [disabled]"
            print(f"  {r['rule_id']:>5}  {r['name']}{state}")
            print(f"         {', '.join(r['missing_mandatory'])}")
        print()

    print("rules, most additions first:")
    for r in sorted(gaps, key=lambda r: -len(r["proposals"])):
        state = "" if r["is_enabled"] else "  [disabled]"
        print(f"  {r['rule_id']:>5}  +{len(r['proposals']):<2} {r['name']}{state}")
        print(f"         {', '.join(r['proposals'])}")

    waiting = collections.Counter()
    for r in results:
        for column in r["needs_decision"]:
            waiting[norm(column)] += 1
    if waiting:
        print("\nneeds a decision — computed and unmapped, but the tenant disagrees on the field:")
        for column, n in waiting.most_common():
            print(f"  {column:26} in {n:>3} rule(s)   {votes_text(undecided[column])}")
        print("\n  Settle these in a --convention file; --emit-convention prints a starting point.")


def emit_convention(
    decided: dict[str, tuple[str, str]], undecided: dict[str, collections.Counter]
) -> None:
    print("# Alert-field convention, learned from the tenant's mapped correlation rules.")
    print("# column (case and punctuation removed) -> alert field. null = never propose.")
    print("#")
    print("# Fields every alert-generating rule must map; rules without them are flagged.")
    print("# mandatory:")
    print("#   - sourcetla")
    print("columns:")
    for column, (field, why) in sorted(decided.items()):
        print(f"  {column}: {field}    # {why}")
    print("\n  # --- undecided: pick a field, or null. Commented out until someone does. ---")
    for column, counter in sorted(undecided.items()):
        print(f"  # {column}:     # {votes_text(counter)}")


def load_catalog(args: argparse.Namespace, client: CortexClient | None) -> Catalog | None:
    """The alert-field catalog, or None — the audit is still worth running without it.

    A saved rules file is not paired with a live catalog: the two would
    describe different moments, or different tenants.
    """
    if args.no_catalog:
        return None
    if args.fields_file:
        return Catalog.from_reply(json.loads(args.fields_file.read_text(encoding="utf-8")))
    if client is None:
        return None
    try:
        catalog = Catalog.fetch(client)
    except (CortexApiError, ValueError) as exc:
        print(f"alert-field catalog unavailable ({exc}); tenant votes only\n", file=sys.stderr)
        return None
    print(f"catalog: {len(catalog)} alert fields\n", file=sys.stderr)
    return catalog


def main() -> int:
    ap = argparse.ArgumentParser(
        prog="audit_correlation_mappings",
        description="Propose the alert-field mappings correlation rules are missing.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    ap.add_argument("--profile", default=None, help="credentials.yaml profile (default: default)")
    ap.add_argument("--from-file", type=Path, help="a saved correlations/get reply, not the tenant")
    ap.add_argument("--rule", type=int, help="show one rule in full, with the command to fix it")
    ap.add_argument("--convention", type=Path, help="reviewed YAML deciding column -> field")
    ap.add_argument("--emit-convention", action="store_true", help="print the learned convention")
    ap.add_argument("--min-votes", type=int, default=5, help="rules needed to trust a column")
    ap.add_argument("--min-share", type=float, default=0.8, help="agreement needed among them")
    ap.add_argument("--csv", type=Path, metavar="PATH", help="write every mapping for review")
    ap.add_argument("--check-csv", type=Path, metavar="PATH", help="validate a reviewed CSV")
    ap.add_argument(
        "--require",
        action="append",
        default=[],
        metavar="FIELD",
        help="an alert field every rule must map; repeatable, added to the convention's mandatory:",
    )
    ap.add_argument("--fields-file", type=Path, help="a saved incidentfields reply, not the tenant")
    ap.add_argument(
        "--no-catalog", action="store_true", help="skip the alert-field catalog; tenant votes only"
    )
    ap.add_argument("--json", action="store_true", help="print the per-rule results as JSON")
    ap.add_argument(
        "--timeout", type=int, default=120, help="seconds to wait on each tenant request"
    )
    args = ap.parse_args()

    client = None
    if args.from_file:
        rules = json.loads(args.from_file.read_text(encoding="utf-8"))
        rules = rules.get("reply", rules) if isinstance(rules, dict) else rules
        rules = rules.get("objects", rules) if isinstance(rules, dict) else rules
    else:
        profile = load_profile(args.profile)
        print(f"tenant : {profile.public_api_url}", file=sys.stderr)
        print(f"profile: {profile.name}\n", file=sys.stderr)
        client = CortexClient(profile, timeout=args.timeout)
        rules = fetch_rules(client)

    catalog = load_catalog(args, client)
    overrides, listed = load_convention(args.convention) if args.convention else (None, [])
    mandatory = mandatory_fields(listed + args.require, catalog)
    results, decided, undecided = audit(
        rules, args.min_votes, args.min_share, overrides, catalog, mandatory
    )

    if args.emit_convention:
        emit_convention(decided, undecided)
        return 0

    if args.check_csv:
        return check_csv(args.check_csv, rules, args.profile, catalog)

    if args.csv:
        path = safe_csv_path(args.csv)
        rows = csv_rows(results, rules)
        write_csv(path, rows)
        counts = collections.Counter(row["status"] for row in rows)
        print(f"wrote {len(rows)} rows to {path}")
        print("  " + ", ".join(f"{n} {status}" for status, n in counts.most_common()))
        print("\nType yes in the apply column against what should go in, then --check-csv.")
        return 0

    if args.rule is not None:
        hit = next((r for r in results if str(r["rule_id"]) == str(args.rule)), None)
        if hit is None:
            print(f"No alert-generating rule with rule_id {args.rule}.", file=sys.stderr)
            return 2
        source = next(r for r in alert_rules(rules) if str(r.get("rule_id")) == str(args.rule))
        print_rule(hit, source, args.profile)
        return 0

    if args.json:
        print(json.dumps(results, indent=2, default=str))
        return 0

    print_summary(results, undecided)
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Refused as exc:
        print(f"\nrefused: {exc}", file=sys.stderr)
        raise SystemExit(2) from None
