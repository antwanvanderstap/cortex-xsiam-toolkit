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

The ledger (``config/mapping_ledger.json``, ``--ledger`` to move it) is the
other source of decisions: every mapping ``update_correlation.py`` has
committed, as ``column -> field``. It comes after the convention file, so a
column the convention decides stays decided that way, and a column the
ledger alone decides is proposed to every rule that ends with it and lacks
the field, with the ledger as the reason. A column the ledger maps to two
fields decides nothing and is reported. The summary ends with the ledger's
cross-check: per entry, how many rules the same decision still fits.

Mandatory fields
----------------
Some fields every alert has to carry, whatever the rule detects — the ones the
XSOAR side routes or reports on. Name them with ``--require FIELD`` or in the
convention file, by machine name or by the name the console shows::

    mandatory:
      - User name
      - field: Host Name
        column: Host_Name                          # what to call it when it has to be added
        look_for: [agent_hostname, sourceHostname]  # what it is called when it is there

``config/correlation_convention.yaml`` is the list this tenant is held to.

A field the platform fills from a native column is mapped under the column's
name, not its machine name: Host Name is ``agent_hostname``, User name is
``actor_effective_username``. That is the key the console writes, and a rule
keyed ``hostname`` shows the bare key in the rule editor instead of the label.
A rule already mapped under either key counts as having the field.

A rule that does not map one is flagged: in the summary, by field and by rule;
under ``--rule``; and in the CSV. There, a field the audit can propose a column
for is a ``proposed`` row marked mandatory; one it cannot is a ``missing`` row,
``xql_column`` blank, with a column under ``recommended`` where there is one and
the reasoning under ``reason``. **The query is never part of the answer.** A
recommendation is a mapping onto a column the query already provides, and
nothing else; where the query provides none, the row says so and the field is
left for whoever owns the query to address later. There are two answers:

* **A column the query already ends with** — ``column``, the field's own name,
  or anything under ``look_for``, first match wins, among the columns its
  ``alter`` stages define and its final ``fields`` stage names (``fields a, b,
  *`` names ``a`` and ``b``). ``sourceAccount`` is probably the user name, and
  somebody who knows the rule should say so.
* **A field of the source itself**, where nothing has replaced the source's
  columns. It is in the output whether or not the query names it, so it maps
  with no query change either. Which field comes from the evidence below.

Failing both, ``recommended`` is blank and ``reason`` says that the query does
not provide a suitable column for the field, and lists what it does end with.
Approving such a row without typing a column is refused by ``--check-csv``; a
column typed in has to be one the query ends with. The XQL that would compute
the value is not suggested in the CSV or under ``--rule``: a mapping review
changes mappings, and a query is changed by its owner, on purpose, somewhere
else. The review page is the one place that says what that owner would have
to change — printed against the row as information, never approvable there
and never in the export (see "The review as a page").

Where a source field comes from, in order: a bare field at least two sibling
rules on the same source already map or copy into a column (``| alter Host_Name
= agent_hostname``); then the convention file's ``sources:`` table of fields
known to hold the value (``agent_hostname`` on endpoint data,
``xdm.source.ipv4`` on the datamodel); then a lone sibling. An expression —
``lowercase(actor_username)``, ``protoPayload -> …`` — is not a field of the
source and is never recommended: mapping it would take a query change.

A CSV row may still carry XQL under ``suggested_xql``, typed by a reviewer.
``--check-csv`` refuses it, and ``update_correlation.py --csv`` refuses to
apply it, unless both are told ``--allow-xql``; that is a decision to change a
query, made out loud, and not part of this review.

A field mapped to nothing does not count as mapped. A native column under the
AUTO strategy does: the tenant fills those itself. A mandatory field the tenant
does not have is kept, and said loudly: the requirement is real, what it needs
first is the field created, and until then every rule is flagged and every flag
says so. Mind the spelling — a misspelt requirement looks exactly like that.

Required of which rules: ATT&CK
-------------------------------
A field required of every rule is flagged on rules it cannot apply to: a GCP
role change has no remote host. A requirement may carry ``when:`` with ATT&CK
``tactics:`` and ``techniques:``; it is then required only of rules whose
``mitre_defs`` name one of them, a parent technique covering its
sub-techniques. A rule with no ATT&CK tags meets no condition, and is reported
as not assessed rather than passed.

``--attack-matrix`` is the evidence for those lists: per tactic, the share of
rules that already carry each mandatory field, conditions ignored. A field most
Lateral Movement rules carry and almost no Persistence rule does is part of
what one looks like and not the other. It shows where a field is present, which
is not quite where it matters — a tactic whose rules all lack a field may need
it most — so the numbers inform the lists and do not write them.

One mapping for every vendor: XDM
---------------------------------
``dataset = okta_sso_raw`` speaks Okta; ``datamodel dataset = okta_sso_raw``
speaks XDM, where the user is ``xdm.source.user.username`` whoever sent the
log. A rule that already reads its dataset through the datamodel is
recommended that path, as a field of its source. One that reads the raw
dataset is not told to switch: that is a rewrite of the query. With
``--xdm-coverage`` (what ``xdm_coverage.py`` measured) the reason on a row the
query cannot serve says whether the dataset is modelled and fills the path,
is modelled but leaves it empty, or has no modeling rule — so that whoever
addresses the query later knows which modeling rule to extend or write. That
list, across the CSV, is the modeling backlog.

Rules that are somebody else's
------------------------------
``--exclude PREFIX``, or ``exclude_rules:`` in the convention file, leaves out
every rule whose name starts with the prefix — vendor-managed content nobody
here edits. Excluded rules are not reported, not counted and not in the CSV.
Their mappings still vote: the tenant's convention is what its rules do, and
that does not depend on who maintains them. ``--rule ID`` on an excluded rule
says it is excluded rather than that it does not exist.

What it will not do
-------------------
* **Change or remove an existing mapping.** Proposals are additions to fields
  the rule does not map yet. A mapping someone chose is not second-guessed.
* **Propose native XDR columns on AUTO rules.** Under the AUTO strategy the
  tenant fills host, user and process fields from ``xdr_data`` itself; checked
  against a live alert from an AUTO rule that maps two fields and carries
  eleven. Proposing them would be noise.
* **Suggest a change to a query.** Every recommendation is a column the query
  already provides. A test holds the CSV and ``--rule`` to that. The page
  additionally *describes* the change a query's owner would have to make on a
  row nothing can be recommended for; a test holds that description out of
  the export.
* **Write anything.** ``--rule`` prints the ``update_correlation.py`` command
  that applies the additions, by round-trip, dry-run first, with that script's
  guards. Dataset-action rules are skipped entirely: they raise no alert.

Where the changes are made
--------------------------
Not on PROD first. ``--check-csv`` ends by printing the workflow: the enabled
rules the CSV changes are copied to DEV with ``sync_correlation.py``, the CSV
is applied there with ``update_correlation.py --profile xsiam_dev``, and what
was tested in DEV is promoted by applying the same CSV to PROD, where the
commit asks for the number of rules to be typed back. A CSV names its rules;
``update_correlation.py`` finds each rule by that name, because the same rule
carries a different ``rule_id`` on each tenant.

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
``mapped`` rows are context and are never applied.

A ``missing`` row the query cannot serve has ``recommended`` blank and says so
under ``reason``. It is written with ``suggested_xql`` empty, and the audit
never fills that column. A reviewer who types one ``| alter Column =
expression`` there is asking for a query change, and both ``--check-csv`` and
``update_correlation.py`` refuse the row unless run with ``--allow-xql``; with
it, the column is added to the query, placed by the query's shape, and mapped,
in one write, and the changed query is run on the tenant before it is
committed. That is the one change to a query a CSV can make, and it is off by
default.

The file is an approval, not an instruction to be trusted: it was edited by
hand, possibly days ago, against rules that have since changed. ``--check-csv``
re-reads the tenant and holds every approved row to the same standard as a
proposal — the rule still exists, the alert field exists and is still free, the
column still survives to the end of the query, a correction is well formed and
is still a change — before printing the one ``update_correlation.py --csv``
command that applies the file. This script never writes; that one does, dry run
first. Rule names are tenant data, so the CSV is refused anywhere inside this
repository.

The review as a page
--------------------
``--html PATH`` writes the same review as one self-contained file to open in a
browser: a card per rule, filters by owner, ATT&CK tactic, dataset and missing
field, the ATT&CK matrix with cells that filter, recommendations accepted with
a click, corrections typed in place with their ``$variables`` checked as they
are typed against that rule's columns. It is a better way to fill the review
in, and nothing more. The page holds no credentials and never reaches a
tenant; what a reviewer decides is kept in that browser until **Export
approvals** downloads it — as this CSV, approved rows only — and that file goes
through ``--check-csv`` and ``update_correlation.py --csv`` like any other.

A mandatory field the query cannot serve is printed with what it would take
to make the mapping work: the ``| alter`` sibling rules on the same source
use, the expression the convention's ``sources:`` table knows, or — with
``--xdm-coverage`` — the modeling-rule work, each ending with the mapping to
add once the column exists. It is addressed to whoever owns the query, with a
Copy button and no checkbox: it cannot be approved, it never reaches the
export, and applying any query change still goes through ``--allow-xql``.

A closed tab loses nothing: every change is saved in the browser as it is made,
and the page says so (or says that it cannot, in a private window, and then
asks before it is closed). The work is stored under the tenant and keyed by
what a row is — rule, status, field, column — so a page generated later carries
it over and names what no longer matches a row. **Save draft** and **Load
draft** move the same thing through a JSON file, for another browser or
machine; that file holds the reviewer's text, so keep it where the CSV is kept.

What is in the repository is the framework:
``scripts/templates/mapping_review.html`` holds presentation and no data. What
is generated holds rule names, users and hosts, so like the CSV it is refused
anywhere inside the repository and written with owner-only permissions. The
template loads nothing from the network — no fonts, no scripts — so the page
works offline and opening it tells nobody; a test holds it to that. Tenant text
is embedded as JSON with ``</`` escaped, so no rule name or description can
close the script element it sits in.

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
import fnmatch
import json
import re
import shlex
import sys
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import NamedTuple

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from update_correlation import (  # noqa: E402
    DEV_PROFILE,
    RULE_STATUSES,
    Refused,
    approved_rows,
    csv_changes,
    fetch_rules,
)

from xsoar_dev import mapping_ledger  # noqa: E402
from xsoar_dev.alert_fields import Catalog, is_native  # noqa: E402
from xsoar_dev.client import CortexApiError, CortexClient  # noqa: E402
from xsoar_dev.config import load_profile  # noqa: E402
from xsoar_dev.xql_edit import (  # noqa: E402, F401
    IDENT,
    XqlEditError,
    add_column,
    norm,
    output_columns,
    parse_alter,
    shape_of,
    source_of,
    split_top,
    strip_comments,
)

# Only rules with this action raise an alert; the rest write rows to a dataset
# and have no alert for a mapping to land on.
ALERT_ACTION = "ALERTS"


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


# --------------------------------------------------------------------------
# reading XQL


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


def maps(rule: dict, need: Requirement) -> bool:
    """Does the rule map this field, under the key the console writes or the machine name?"""
    return any(name in mapped_pairs(rule) for name in (need.field, *need.also))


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


@dataclass(frozen=True)
class Requirement:
    """An alert field every rule must map, and what to recommend where one does not.

    ``column`` is the name to give the column when the query has nothing that
    will do. ``look_for`` is what an existing column is called when it will:
    names, most preferred first, compared with case and punctuation removed.

    ``field`` is the key a rule's ``alert_fields`` takes. For a field the
    platform fills from a native column that is the column's name, not the
    machine name: the console writes ``agent_hostname`` for Host Name and shows
    a rule keyed ``hostname`` the bare key, as a field it does not know.
    ``also`` is the machine name such a rule may carry already.
    """

    field: str
    label: str = ""
    column: str = ""
    look_for: tuple[str, ...] = ()
    exists: bool = True
    tactics: tuple[str, ...] = ()
    techniques: tuple[str, ...] = ()
    also: tuple[str, ...] = ()

    @property
    def conditional(self) -> bool:
        """Required only of rules tagged with one of its tactics or techniques."""
        return bool(self.tactics or self.techniques)


class Convention(NamedTuple):
    """What the convention file says, in the order it grew."""

    columns: dict
    mandatory: list
    exclude: list
    sources: list


def load_convention(path: Path) -> Convention:
    """Column decisions, mandatory fields, excluded prefixes and known sources."""
    import yaml

    data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    mandatory = data.pop("mandatory", None) or [] if isinstance(data, dict) else []
    exclude = data.pop("exclude_rules", None) or [] if isinstance(data, dict) else []
    if isinstance(exclude, str):
        exclude = [exclude]
    if not isinstance(exclude, list) or not all(isinstance(e, str) and e.strip() for e in exclude):
        raise SystemExit(f"{path}: expected 'exclude_rules:' to be a list of rule-name prefixes")
    columns = data.get("columns", data) or {}
    if not isinstance(columns, dict):
        raise SystemExit(f"{path}: expected a 'columns:' mapping of column -> field")
    if not isinstance(mandatory, list) or not all(isinstance(f, (str, dict)) for f in mandatory):
        raise SystemExit(f"{path}: expected 'mandatory:' to be a list of fields")
    sources = data.pop("sources", None) or [] if isinstance(data, dict) else []
    columns = {k: v for k, v in columns.items() if k != "sources"}
    for family in sources:
        if not isinstance(family, dict) or not family.get("match") or not family.get("columns"):
            raise SystemExit(f"{path}: each entry under 'sources:' needs match: and columns:")
        if isinstance(family["match"], str):
            family["match"] = [family["match"]]
        family.setdefault("name", ", ".join(family["match"]))
    return Convention(columns, mandatory, exclude, sources)


def default_column(label: str) -> str:
    """``User name`` -> ``User_Name``: the tenant's newer rules name columns this way."""
    words = re.findall(r"[A-Za-z0-9]+", label)
    return "_".join(w if w.isupper() else w.capitalize() for w in words)


def mandatory_fields(named: list, catalog: Catalog | None) -> tuple[Requirement, ...]:
    """The required fields, once each, resolved against the tenant's catalog.

    An entry is a field's machine name or its display name (``User name``), or
    a mapping with ``field`` and optionally ``column`` and ``look_for``. A field
    the tenant does not have stays on the list, marked: the requirement is
    real, and what it needs first is the field created — every rule is flagged,
    and every flag says so.
    """
    found: dict[str, Requirement] = {}
    for entry in named:
        spec = {"field": entry} if isinstance(entry, str) else dict(entry)
        asked = str(spec.get("field") or "").strip()
        if not asked:
            raise SystemExit(f"mandatory: an entry without a field: {entry!r}")
        hit = None
        if catalog:
            hit = catalog.fields.get(asked) or next(
                (f for f in catalog.fields.values() if norm(f.name) == norm(asked)), None
            )
        field = hit.rule_key if hit else (asked if is_native(asked) else norm(asked))
        # Asked for by label, the convention's spelling stands: "Host Name",
        # where the tenant's definition happens to say "Hostname".
        by_label = bool(hit) and asked != hit.cli_name and norm(asked) == norm(hit.name)
        label = (hit.name if hit and not by_label else "") or str(spec.get("label") or asked)
        look_for = spec.get("look_for") or []
        if isinstance(look_for, str):
            look_for = [look_for]
        when = spec.get("when") or {}
        if not isinstance(when, dict) or set(when) - {"tactics", "techniques"}:
            raise SystemExit(f"mandatory: {asked}: when: takes tactics: and techniques: lists")
        found.setdefault(
            field,
            Requirement(
                field=field,
                label=label,
                also=(hit.cli_name,) if hit and hit.native else (),
                column=str(spec.get("column") or default_column(label)),
                look_for=tuple(look_for),
                exists=bool(hit) or catalog is None or is_native(asked),
                tactics=attack_ids(when.get("tactics"), TACTIC_ID, asked),
                techniques=attack_ids(when.get("techniques"), TECHNIQUE_ID, asked),
            ),
        )
    return tuple(found.values())


TACTIC_ID = re.compile(r"TA\d{4}")
TECHNIQUE_ID = re.compile(r"T\d{4}(?:\.\d{3})?")


def attack_ids(listed: object, shape: re.Pattern, where: str) -> tuple[str, ...]:
    """ATT&CK ids from a ``when:`` list. ``TA0008 - Lateral Movement`` is fine; the
    id is what is kept, and an entry without one is refused rather than ignored —
    a requirement that silently never applies is worse than none."""
    if listed in (None, ""):
        return ()
    ids = []
    for entry in [listed] if isinstance(listed, str) else list(listed):
        found = shape.match(str(entry).strip().upper())
        if not found:
            raise SystemExit(f"mandatory: {where}: {entry!r} is not an ATT&CK id")
        ids.append(found.group(0))
    return tuple(dict.fromkeys(ids))


def attack_of(rule: dict) -> tuple[list[str], list[str]]:
    """(tactic ids, technique ids) a rule is tagged with in ``mitre_defs``."""
    tactics, techniques = [], []
    for tactic, listed in (rule.get("mitre_defs") or {}).items():
        found = TACTIC_ID.match(str(tactic).strip().upper())
        if found:
            tactics.append(found.group(0))
        for technique in listed or []:
            hit = TECHNIQUE_ID.match(str(technique).strip().upper())
            if hit:
                techniques.append(hit.group(0))
    return list(dict.fromkeys(tactics)), list(dict.fromkeys(techniques))


def applies(need: Requirement, rule: dict) -> bool:
    """Is ``need`` required of this rule?

    Unconditional requirements always are. A conditional one is where the rule
    is tagged with one of its tactics, or with one of its techniques — a parent
    technique covers its sub-techniques, so ``T1110`` is met by ``T1110.001``.
    A rule with no ATT&CK tags meets no condition: what it detects is unknown
    here, and the audit reports that instead of guessing.
    """
    if not need.conditional:
        return True
    tactics, techniques = attack_of(rule)
    if set(need.tactics) & set(tactics):
        return True
    return any(
        tagged == wanted or tagged.startswith(wanted + ".")
        for wanted in need.techniques
        for tagged in techniques
    )


def as_requirements(mandatory: tuple) -> tuple[Requirement, ...]:
    return tuple(
        m if isinstance(m, Requirement) else Requirement(field=m, label=m) for m in mandatory
    )


BARE_FIELD = re.compile(rf"^{IDENT}$")

# Sibling rules that must agree before how they compute a value outranks the
# convention's table of known source fields.
MIN_SIBLINGS = 2


def learn_expressions(rules: list[dict]) -> dict[str, dict[str, collections.Counter]]:
    """How the tenant's rules compute each column, per source they read.

    ``{source name: {normalised column: Counter(expression)}}``. An expression
    is kept only if it stands on the source's own fields — one that reads a
    column an earlier ``alter`` made cannot be lifted into another rule — and
    only if it reads a field at all: ``sourceIP = "127.0.0.1"`` is a constant
    somebody needed once, not how the dataset spells an address.
    """
    learned: dict[str, dict[str, collections.Counter]] = collections.defaultdict(
        lambda: collections.defaultdict(collections.Counter)
    )
    for rule in rules:
        query = strip_comments(rule.get("xql_query") or "")
        _, name = source_of(query)
        if not name:
            continue
        defined: set[str] = set()
        for stage in split_top(query, "|"):
            found = re.match(r"\s*alter\b(.*)", stage, re.S | re.I)
            if not found:
                continue
            for part in split_top(found.group(1), ","):
                named = re.match(rf"\s*({IDENT})\s*=\s*(.+)", part, re.S)
                if not named:
                    continue
                column, expression = named.group(1), " ".join(named.group(2).split())
                reads = set(re.findall(IDENT, re.sub(r'"[^"]*"', "", expression)))
                if reads and not reads & defined:
                    learned[name][norm(column)][expression] += 1
                defined.add(column)
    return learned


def family_expression(families: list[dict], rule: dict, need: Requirement) -> tuple[str, str]:
    """(expression, family name) from the convention's ``sources:``, if one matches."""
    kind, name = source_of(rule.get("xql_query") or "")
    for family in families:
        if not any(fnmatch.fnmatch(f"{kind}:{name}".lower(), m.lower()) for m in family["match"]):
            continue
        for key, expression in family["columns"].items():
            if norm(key) in map(norm, (need.field, need.label, *need.also)) and expression:
                return str(expression), family["name"]
    return "", ""


def source_field(
    rule: dict, need: Requirement, learned: dict, families: list[dict]
) -> tuple[str, str]:
    """(bare field of this rule's source that holds ``need``, the evidence for it).

    A field, never an expression: ``agent_hostname`` is in the output of any
    query that has not replaced its columns, ``lowercase(agent_hostname)`` is
    in the output of no query until somebody writes it in. Sibling rules
    first, where at least ``MIN_SIBLINGS`` copy the same field into a column:
    what other rules on the same source do is the tenant's own answer. The
    convention's table of known source fields second. A lone sibling last, as
    better than nothing.
    """
    _, name = source_of(rule.get("xql_query") or "")
    mined = ("", "", 0)
    for wanted in (need.column, need.field, *need.also, *need.look_for):
        seen = learned.get(name, {}).get(norm(wanted))
        bare = [(e, n) for e, n in (seen or {}).items() if BARE_FIELD.match(e)]
        if bare:
            expression, count = max(bare, key=lambda pair: pair[1])
            mined = (expression, f"{count} rule(s) on {name} take {wanted} from it", count)
            break
    # One rule's way of doing it is an anecdote; the table is somebody's decision.
    expression, family = family_expression(families, rule, need)
    if not BARE_FIELD.match(expression):
        expression = ""
    if mined[2] >= MIN_SIBLINGS or (mined[0] and not expression):
        return mined[0], mined[1]
    if expression:
        return expression, f"{family} carries it"
    return "", ""


# How many of the columns a query ends with are named on a row it cannot serve.
LISTED_COLUMNS = 8


def ends_with(query: str) -> str:
    """The columns a query ends with, for a person, or what has replaced them."""
    columns, replaced, _ = output_columns(query)
    if not columns:
        return (
            "only what its last comp or fields stage kept"
            if replaced
            else "no column it names; the source's own columns pass through"
        )
    shown = ", ".join(columns[:LISTED_COLUMNS])
    more = f" and {len(columns) - LISTED_COLUMNS} more" if len(columns) > LISTED_COLUMNS else ""
    return f"{shown}{more}"


def universal_path(families: list[dict], need: Requirement) -> str:
    """The XDM path that holds ``need`` on any modelled dataset, from the convention."""
    for family in families:
        if not any(m.lower().startswith("datamodel:") for m in family["match"]):
            continue
        for key, path in family["columns"].items():
            if norm(key) in map(norm, (need.field, need.label, *need.also)) and str(
                path
            ).startswith("xdm."):
                return str(path)
    return ""


def xdm_state(coverage: dict | None, dataset: str, path: str) -> tuple[str, float]:
    """(``modelled`` / ``not modelled`` / ``no data`` / ``""`` if unmeasured, share filled)."""
    entry = ((coverage or {}).get("datasets") or {}).get(dataset)
    if not entry or not path:
        return "", 0.0
    return entry.get("state", ""), float((entry.get("populated") or {}).get(path, 0))


NOT_PROVIDED = "the query does not provide a suitable column"


def recommend(
    rule: dict,
    need: Requirement,
    learned: dict | None = None,
    families: list[dict] | None = None,
    coverage: dict | None = None,
) -> tuple[str, str]:
    """(column to map ``need`` to — blank where the query provides none, why).

    Two answers, best first, and neither changes the query. A column the query
    already ends with, to be confirmed. Failing that, where nothing has
    replaced the source's columns, a field of the source itself that is known
    to hold the value: it is in the output whether or not the query names it.
    Failing both, no column and a reason that says so — the field is left for
    whoever owns the query, and the XQL that would compute it is not suggested.
    """
    # The column is worth knowing even where the field has yet to be created.
    first = (
        "" if need.exists else f"no alert field named {need.field} on the tenant, create it first; "
    )
    query = rule.get("xql_query") or ""
    columns, replaced, dropped = output_columns(query)
    available = list(columns)
    if not replaced:
        available += [
            token
            for token in dict.fromkeys(NATIVE_TOKEN.findall(strip_comments(query)))
            if norm(token) not in dropped
        ]
    by_norm = {norm(c): c for c in reversed(available)}
    for wanted in (need.column, need.field, *need.also, *need.look_for):
        hit = by_norm.get(norm(wanted))
        if hit:
            return hit, f"{first}the query already ends with {hit}; confirm it is the {need.label}"

    field, evidence = source_field(rule, need, learned or {}, families or [])
    if field and not replaced and norm(field) not in dropped:
        return (
            field,
            f"{first}no query change: {field} is a field of the source ({evidence}); "
            f"confirm it is the {need.label}",
        )

    # Nothing to map without a query change, which is not this review's to
    # make. Say what the query does end with, and — where xdm_coverage.py has
    # measured it — what would make the field universal, for whoever addresses
    # the query later.
    _, name = source_of(query)
    path = universal_path(families or [], need)
    state, share = xdm_state(coverage, name, path)
    later = ""
    if state == "modelled" and share > 0:
        later = f"; XDM: {name} is modelled and {path} holds a value in {share:.0%} of sampled rows"
    elif state == "modelled":
        later = f"; XDM: {name} is modelled but leaves {path} empty, extend its modeling rule"
    elif state == "not modelled":
        later = f"; XDM: {name} has no modeling rule, one filling {path} would make this universal"
    return (
        "",
        f"{first}{NOT_PROVIDED} for the {need.label}; it ends with {ends_with(query)}. "
        f"Left for later: the query is not changed by this review{later}",
    )


def needed_change(
    rule: dict,
    need: Requirement,
    learned: dict | None = None,
    families: list[dict] | None = None,
    coverage: dict | None = None,
) -> dict:
    """What it would take to make ``need`` mappable: ``{"text": ..., "xql": ...}``.

    Printed on the review page against a row the query cannot serve, for
    whoever owns the query. It is information, not a recommendation: nothing
    on the page approves it, the export never carries it, and applying any
    query change still goes through ``--allow-xql``. Best evidence first —
    how sibling rules on the same source compute the value, the convention's
    ``sources:`` table, then what ``xdm_coverage.py`` measured. ``xql`` is the
    one ``| alter`` the evidence spells out, or empty where the change is not
    an alter (a stage to carry a field through, a modeling rule to write).
    """
    query = rule.get("xql_query") or ""
    _, name = source_of(query)
    column = need.column or default_column(need.label or need.field)
    then = f"then map {need.field} <- {column}"

    def carry(field: str, evidence: str) -> dict:
        return {
            "text": f"{field} is a field of the source ({evidence}), but this query does "
            f"not keep it to the end: carry {field} through the last comp or fields "
            f"stage, then map {need.field} <- {field}",
            "xql": "",
        }

    # The tenant's own rules on this source show the expression.
    for wanted in (need.column, need.field, *need.also, *need.look_for):
        seen = (learned or {}).get(name, {}).get(norm(wanted))
        if not seen:
            continue
        expression, count = max(seen.items(), key=lambda pair: pair[1])
        evidence = f"{count} rule(s) on {name} compute {wanted} as {expression}"
        if BARE_FIELD.match(expression):
            return carry(expression, evidence)
        return {
            "text": f"add the column to the query ({evidence}), {then}",
            "xql": f"| alter {column} = {expression}",
        }

    # The convention's table of known source fields.
    expression, family = family_expression(families or [], rule, need)
    if expression and BARE_FIELD.match(expression):
        return carry(expression, f"{family} carries it")
    if expression:
        return {
            "text": f"add the column to the query ({family} spells the {need.label} "
            f"{expression}), {then}",
            "xql": f"| alter {column} = {expression}",
        }

    # What xdm_coverage.py measured, phrased as the change it implies.
    path = universal_path(families or [], need)
    state, share = xdm_state(coverage, name, path)
    if state == "modelled" and share > 0:
        return {
            "text": f"{name} is modelled and {path} holds a value in {share:.0%} of "
            f"sampled rows: read the dataset through the datamodel — {path} is then a "
            f"field of the source — then map {need.field} <- {path}",
            "xql": f"datamodel dataset = {name}",
        }
    if state == "modelled":
        return {
            "text": f"{name} is modelled but leaves {path} empty: extend its modeling "
            f"rule to fill {path}, read the dataset through the datamodel, {then}",
            "xql": "",
        }
    if state == "not modelled":
        return {
            "text": f"{name} has no modeling rule: one filling {path} would serve every "
            f"rule on the dataset; read it through the datamodel, {then}",
            "xql": "",
        }

    where = f" on {name}" if name else ""
    return {
        "text": f"no sibling rule or convention entry shows where the {need.label} comes "
        f"from{where}; the query owner has to find the value and add a column holding "
        f"it, {then}",
        "xql": "",
    }


def known_source_fields(rule: dict, learned: dict, families: list[dict]) -> set[str]:
    """Bare fields known to exist on this rule's source, normalised."""
    _, name = source_of(rule.get("xql_query") or "")
    known = {
        norm(expression)
        for seen in learned.get(name, {}).values()
        for expression in seen
        if BARE_FIELD.match(expression)
    }
    kind, _ = source_of(rule.get("xql_query") or "")
    for family in families:
        if any(fnmatch.fnmatch(f"{kind}:{name}".lower(), m.lower()) for m in family["match"]):
            known |= {norm(str(e)) for e in family["columns"].values() if BARE_FIELD.match(str(e))}
    return known


# --------------------------------------------------------------------------
# the audit


def audit_rule(
    rule: dict,
    decided: dict[str, tuple[str, str]],
    undecided: dict[str, collections.Counter],
    fields: set[str],
    catalog: Catalog | None = None,
    mandatory: tuple = (),
    learned: dict | None = None,
    families: list[dict] | None = None,
    coverage: dict | None = None,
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
            field = catalog.exact(column).rule_key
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
    needs = [
        need
        for need in as_requirements(mandatory)
        if applies(need, rule) and not maps(rule, need) and not (auto and is_native(need.field))
    ]
    missing = [need.field for need in needs]
    recommended = {
        need.field: (
            proposals[need.field]
            if need.field in proposals
            else recommend(rule, need, learned, families, coverage)
        )
        for need in needs
    }
    # For the fields nothing can be recommended for: what the query's owner
    # would have to change. Page-only — never a proposal, never in the CSV.
    needed = {
        need.field: needed_change(rule, need, learned, families, coverage)
        for need in needs
        if not recommended[need.field][0]
    }

    return {
        "rule_id": rule.get("rule_id"),
        "name": rule.get("name"),
        "is_enabled": rule.get("is_enabled"),
        "mapping_strategy": rule.get("mapping_strategy"),
        "mapped": len(existing),
        "null_sources": sorted(f for f in existing if f not in mapped_pairs(rule)),
        "unknown_fields": sorted(f for f in existing if catalog and catalog.problems(f)[0]),
        "missing_mandatory": missing,
        "recommended": recommended,
        "needed": needed,
        "attack": dict(zip(("tactics", "techniques"), attack_of(rule), strict=True)),
        "unassessed": sorted(
            need.field
            for need in as_requirements(mandatory)
            if need.conditional and not rule.get("mitre_defs")
        ),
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
    mandatory: tuple = (),
    exclude: tuple[str, ...] = (),
    families: list[dict] | None = None,
    coverage: dict | None = None,
) -> tuple[list[dict], dict[str, tuple[str, str]], dict[str, collections.Counter]]:
    """Audit every alert-generating rule whose name no ``exclude`` prefix matches.

    An excluded rule is not reported on, but its mappings still vote: leaving a
    rule to somebody else does not make how it maps ``sourceAccount`` any less
    a fact about the tenant's convention.
    """
    scoped = alert_rules(rules)
    votes, fields = tally(scoped)
    decided, undecided = decide(votes, min_votes, min_share, overrides)
    fields |= {field for field, _ in decided.values()}
    learned = learn_expressions(scoped) if mandatory else {}
    results = [
        audit_rule(r, decided, undecided, fields, catalog, mandatory, learned, families, coverage)
        for r in scoped
        if not is_excluded(r, exclude)
    ]
    return results, decided, undecided


def carries(rule: dict, need: Requirement, learned: dict, families: list[dict]) -> bool:
    """Does the rule already hold this value — mapped, or mappable with no query change?"""
    return maps(rule, need) or bool(recommend(rule, need, learned, families)[0])


def attack_matrix(
    rules: list[dict],
    mandatory: tuple,
    families: list[dict] | None = None,
    exclude: tuple[str, ...] = (),
) -> tuple[list[Requirement], dict[str, dict]]:
    """Per ATT&CK tactic: how many rules, and how many of them carry each field.

    Every requirement is measured against every rule, conditions ignored: the
    point is to see where a field is already present, which is the evidence for
    where it is relevant. A rule under three tactics counts under each.
    """
    needs = list(as_requirements(mandatory))
    scoped = [r for r in alert_rules(rules) if not is_excluded(r, exclude)]
    learned = learn_expressions(alert_rules(rules))
    matrix: dict[str, dict] = {}
    for rule in scoped:
        named = [str(t).strip() for t in (rule.get("mitre_defs") or {})] or ["(no ATT&CK tags)"]
        have = {need.field for need in needs if carries(rule, need, learned, families or [])}
        for tactic in named:
            row = matrix.setdefault(tactic, {"rules": 0, "carry": collections.Counter()})
            row["rules"] += 1
            row["carry"].update(have)
    return needs, matrix


def print_attack_matrix(needs: list[Requirement], matrix: dict[str, dict]) -> None:
    print("Share of each tactic's rules that already carry the field — mapped today, or")
    print("mappable with no query change. High where a field is part of what the tactic")
    print("looks like; low where it is absent from the data or irrelevant to it.\n")
    heads = [need.label or need.field for need in needs]
    print(f"  {'tactic':34} {'rules':>5}  " + "  ".join(f"{h[:13]:>13}" for h in heads))
    for tactic, row in sorted(matrix.items(), key=lambda kv: -kv[1]["rules"]):
        cells = [f"{round(100 * row['carry'][need.field] / row['rules']):>12}%" for need in needs]
        print(f"  {tactic[:34]:34} {row['rules']:>5}  " + "  ".join(cells))
    print("\n  The numbers are evidence; the when: lists in the convention file are the decision.")


def ledger_overrides(
    entries: list[mapping_ledger.Entry], convention: dict | None
) -> dict[str, str | None]:
    """The convention's ``columns:`` with the ledger's decisions under it."""
    merged: dict = {}
    for column, (field, _why) in mapping_ledger.decisions(entries).items():
        merged[column] = field
    for column, field in (convention or {}).items():
        merged[norm(column)] = field
    return merged


def ledger_check(entries: list[mapping_ledger.Entry], rules: list[dict], exclude: tuple) -> list:
    """(entry, rules it still fits) for every ledger entry, most first."""
    scoped = [r for r in alert_rules(rules) if not is_excluded(r, exclude)]
    found = []
    for entry in entries:
        fits = mapping_ledger.also_fits(scoped, entry.field, entry.column)
        found.append((entry, fits))
    return sorted(found, key=lambda pair: -len(pair[1]))


def print_ledger_check(checked: list, conflicts: list) -> None:
    if not checked and not conflicts:
        return
    print("\nthe ledger's decisions, and how many rules each still fits:")
    for entry, fits in checked:
        ids = ", ".join(str(r.get("rule_id")) for r in fits[:12])
        more = " …" if len(fits) > 12 else ""
        head = f"  {entry.field:28} <- {entry.column:24} decided {entry.decided};"
        print(f"{head} fits {len(fits):>3} more rule(s) {ids}{more}")
    for column, fields in conflicts:
        names = " and ".join(fields)
        print(f"  ! {column}: the ledger maps it to {names}; decide it in the convention")


def is_excluded(rule: dict, prefixes: tuple[str, ...]) -> bool:
    """Does the rule's name start with one of ``prefixes``? Case is ignored."""
    name = (rule.get("name") or "").strip().lower()
    return any(name.startswith(p.strip().lower()) for p in prefixes if p.strip())


# --------------------------------------------------------------------------
# the CSV

CSV_COLUMNS = (
    "rule_id",
    "rule_name",
    "enabled",
    "status",
    "alert_field",
    "xql_column",
    "recommended",
    "suggested_xql",
    "reason",
    "current",
    "correction",
    "apply",
)

# Rules listed under a summary heading before it defers to the CSV.
SUMMARY_RULES = 20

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


def recommended_for(result: dict, status: str, field: str) -> str:
    """The column to map a mandatory field to, on the rows that are about one."""
    if status in ("missing", "proposed", "broken") and field in result["recommended"]:
        return result["recommended"][field][0]
    return ""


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
                ("missing", "mandatory; " + result["recommended"][f][1], f, "")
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
                    "recommended": recommended_for(result, status, field),
                    # Never written by the audit: a query change is not a
                    # recommendation this review makes. See --allow-xql.
                    "suggested_xql": "",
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


# --------------------------------------------------------------------------
# the review page

REVIEW_TEMPLATE = Path(__file__).resolve().parent / "templates" / "mapping_review.html"
REVIEW_TOKEN = "__REVIEW_DATA__"


def field_labels(keys: set[str], mandatory: tuple, catalog: Catalog | None) -> dict[str, str]:
    """The name the console shows for each key a rule's ``alert_fields`` uses.

    The convention's spelling of a mandatory field comes first ("Host Name",
    where the tenant's definition says "Hostname"); then the catalog, by
    machine name or by the native column a field is filled from. A key that
    is neither is left out, and the page shows the key.
    """
    labels: dict[str, str] = {}
    for need in as_requirements(mandatory):
        if need.label and need.label != need.field:
            labels[need.field] = need.label
            for other in need.also:
                labels.setdefault(other, need.label)
    for key in keys:
        if key in labels or not catalog:
            continue
        field = catalog.fields.get(catalog.canonical(key)) if key else None
        if field and field.name and field.name != key:
            labels[key] = field.name
    return labels


def review_data(
    results: list[dict],
    rules: list[dict],
    mandatory: tuple,
    matrix: dict,
    meta: dict,
    catalog: Catalog | None = None,
) -> dict:
    """Everything the review page shows: the CSV's rows, grouped by rule, with
    what a card needs around them. The rows are the CSV's rows exactly, so what
    the page exports is what --check-csv already knows how to read."""
    by_id = {r.get("rule_id"): r for r in alert_rules(rules)}
    grouped: dict = collections.defaultdict(list)
    keys: set[str] = set()
    for row in csv_rows(results, rules):
        keys.add(row["alert_field"])
        grouped[row["rule_id"]].append(
            {k: v for k, v in row.items() if k not in ("rule_id", "rule_name", "enabled", "apply")}
        )
    cards = []
    for result in results:
        source = by_id[result["rule_id"]]
        query = source.get("xql_query") or ""
        columns, replaced, _ = output_columns(query)
        cards.append(
            {
                "id": result["rule_id"],
                "name": result["name"] or "",
                "enabled": bool(result["is_enabled"]),
                "dataset": source_of(query)[1],
                "shape": shape_of(query),
                "tactics": [str(t).strip() for t in (source.get("mitre_defs") or {})],
                "techniques": [
                    str(t).strip()
                    for listed in (source.get("mitre_defs") or {}).values()
                    for t in listed
                ],
                "may_use": list(dict.fromkeys([*columns, *([] if replaced else ["_time"])])),
                # Beside the rows, not in them: the rows are the CSV's rows
                # exactly, and the export must stay free of query changes.
                "needed": result["needed"],
                "rows": grouped[result["rule_id"]],
            }
        )
    return {
        "meta": meta,
        "columns": list(CSV_COLUMNS),
        "fields": [
            {"field": n.field, "label": n.label or n.field, "exists": n.exists}
            for n in as_requirements(mandatory)
        ],
        "labels": field_labels(keys, mandatory, catalog),
        "matrix": {
            tactic: {"rules": row["rules"], "carry": dict(row["carry"])}
            for tactic, row in matrix.items()
        },
        "rules": cards,
    }


def write_review(path: Path, data: dict) -> None:
    """Fill the template's one token with ``data`` and write the page.

    ``</`` is escaped so that no rule name or description can close the script
    element it is embedded in; ``<!--`` likewise. The page reads it back as the
    same text.
    """
    template = REVIEW_TEMPLATE.read_text(encoding="utf-8")
    if template.count(REVIEW_TOKEN) != 1:
        raise SystemExit(f"{REVIEW_TEMPLATE}: expected {REVIEW_TOKEN} exactly once")
    payload = json.dumps(data, default=str, ensure_ascii=False)
    payload = payload.replace("</", "<\\/").replace("<!--", "<\\!--")
    payload = payload.replace("\u2028", "\\u2028").replace("\u2029", "\\u2029")
    path.write_text(template.replace(REVIEW_TOKEN, payload), encoding="utf-8")
    path.chmod(0o600)


def column_survives(rule: dict, column: str, known: set[str] | None = None) -> bool:
    """Can a mapping to ``column`` resolve? Defined and kept, or — while nothing
    has replaced the column set — named by the query, or ``known`` to be a field
    of the source it reads."""
    query = rule.get("xql_query") or ""
    columns, replaced, dropped = output_columns(query)
    if norm(column) in {norm(c) for c in columns}:
        return True
    if replaced or norm(column) in dropped:
        return False
    if known and norm(column) in known:
        return True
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
    approved: list[dict],
    rules: list[dict],
    catalog: Catalog | None = None,
    families: list[dict] | None = None,
    allow_xql: bool = False,
) -> tuple[list[str], list[str]]:
    """(errors, warnings) for the approved rows, judged against the rules as they are now.

    With a catalog a field either exists or it does not. Without one, the only
    evidence is whether some rule already uses it, and that is only a warning.
    A row carrying XQL is an error unless ``allow_xql``: this review does not
    change queries.
    """
    by_id = {str(r.get("rule_id")): r for r in alert_rules(rules)}
    _, known_fields = tally(list(by_id.values()))
    learned = learn_expressions(list(by_id.values()))
    # Each rule's query as it will stand once the XQL approved so far is in it:
    # a mapping is judged against what the rule will compute, not what it does.
    working: dict[str, str] = {}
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
        if field and not column and row.get("recommended"):
            errors.append(
                f"{where} — approved with no column. If {row['recommended']} is right, copy it "
                "from recommended into xql_column; the query must end with it"
            )
            continue
        if field and not column and NOT_PROVIDED in row.get("reason", ""):
            errors.append(
                f"{where} — approved, but the query provides no suitable column for {field}; "
                "leave the row unapproved and address the query later"
            )
            continue
        if not field or not column:
            errors.append(f"{where} — approved with a blank field or column")
            continue
        if row.get("suggested_xql") and not allow_xql:
            errors.append(
                f"{where} — carries XQL ({row['suggested_xql'].strip()}); this review does not "
                "change queries. Clear suggested_xql, or run with --allow-xql to change the query "
                "on purpose"
            )
            continue
        if (rule_id, field) in taken:
            errors.append(f"{where} — {field} is approved twice for this rule")
        taken.add((rule_id, field))
        if mapped_pairs(rule).get(field):
            errors.append(
                f"{where} — already mapped to {mapped_pairs(rule)[field]!r} on the tenant"
            )
        rule = {**rule, "xql_query": working.get(rule_id, rule.get("xql_query") or "")}
        known = known_source_fields(rule, learned, families or [])
        xql = row.get("suggested_xql", "")
        if xql and not column_survives(rule, column, known):
            try:
                rule["xql_query"] = working[rule_id] = approved_xql(rule["xql_query"], column, xql)
                warnings.append(
                    f"{where} — changes the query: adds {xql.split('   -- ')[0].strip()}"
                )
            except XqlEditError as exc:
                errors.append(f"{where} — the XQL cannot be applied: {exc}")
                continue
        if not column_survives(rule, column, known):
            errors.append(f"{where} — the query does not end with a column named {column}")
        if catalog:
            field_errors, field_warnings = catalog.problems(field)
            errors += [f"{where} — {text}" for text in field_errors]
            warnings += [f"{where} — {text}" for text in field_warnings]
            hit = catalog.named(field) if not is_native(field) else None
            if hit and hit.rule_key != field:
                warnings.append(
                    f"{where} — keyed by machine name; the console writes {hit.rule_key}, and "
                    "update_correlation.py will write it that way"
                )
        elif field not in known_fields:
            warnings.append(f"{where} — no rule uses {field} today; check the alert field exists")
    return errors, warnings


def approved_xql(query: str, column: str, xql: str) -> str:
    """``query`` with the row's approved ``alter`` in it, held to the row's own column."""
    if xql.strip().lower().startswith("datamodel"):
        raise XqlEditError(
            "reading a rule through the datamodel rewrites the whole query, and is not "
            "something a CSV applies; change the query by hand, then map the xdm path"
        )
    named, expression = parse_alter(xql)
    if norm(named) != norm(column):
        raise XqlEditError(f"the XQL computes {named}, and the row maps {column}")
    return add_column(query, named, expression)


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
    path: Path,
    rules: list[dict],
    profile: str | None,
    catalog: Catalog | None = None,
    families: list[dict] | None = None,
    allow_xql: bool = False,
) -> int:
    approved = approved_rows(path)
    errors, warnings = check_rows(approved, rules, catalog, families, allow_xql)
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
    print("\nclean.\n")
    print(workflow(path, rules, rule_ids, profile, allow_xql))
    return 0


def workflow(
    path: Path, rules: list[dict], rule_ids: list[str], profile: str | None, allow_xql: bool
) -> str:
    """The commands that take a clean CSV through DEV and on to PROD.

    Changes are made in DEV first: the enabled rules the CSV touches are copied
    there, the CSV is applied there, and the same CSV is applied to PROD once
    what it does has been seen. Each script finds a rule by the name the CSV
    carries, so the ids differing between tenants does not matter.
    """
    by_id = {str(r.get("rule_id")): r for r in alert_rules(rules)}
    enabled = [i for i in rule_ids if by_id.get(i, {}).get("is_enabled")]
    csv = shlex.quote(str(path))
    xql = " --allow-xql" if allow_xql else ""
    source = f" --from {shlex.quote(profile)}" if profile and profile != DEV_PROFILE else ""
    back = f" --profile {shlex.quote(profile)}" if profile else ""
    sync = f"python scripts/sync_correlation.py{source} --to {DEV_PROFILE} --csv {csv}"
    dev = f"python scripts/update_correlation.py --profile {DEV_PROFILE} --csv {csv}{xql}"
    prod = f"python scripts/update_correlation.py{back} --csv {csv}{xql}"
    lines = [
        f"The CSV changes {len(rule_ids)} rule(s), {len(enabled)} of them enabled. "
        "The changes are made in DEV first:",
        "",
        "  1. copy the enabled rules to DEV (a dry run until --commit):",
        f"       {sync}",
        f"       {sync} --commit",
        "",
        "  2. make the changes there, and look at them:",
        f"       {dev}",
        f"       {dev} --endpoint /public_api/v1/correlations/insert --commit",
        "",
        f"  3. once seen in DEV, the same CSV on {profile or 'the default profile'}, "
        "which asks for the number of rules to be typed back:",
        f"       {prod} --endpoint /public_api/v1/correlations/insert --commit",
        "",
        f"Add --rule ID to any of them for one rule at a time: {', '.join(rule_ids)}",
    ]
    if len(enabled) < len(rule_ids):
        lines.insert(
            1,
            f"  ({len(rule_ids) - len(enabled)} disabled rule(s) are not copied to DEV; "
            "--include-disabled copies them too)",
        )
    return "\n".join(lines)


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
    if result["attack"]["tactics"] or result["attack"]["techniques"]:
        print(
            f"  ATT&CK: {', '.join(result['attack']['tactics'] + result['attack']['techniques'])}\n"
        )
    if result["unassessed"]:
        print(
            "    ! no ATT&CK tags — not assessed for the fields required by tactic or technique: "
            f"{', '.join(result['unassessed'])}"
        )
    for key, names in result["unresolved_variables"].items():
        shown = ", ".join("$" + n for n in names)
        print(f"    ! {key:30} {shown} — not a column the query ends with")
    for field in result["missing_mandatory"]:
        column, why = result["recommended"][field]
        what = f"recommend {column}" if column else "no suitable column in the query"
        print(f"    ! {field:30} mandatory and not mapped — {what}")
        print(f"      {'':30} {why}")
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

    untagged = [r for r in results if r["unassessed"]]
    if untagged:
        print(
            f"  with no ATT&CK tags         : {len(untagged)} "
            f"({sum(1 for r in untagged if r['is_enabled'])} enabled) — fields required by tactic "
            "or technique could not be assessed for them"
        )
    lacking = [r for r in results if r["missing_mandatory"]]
    if lacking:
        print("mandatory fields not mapped:")
        per_field = collections.Counter(f for r in lacking for f in r["missing_mandatory"])
        for field, n in per_field.most_common():
            rules_ = [r for r in lacking if field in r["missing_mandatory"]]
            live = sum(1 for r in rules_ if r["is_enabled"])
            # A recommendation is a column the query has, or a name for one it lacks.
            have = sum(
                1 for r in rules_ if "the query already ends with" in r["recommended"][field][1]
            )
            proposed = sum(1 for r in rules_ if field in r["proposals"])
            create = any("create it first" in r["recommended"][field][1] for r in rules_)
            direct = sum(1 for r in rules_ if "no query change" in r["recommended"][field][1])
            state = (
                f"{proposed} proposed, {have + direct} mappable today "
                f"({have} column in the query, {direct} field of the source), "
                f"{n - proposed - have - direct} with no suitable column in the query "
                "(left for later; queries are not changed here)"
            )
            if create:
                state = f"FIELD DOES NOT EXIST, create it first; then {state}"
            print(f"  {field:22} {n:>3} rule(s), {live} enabled; {state}")
        print(f"\n  rules missing at least one: {len(lacking)} of {len(results)}")
        ordered = sorted(lacking, key=lambda r: (-len(r["missing_mandatory"]), r["rule_id"]))
        for r in ordered[:SUMMARY_RULES]:
            state = "" if r["is_enabled"] else "  [disabled]"
            print(f"  {r['rule_id']:>5}  {r['name']}{state}")
            print(f"         {', '.join(r['missing_mandatory'])}")
        if len(ordered) > SUMMARY_RULES:
            print(f"  … and {len(ordered) - SUMMARY_RULES} more; --csv lists every rule and field")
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
        "--html",
        type=Path,
        metavar="PATH",
        help="write the review as a page to open in a browser; exports the same CSV",
    )
    ap.add_argument(
        "--xdm-coverage",
        type=Path,
        metavar="PATH",
        help="what xdm_coverage.py measured; recommends the universal XDM path where it holds",
    )
    ap.add_argument(
        "--attack-matrix",
        action="store_true",
        help="per ATT&CK tactic, the share of rules that already carry each mandatory field",
    )
    ap.add_argument(
        "--exclude",
        action="append",
        default=[],
        metavar="PREFIX",
        help="leave out rules whose name starts with this; repeatable, added to exclude_rules:",
    )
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
    ap.add_argument(
        "--allow-xql",
        action="store_true",
        help="accept an approved row that carries XQL under suggested_xql; a query change, "
        "made on purpose, that this review does not otherwise make",
    )
    ap.add_argument(
        "--ledger",
        type=Path,
        default=mapping_ledger.DEFAULT_PATH,
        metavar="PATH",
        help="the mapping ledger update_correlation.py writes "
        f"(default {mapping_ledger.DEFAULT_PATH.name})",
    )
    ap.add_argument("--no-ledger", action="store_true", help="ignore the ledger")
    ap.add_argument("--json", action="store_true", help="print the per-rule results as JSON")
    ap.add_argument(
        "--timeout", type=int, default=120, help="seconds to wait on each tenant request"
    )
    args = ap.parse_args()

    client = None
    tenant = f"file: {args.from_file.name}" if args.from_file else ""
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
        tenant = profile.public_api_url

    catalog = load_catalog(args, client)
    overrides, listed, excluded, families = (
        load_convention(args.convention) if args.convention else (None, [], [], [])
    )
    exclude = tuple(dict.fromkeys([*excluded, *args.exclude]))
    ledger = [] if args.no_ledger else mapping_ledger.load(args.ledger)
    if ledger:
        overrides = ledger_overrides(ledger, overrides)
        print(
            f"ledger : {len(ledger)} decided mapping(s) from {args.ledger.name}\n", file=sys.stderr
        )
    mandatory = mandatory_fields(listed + args.require, catalog)
    for need in mandatory:
        if not need.exists:
            near = catalog.close(need.field) if catalog else []
            hint = f" Did you mean {', '.join(near)}?" if near else ""
            print(
                f"warning: mandatory field {need.field} ({need.label}) does not exist on the "
                f"tenant. Every rule will be flagged until it is created "
                f"(make alert-fields).{hint}",
                file=sys.stderr,
            )
    results, decided, undecided = audit(
        rules,
        args.min_votes,
        args.min_share,
        overrides,
        catalog,
        mandatory,
        exclude,
        families,
        json.loads(args.xdm_coverage.expanduser().read_text(encoding="utf-8"))
        if args.xdm_coverage
        else None,
    )
    if exclude:
        left_out = sum(1 for r in alert_rules(rules) if is_excluded(r, exclude))
        print(
            f"excluded: {left_out} rule(s) named {' or '.join(p + '…' for p in exclude)} "
            "(not reported; their mappings still count as votes)\n",
            file=sys.stderr,
        )

    if args.emit_convention:
        emit_convention(decided, undecided)
        return 0

    if args.attack_matrix:
        if not mandatory:
            ap.error("--attack-matrix measures mandatory fields; name some with --convention")
        print_attack_matrix(*attack_matrix(rules, mandatory, families, exclude))
        return 0

    if args.check_csv:
        return check_csv(args.check_csv, rules, args.profile, catalog, families, args.allow_xql)

    if args.html:
        path = safe_csv_path(args.html)
        _, matrix = attack_matrix(rules, mandatory, families, exclude) if mandatory else ([], {})
        meta = {
            "generated": datetime.now().astimezone().isoformat(timespec="seconds"),
            "tenant": tenant,
        }
        write_review(path, review_data(results, rules, mandatory, matrix, meta, catalog))
        print(f"wrote {len(results)} rules to {path}")
        print(
            "\nOpen it in a browser. It loads nothing from the network and never reaches the "
            "tenant.\nExport approvals from the page, then --check-csv the file it downloads."
        )
        return 0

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
            named = next(
                (r for r in alert_rules(rules) if str(r.get("rule_id")) == str(args.rule)), None
            )
            if named is not None:
                print(
                    f"Rule {args.rule} ({named.get('name')}) is excluded by name.", file=sys.stderr
                )
            else:
                print(f"No alert-generating rule with rule_id {args.rule}.", file=sys.stderr)
            return 2
        source = next(r for r in alert_rules(rules) if str(r.get("rule_id")) == str(args.rule))
        print_rule(hit, source, args.profile)
        return 0

    if args.json:
        print(json.dumps(results, indent=2, default=str))
        return 0

    print_summary(results, undecided)
    print_ledger_check(ledger_check(ledger, rules, exclude), mapping_ledger.conflicts(ledger))
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Refused as exc:
        print(f"\nrefused: {exc}", file=sys.stderr)
        raise SystemExit(2) from None
