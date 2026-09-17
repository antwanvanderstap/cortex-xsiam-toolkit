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

Columns the tenant disagrees on are reported, not guessed. ``agent_hostname``
is the destination in 85 rules and the source in 28, and both are right: it
depends on what the rule detects. Those are listed under "needs a decision",
and a reviewed ``--convention`` file is where the decision goes::

    columns:
      sourceapp: sourceapplication     # decide a split vote
      amount: null                     # never propose this column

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
``--csv`` writes one row per mapping — the ones each rule has (``mapped``),
the additions (``proposed``), the columns waiting on a decision (``undecided``,
field left blank, the tenant's votes in ``reason``) and fields mapped to nothing
(``broken``, column left blank). The ``apply`` column is written empty. A
reviewer fills in the blanks they can, types ``yes`` against what should go in,
and may add rows of their own; ``mapped`` rows are context and are never applied.

The file is an approval, not an instruction to be trusted: it was edited by
hand, possibly days ago, against rules that have since changed. ``--check-csv``
re-reads the tenant and holds every approved row to the same standard as a
proposal — the rule still exists, the field is still free, the column still
survives to the end of the query — before printing the commands that apply it.
Rule names are tenant data, so the CSV is refused anywhere inside this repository.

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
import json
import re
import shlex
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from update_correlation import Refused, approved_rows, fetch_rules  # noqa: E402

from xsoar_dev.client import CortexClient  # noqa: E402
from xsoar_dev.config import load_profile  # noqa: E402

# Only rules with this action raise an alert; the rest write rows to a dataset
# and have no alert for a mapping to land on.
ALERT_ACTION = "ALERTS"

IDENT = r"[A-Za-z_][\w\.]*"

# A native XDR column as it appears in a query: snake_case, at least one
# underscore. Custom alert fields are machine names and never contain one,
# which is what lets the two be told apart without a list of either.
NATIVE_TOKEN = re.compile(r"(?<![\w\.])[a-z]+(?:_[a-z0-9]+)+(?![\w\.])")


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


def load_overrides(path: Path) -> dict[str, str | None]:
    import yaml

    data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    columns = data.get("columns", data)
    if not isinstance(columns, dict):
        raise SystemExit(f"{path}: expected a 'columns:' mapping of column -> field")
    return columns


# --------------------------------------------------------------------------
# the audit


def audit_rule(
    rule: dict,
    decided: dict[str, tuple[str, str]],
    undecided: dict[str, collections.Counter],
    fields: set[str],
) -> dict:
    """What one rule is missing. Additions only; existing keys are never touched."""
    query = rule.get("xql_query") or ""
    columns, replaced, dropped = output_columns(query)
    existing = rule.get("alert_fields") or {}
    in_use = {norm(c) for c in mapped_pairs(rule).values()}
    by_name = {norm(f): f for f in fields}

    proposals: dict[str, tuple[str, str]] = {}
    needs_decision: dict[str, collections.Counter] = {}

    for column in columns:
        key = norm(column)
        if key in in_use:
            continue
        if key in by_name:
            field, why = by_name[key], "same name as the alert field"
        elif key in decided:
            field, why = decided[key]
        else:
            if key in undecided:
                needs_decision[column] = undecided[key]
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

    return {
        "rule_id": rule.get("rule_id"),
        "name": rule.get("name"),
        "is_enabled": rule.get("is_enabled"),
        "mapping_strategy": rule.get("mapping_strategy"),
        "mapped": len(existing),
        "null_sources": sorted(f for f in existing if f not in mapped_pairs(rule)),
        "proposals": proposals,
        "needs_decision": needs_decision,
    }


def audit(
    rules: list[dict],
    min_votes: int = 5,
    min_share: float = 0.8,
    overrides: dict[str, str | None] | None = None,
) -> tuple[list[dict], dict[str, tuple[str, str]], dict[str, collections.Counter]]:
    scoped = alert_rules(rules)
    votes, fields = tally(scoped)
    decided, undecided = decide(votes, min_votes, min_share, overrides)
    fields |= {field for field, _ in decided.values()}
    return [audit_rule(r, decided, undecided, fields) for r in scoped], decided, undecided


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
    "apply",
)


def csv_rows(results: list[dict], rules: list[dict]) -> list[dict]:
    """One row per mapping: what each rule has, should add, and cannot decide."""
    by_id = {r.get("rule_id"): r for r in alert_rules(rules)}
    rows = []
    for result in results:
        existing = by_id[result["rule_id"]].get("alert_fields") or {}
        found = (
            [
                ("broken" if f in result["null_sources"] else "mapped", f, c or "", "")
                for f, c in existing.items()
            ]
            + [("proposed", f, c, why) for f, (c, why) in result["proposals"].items()]
            + [("undecided", "", c, votes_text(v)) for c, v in result["needs_decision"].items()]
        )
        for status, field, column, reason in found:
            rows.append(
                {
                    "rule_id": result["rule_id"],
                    "rule_name": result["name"],
                    "enabled": result["is_enabled"],
                    "status": status,
                    "alert_field": field,
                    "xql_column": column,
                    "reason": reason,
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


def check_rows(approved: list[dict], rules: list[dict]) -> tuple[list[str], list[str]]:
    """(errors, warnings) for the approved rows, judged against the rules as they are now."""
    by_id = {str(r.get("rule_id")): r for r in alert_rules(rules)}
    _, known_fields = tally(list(by_id.values()))
    errors: list[str] = []
    warnings: list[str] = []
    taken: set[tuple[str, str]] = set()

    for row in approved:
        rule_id, field, column = row["rule_id"], row["alert_field"], row["xql_column"]
        where = f"rule {rule_id}: {field or '?'} <- {column or '?'}"
        rule = by_id.get(rule_id)
        if rule is None:
            errors.append(f"{where} — no alert-generating rule with that id")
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
        if field not in known_fields:
            warnings.append(f"{where} — no rule uses {field} today; check the alert field exists")
    return errors, warnings


def check_csv(path: Path, rules: list[dict], profile: str | None) -> int:
    approved = approved_rows(path)
    errors, warnings = check_rows(approved, rules)
    rule_ids = list(dict.fromkeys(row["rule_id"] for row in approved))
    print(f"{path}: {len(approved)} approved mapping(s) across {len(rule_ids)} rule(s)\n")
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
    print("\nclean. To apply, one rule at a time, each a dry run until --commit:\n")
    for rule_id in rule_ids:
        print(
            f"  python scripts/update_correlation.py{flag} --rule {rule_id} "
            f"--mappings-csv {shlex.quote(str(path))}"
        )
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
    for column, counter in result["needs_decision"].items():
        print(f"    ? {column:30} tenant disagrees: {votes_text(counter)}")
    if result["proposals"]:
        print("\n  to apply (dry run until --commit):\n")
        print("    " + apply_command(result, profile).replace("\n", "\n    "))


def print_summary(results: list[dict], undecided: dict[str, collections.Counter]) -> None:
    gaps = [r for r in results if r["proposals"]]
    empty = [r for r in results if not r["mapped"]]
    broken = [r for r in results if r["null_sources"]]
    print(f"alert-generating rules      : {len(results)}")
    print(f"  with no mappings at all   : {len(empty)}")
    print(f"  with a field mapped to nothing: {len(broken)}  {[r['rule_id'] for r in broken]}")
    print(
        f"  with additions to propose : {len(gaps)} "
        f"({sum(1 for r in gaps if r['is_enabled'])} enabled), "
        f"{sum(len(r['proposals']) for r in gaps)} mappings\n"
    )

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
    print("columns:")
    for column, (field, why) in sorted(decided.items()):
        print(f"  {column}: {field}    # {why}")
    print("\n  # --- undecided: pick a field, or null. Commented out until someone does. ---")
    for column, counter in sorted(undecided.items()):
        print(f"  # {column}:     # {votes_text(counter)}")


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
    ap.add_argument("--json", action="store_true", help="print the per-rule results as JSON")
    ap.add_argument("--timeout", type=int, default=120)
    args = ap.parse_args()

    if args.from_file:
        rules = json.loads(args.from_file.read_text(encoding="utf-8"))
        rules = rules.get("reply", rules) if isinstance(rules, dict) else rules
        rules = rules.get("objects", rules) if isinstance(rules, dict) else rules
    else:
        profile = load_profile(args.profile)
        print(f"tenant : {profile.public_api_url}", file=sys.stderr)
        print(f"profile: {profile.name}\n", file=sys.stderr)
        rules = fetch_rules(CortexClient(profile, timeout=args.timeout))

    overrides = load_overrides(args.convention) if args.convention else None
    results, decided, undecided = audit(rules, args.min_votes, args.min_share, overrides)

    if args.emit_convention:
        emit_convention(decided, undecided)
        return 0

    if args.check_csv:
        return check_csv(args.check_csv, rules, args.profile)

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
