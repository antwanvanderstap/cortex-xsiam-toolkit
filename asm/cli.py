"""CLI for the ASM module: read the rule configuration, and search what it found.

    python -m asm rules                          # posture summary
    python -m asm rules --disabled               # every rule that is switched off
    python -m asm rules --out                    # snapshot JSON + CSV → ~/xsiam/output
    python -m asm rules --diff OLD.json NEW.json # what changed between snapshots

    python -m asm alerts                         # last 365 days, grouped by rule
    python -m asm alerts --days 30 --trend       # volume per month
    python -m asm alerts --severity HIGH --unresolved
    python -m asm alerts --list --limit 200 --out
    python -m asm alerts --with-rules            # join counts to the rule config

`rules` is a REST call and is free. `alerts` runs XQL, which is charged against
the tenant's query quota by what it scans — so every run prints what it cost,
and `--days` is the knob that decides it. 365 days over the `alerts` dataset is
a large scan; start with `--days 30` if you are only checking a query.

Output goes to stdout by default. `--out` writes to `~/xsiam/output`, outside
every clone, because an ASM export lists live internet-facing hosts.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from asm.alerts import (
    DEFAULT_DAYS,
    ISSUE_TYPE_FIELD,
    LIST_FIELDS,
    SEVERITIES,
    alert_count,
    asm_filter,
    grouping_truncated,
    join_rules,
    list_query,
    match_coverage,
    search_alerts,
    summarise_alerts,
    summary_query,
    trend_query,
)
from asm.output import DEFAULT_OUT, safe_output_dir, write_csv, write_json
from asm.rules import CSV_COLUMNS, RulePagingError, fetch_rules, summarise_rules
from xsoar_dev.client import CortexApiError, CortexClient
from xsoar_dev.xql import XqlError

# The results endpoint blocks server-side until the query finishes, so the HTTP
# read timeout has to outlast the query itself. A 240s client against a 7-day
# aggregation already times out mid-poll, which surfaces as a connection error
# for a query that was running perfectly well.
CLIENT_TIMEOUT = 900


def _client(args: argparse.Namespace, timeout: int = 60) -> CortexClient:
    return CortexClient.from_profile(args.profile, timeout=timeout)


def _out_dir(args: argparse.Namespace) -> Path | None:
    return safe_output_dir(args.out) if args.out else None


# --------------------------------------------------------------------------
# rules
# --------------------------------------------------------------------------


def cmd_rules(args: argparse.Namespace) -> int:
    if args.diff:
        return _cmd_rules_diff(args)

    # Resolved before the fetch, not after it: a rejected --out should cost a
    # syscall, not the minute it takes to page 1,281 rules off the tenant.
    out_dir = _out_dir(args)
    client = _client(args, timeout=120)
    try:
        rules = fetch_rules(client, progress=None if args.json else _progress)
    except RulePagingError as exc:
        print(f"✗ {exc}", file=sys.stderr)
        return 1
    except CortexApiError as exc:
        print(f"✗ {_api_detail(exc)}", file=sys.stderr)
        return 1

    summary = summarise_rules(rules)

    if args.json:
        print(json.dumps({"summary": summary, "rules": rules}, indent=2))
    else:
        _print_rule_summary(summary)
        if args.disabled:
            _print_disabled(rules)

    if out_dir:
        stem = f"asm_rules_{args.profile or 'default'}"
        paths = [
            write_json(out_dir, stem, rules),
            write_csv(out_dir, stem, rules, CSV_COLUMNS),
        ]
        for path in paths:
            print(f"→ {path}")
        print(f"\nwritten to {out_dir} (0700, files 0600 — outside the repo, never committed)")
        print(f"  diff a later snapshot with:  python -m asm rules --diff {paths[0]} NEW.json")
    return 0


def _cmd_rules_diff(args: argparse.Namespace) -> int:
    from asm.rules import diff_rules

    old_path, new_path = (Path(p) for p in args.diff)
    for path in (old_path, new_path):
        if not path.exists():
            print(f"✗ no such snapshot: {path}", file=sys.stderr)
            return 1
    old = json.loads(old_path.read_text())
    new = json.loads(new_path.read_text())
    result = diff_rules(old, new)

    if args.json:
        print(json.dumps(result, indent=2))
        return 0

    print(f"\nASM rule snapshot diff\n  before : {old_path} ({len(old)} rules)")
    print(f"  after  : {new_path} ({len(new)} rules)")
    for label, key in (("Added", "added"), ("Removed", "removed")):
        entries = result[key]
        print(f"\n{label} ({len(entries)})")
        for entry in entries:
            print(f"    {entry['name']}  [{entry['priority']}, {entry['enabled_status']}]")
        if not entries:
            print("    (none)")
    print(f"\nChanged ({len(result['changed'])})")
    for entry in result["changed"]:
        deltas = ", ".join(f"{f}: {a} → {b}" for f, (a, b) in entry["changes"].items())
        print(f"    {entry['name']}  {deltas}")
    if not result["changed"]:
        print("    (none)")
    return 0


def _progress(fetched: int, total: int) -> None:
    print(f"\r  fetching rules… {fetched}/{total}", end="", file=sys.stderr, flush=True)
    if fetched >= total:
        print(file=sys.stderr)


def _print_rule_summary(summary: dict) -> None:
    print("\nASM attack surface rules")
    print("─" * 56)
    print(f"  total          : {summary['total']:,}")
    for label, key in (("enabled", "enabled_status"), ("priority", "priority")):
        bits = ", ".join(f"{k} {v:,}" for k, v in summary[key].items())
        print(f"  {label:<15}: {bits}")
    print(f"  categories     : {', '.join(f'{k} {v}' for k, v in summary['category'].items())}")
    print(f"  customised     : {summary['customised']:,}")
    if summary["customised"] == 0:
        print(
            "                   ↳ no rule has ever been changed on this tenant, so\n"
            "                     every on/off state is the vendor default, not a\n"
            "                     decision anyone here made."
        )
    high_off = summary["high_disabled"]
    print(f"\n  High-priority rules currently Off: {len(high_off)}")
    for name in high_off:
        print(f"    – {name}")


def _print_disabled(rules: list[dict]) -> None:
    off = sorted(
        (r for r in rules if r.get("enabled_status") == "Off"),
        key=lambda r: (r.get("priority") or "", r.get("attack_surface_rule_name") or ""),
    )
    print(f"\n  All disabled rules ({len(off)})")
    for rule in off:
        print(f"    [{rule.get('priority'):<6}] {rule.get('attack_surface_rule_name')}")


# --------------------------------------------------------------------------
# alerts
# --------------------------------------------------------------------------


def cmd_alerts(args: argparse.Namespace) -> int:
    try:
        where = asm_filter(
            severity=args.severity,
            rule_id=args.rule_id,
            name_contains=args.name_contains,
            unresolved_only=args.unresolved,
        )
    except ValueError as exc:
        print(f"✗ {exc}", file=sys.stderr)
        return 1

    by_columns = [f.strip() for f in args.by.split(",") if f.strip()]
    if args.by_name:
        if args.list or args.trend:
            print(
                "  (--by-name only applies to the summary; ignoring it)",
                file=sys.stderr,
            )
            args.by_name = False
        else:
            # The fallback exists to widen the join, so it implies it rather
            # than silently doing half the job — grouping by issue type but
            # never matching it to a rule.
            args.with_rules = True
            if ISSUE_TYPE_FIELD not in by_columns:
                # The fallback matches on this column, so it has to be grouped
                # on. Adding it here rather than making the user restate --by
                # keeps the flag to one decision: "also match the rows that
                # have no rule_id".
                by_columns.append(ISSUE_TYPE_FIELD)

    if args.trend:
        query = trend_query(where)
    elif args.list:
        query = list_query(where, limit=args.limit)
    else:
        query = summary_query(where, by_columns, limit=args.limit)

    if args.dry_run:
        print(query)
        return 0

    # Resolved before the query, not after it: a rejected --out should not cost
    # a 365-day scan of the alerts dataset first.
    out_dir = _out_dir(args)
    client = _client(args, timeout=CLIENT_TIMEOUT)
    print(f"→ {args.days}-day window over `alerts`; this is charged by what it scans")
    if not args.json:
        print(f"  {query}\n", file=sys.stderr)

    try:
        result = search_alerts(
            client, days=args.days, query=query, limit=args.limit, wait=args.wait
        )
    except XqlError as exc:
        print(f"✗ {exc}", file=sys.stderr)
        return 1

    rows = result.rows
    if not (args.list or args.trend):
        # `summary_query` asks for `sort desc alerts`, and a result set large
        # enough to be streamed comes back without that ordering — so the
        # summary that documents itself as "largest first" led with rows of 1.
        # Re-sorting locally costs nothing and makes the two paths agree.
        rows = sorted(rows, key=alert_count, reverse=True)
    if args.with_rules and not (args.list or args.trend):
        rows = _joined_rows(args, rows, by_columns)

    if args.json:
        print(json.dumps({"query": query, "cost": result.cost, "rows": rows}, indent=2))
    else:
        _print_alert_result(args, result, rows)

    if out_dir:
        stem = f"asm_alerts_{args.days}d_{'list' if args.list else 'summary'}"
        for path in (write_json(out_dir, stem, rows), write_csv(out_dir, stem, rows)):
            print(f"→ {path}")
        print(f"\nwritten to {out_dir} (0700, files 0600 — outside the repo, never committed)")
    return 0


def _joined_rows(args: argparse.Namespace, rows: list[dict], by_columns: list[str]) -> list[dict]:
    """Annotate per-rule counts with the rule's current configuration."""
    if "rule_id" not in by_columns:
        print(
            "  (--with-rules needs rule_id in --by; skipping the join)",
            file=sys.stderr,
        )
        return rows
    try:
        rules = fetch_rules(_client(args, timeout=120))
    except (CortexApiError, RulePagingError) as exc:
        print(f"  (could not fetch rules to join: {exc})", file=sys.stderr)
        return rows
    return join_rules(rows, rules, by_name=args.by_name)


def _print_coverage(rows: list[dict]) -> None:
    """How many alerts each join path accounted for.

    Printed because the two paths are not equally sound. An id match is the
    tenant's own link; a name match is this tool's inference. Reporting them
    apart is what lets a reader discount the second — and reporting the
    unmatched remainder is what stops the join from reading as complete when
    half of it landed nowhere.
    """
    coverage = match_coverage(rows)
    total = sum(coverage.values())
    if not total:
        return
    print("\n  join coverage (alerts):")
    for label, key in (
        ("by rule_id", "rule_id"),
        ("by name", "name"),
        ("unmatched", "unmatched"),
    ):
        count = coverage[key]
        print(f"    {label:<12} {count:>8,}  ({count / total:5.1%})")
    if coverage["name"]:
        print(
            "    ↳ name matches are inferred from alert_name, not the tenant's\n"
            "      own rule_id link; treat them as weaker than the id matches."
        )


def _print_alert_result(args: argparse.Namespace, result, rows: list[dict]) -> None:
    print(f"\nASM alerts — last {args.days} days")
    print("─" * 56)
    print(f"  rows returned : {len(rows):,}")
    print(f"  matched       : {result.matched:,}")
    print(f"  query cost    : {result.cost:.2f}")
    if result.remaining is not None:
        print(f"  quota left    : {result.remaining:,.0f}")
    if result.truncated:
        print(
            f"\n  ⚠ the tenant matched {result.matched:,} rows and {len(rows):,} were fetched.\n"
            "    Raise --limit, or narrow the query, before reading these as a total."
        )
    elif not (args.list or args.trend) and grouping_truncated(rows, args.limit):
        print(
            f"\n  ⚠ the summary came back with exactly {args.limit:,} groups — its own limit.\n"
            "    The tail is probably missing, and the tenant cannot tell you so: the\n"
            "    limit caps what it reports as matched too. Raise --limit before\n"
            "    reading any total below as complete."
        )
    if not rows:
        print("\n  no ASM alerts matched.")
        return

    if args.with_rules and any("matched_by" in row for row in rows):
        _print_coverage(rows)

    print()
    if args.list:
        _print_table(rows, LIST_FIELDS)
        counts = summarise_alerts(rows)
        print(f"\n  severity (of fetched rows): {counts['severity']}")
        print(f"  resolution (of fetched rows): {counts['resolution_status']}")
    else:
        _print_table(rows, list(dict.fromkeys(k for row in rows for k in row)))


def _print_table(rows: list[dict], columns: list[str], width: int = 58) -> None:
    columns = [c for c in columns if any(row.get(c) is not None for row in rows)]
    widths = {c: min(width, max(len(c), *(len(_cell(r.get(c))) for r in rows))) for c in columns}
    print("  " + "  ".join(c[: widths[c]].ljust(widths[c]) for c in columns))
    print("  " + "  ".join("─" * widths[c] for c in columns))
    for row in rows:
        print("  " + "  ".join(_cell(row.get(c))[: widths[c]].ljust(widths[c]) for c in columns))


def _cell(value) -> str:
    if value is None:
        return ""
    if isinstance(value, list):
        return "; ".join(str(v) for v in value)
    return str(value)


def _api_detail(exc: CortexApiError) -> str:
    if exc.status == 403:
        return (
            "403 — this API key cannot read attack surface rules. ASM endpoints need "
            "both the ASM licence and a role that grants them; a key that works for "
            "alerts is not automatically allowed here."
        )
    return str(exc)


# --------------------------------------------------------------------------


# The shared options, and what they mean when nobody passes them. Applied after
# parsing rather than as argparse defaults — see _common_options.
COMMON_DEFAULTS = {"profile": None, "json": False, "out": None}


def _common_options() -> argparse.ArgumentParser:
    """Options every subcommand accepts, on either side of the subcommand name.

    Two argparse behaviours meet here, and both are quiet:

    1. A top-level option is only accepted *before* the subcommand, so
       ``asm rules --out DIR`` — the form the documentation uses — would be
       rejected outright while ``asm --out DIR rules`` worked.
    2. Sharing the options via ``parents=`` fixes that, but then the subparser
       re-applies its own defaults *over* whatever the top-level parser already
       parsed, so ``asm --out DIR rules`` silently comes back with
       ``out=None``. No error, no output file, exit code 0.

    ``SUPPRESS`` is what breaks the tie: an option nobody passed sets no
    attribute at all, so the two parsers cannot overwrite each other, and
    :func:`parse_args` fills in the defaults once at the end.
    """
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument(
        "--profile",
        default=argparse.SUPPRESS,
        help="credentials profile to use (default: $XSOAR_PROFILE)",
    )
    common.add_argument(
        "--json",
        action="store_true",
        default=argparse.SUPPRESS,
        help="emit JSON instead of a text report",
    )
    common.add_argument(
        "--out",
        nargs="?",
        const=DEFAULT_OUT,
        default=argparse.SUPPRESS,
        metavar="DIR",
        help=f"also write results to DIR (bare --out uses {DEFAULT_OUT}; never inside the repo)",
    )
    return common


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    """Parse ``argv``, then fill in the shared options nobody passed."""
    args = build_parser().parse_args(argv)
    for key, value in COMMON_DEFAULTS.items():
        if not hasattr(args, key):
            setattr(args, key, value)
    return args


def build_parser() -> argparse.ArgumentParser:
    common = _common_options()
    parser = argparse.ArgumentParser(
        prog="asm",
        description="Read the Cortex XSIAM ASM rule configuration and search its alerts.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
        parents=[common],
    )
    sub = parser.add_subparsers(dest="command", required=True)

    rules = sub.add_parser(
        "rules", help="the tenant's attack surface rule configuration", parents=[common]
    )
    rules.add_argument(
        "--disabled", action="store_true", help="also list every rule that is switched off"
    )
    rules.add_argument(
        "--diff",
        nargs=2,
        metavar=("OLD.json", "NEW.json"),
        help="compare two snapshots written by --out instead of calling the tenant",
    )
    rules.set_defaults(func=cmd_rules)

    alerts = sub.add_parser(
        "alerts", help="ASM alerts over a time window, via XQL", parents=[common]
    )
    alerts.add_argument(
        "--days",
        type=int,
        default=DEFAULT_DAYS,
        help=f"window in days (default: {DEFAULT_DAYS}); the main driver of query cost",
    )
    alerts.add_argument(
        "--by",
        default="rule_id,severity",
        help="comma-separated grouping columns for the summary (default: rule_id,severity)",
    )
    alerts.add_argument(
        "--list", action="store_true", help="return the alerts themselves rather than counts"
    )
    alerts.add_argument(
        "--trend", action="store_true", help="alert volume bucketed by month over the window"
    )
    alerts.add_argument(
        "--with-rules",
        action="store_true",
        help="join per-rule counts to that rule's priority and on/off state",
    )
    alerts.add_argument(
        "--by-name",
        action="store_true",
        help=(
            "widen the join: also match alerts carrying no rule_id (everything "
            "before Jan 2026) on the issue type in their name. Implies "
            "--with-rules, adds issue_type to --by, and reports how many alerts "
            "each path accounted for. Raise --limit — this grouping is large"
        ),
    )
    alerts.add_argument("--severity", default=None, help=f"one of: {', '.join(SEVERITIES)}")
    alerts.add_argument("--rule-id", default=None, help="a single attack surface rule id")
    alerts.add_argument(
        "--name-contains", default=None, metavar="TEXT", help="substring match on the alert name"
    )
    alerts.add_argument(
        "--unresolved", action="store_true", help="exclude alerts the platform has resolved"
    )
    alerts.add_argument("--limit", type=int, default=1000, help="rows to fetch (default: 1000)")
    alerts.add_argument(
        "--wait", type=int, default=600, help="seconds to wait for the query (default: 600)"
    )
    alerts.add_argument(
        "--dry-run", action="store_true", help="print the XQL that would run, and stop"
    )
    alerts.set_defaults(func=cmd_alerts)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
