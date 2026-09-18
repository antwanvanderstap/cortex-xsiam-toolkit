"""Search the tenant's own logs over a time frame you name.

    # what is there to search
    python scripts/search_logs.py --list

    # who changed what in the last day
    python scripts/search_logs.py management --since 24h

    # one person, one afternoon, failures only
    python scripts/search_logs.py management --since 2026-09-17T13:00 --until 2026-09-17T17:00 \
        --user someone@example.com --result FAIL

    # everything that mentions a rule, over a week, to a file
    python scripts/search_logs.py management --since 7d --contains "Suspicious Credential" \
        --csv ~/xsiam/output/rule-history.csv

    # integration and collector trouble since this morning
    python scripts/search_logs.py integrations --since 8h --where 'classification != "INFORMATION"'

    # correlation rules that failed to run
    python scripts/search_logs.py correlations --since 24h --where 'status != "Completed"'

    # see the XQL and the window without spending anything
    python scripts/search_logs.py integrations --since 8h --print-query

    # any other dataset, same time handling
    python scripts/search_logs.py --dataset parsing_rules_errors --since 2h

Two kinds of source
-------------------
``management`` and ``agents`` are the audit APIs. They cost no XQL quota, are
paged a hundred rows at a time, and filter on the server by time, user and
result. Everything else is a dataset read with XQL: it **spends quota**, in
proportion to what the window makes the tenant scan, and every run prints what
it cost. ``--print-query`` shows the query and the resolved window and stops.

The time frame
--------------
``--since`` is required: a log search with no window is either everything or a
guess, and on the XQL side everything is a bill. ``--until`` defaults to now.
Both take a span back from now — ``90m``, ``24h``, ``7d``, ``2w`` — or a date
or date-time, ``2026-09-17`` or ``2026-09-17T14:30``. A time with no offset is
read in this machine's local time zone, because that is the clock the person
asking was looking at; the window is printed in local time and in UTC before
anything is sent, so a wrong assumption is visible.

Searching
---------
``--contains`` looks for text, case-insensitively, anywhere in a row. On the
API sources it is applied while paging, so ``--limit`` counts matches and
``--max-scan`` bounds how many rows are read to find them. That is a hundred
rows a request, so a busy day is slow to read end to end: narrow it on the
server first with ``--type``, ``--sub-type``, ``--user`` or ``--result``. On XQL sources it is
applied to the rows that came back; narrow on the server with ``--where``
instead, which is ordinary XQL placed after the dataset.

Log rows name users, hosts and rule names. ``--csv`` is refused anywhere inside
this repository.
"""

from __future__ import annotations

import argparse
import csv
import json
import re
import sys
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from xsoar_dev.client import CortexApiError, CortexClient  # noqa: E402
from xsoar_dev.config import load_profile  # noqa: E402
from xsoar_dev.xql import XqlError, run_query  # noqa: E402

# The audit APIs refuse a page larger than this.
PAGE = 100

SPAN = re.compile(r"^(\d+)\s*([mhdw])$", re.I)
SPAN_UNITS = {"m": "minutes", "h": "hours", "d": "days", "w": "weeks"}

DATASET_NAME = re.compile(r"^[A-Za-z_][\w]*$")


class RefusedError(RuntimeError):
    """The request cannot be run as asked. The message is for the operator."""


@dataclass(frozen=True)
class Source:
    """Somewhere logs live, and which of its fields are worth a column."""

    name: str
    about: str
    columns: tuple[str, ...]
    endpoint: str = ""
    dataset: str = ""
    time_field: str = "_time"
    user_field: str = ""
    result_field: str = ""
    type_field: str = ""
    subtype_field: str = ""

    @property
    def spends_quota(self) -> bool:
        return not self.endpoint


SOURCES = {
    s.name: s
    for s in (
        Source(
            "management",
            "who changed what in the console or by API: rules, integrations, users, cases",
            ("AUDIT_OWNER_NAME", "AUDIT_ENTITY", "AUDIT_ENTITY_SUBTYPE", "AUDIT_RESULT"),
            endpoint="/public_api/v1/audits/management_logs",
            time_field="AUDIT_INSERT_TIME",
            user_field="email",
            result_field="result",
            type_field="type",
            subtype_field="sub_type",
        ),
        Source(
            "agents",
            "what endpoints' agents reported: installs, upgrades, policy, errors",
            ("ENDPOINTNAME", "CATEGORY", "TYPE", "SUBTYPE", "RESULT"),
            endpoint="/public_api/v1/audits/agents_reports",
            time_field="TIMESTAMP",
            result_field="result",
            type_field="type",
            subtype_field="sub_type",
        ),
        Source(
            "integrations",
            "collection integrations and collectors: status changes, parse and fetch errors",
            ("classification", "collector_type", "instance"),
            dataset="collection_auditing",
        ),
        Source(
            "correlations",
            "every scheduled run of every correlation rule, and why a run failed",
            ("status", "rule_id", "name", "failure_reason"),
            dataset="correlations_auditing",
        ),
        Source(
            "ingestion",
            "data ingestion health by source",
            (),
            dataset="data_ingestion_health",
        ),
        Source(
            "parsing",
            "events a parsing rule could not parse, with the rule and the error",
            ("error_category",),
            dataset="parsing_rules_errors",
        ),
        Source(
            "playbooks",
            "playbook runs",
            ("playbook_status", "playbook_name", "entity_id"),
            dataset="playbook_runs",
        ),
        Source(
            "playbook-tasks",
            "the tasks inside playbook runs",
            ("task_status", "task_name", "entity_id"),
            dataset="playbook_tasks",
        ),
        Source(
            "forwarding",
            "event forwarding errors",
            (),
            dataset="event_forwarding_errors",
        ),
    )
}

# Text that carries the row's meaning, shown in full under the columns.
DESCRIPTION_FIELDS = (
    "AUDIT_DESCRIPTION",
    "DESCRIPTION",
    "description",
    "error_message",
    "failure_reason",
    "error",
    "message",
)


# --------------------------------------------------------------------------
# the time frame


def parse_when(text: str, now: datetime) -> datetime:
    """A point in time: a span back from ``now``, or a date or date-time.

    A value with no offset is local time — the clock the asker was reading.
    """
    text = text.strip()
    if text.lower() == "now":
        return now
    span = SPAN.match(text)
    if span:
        return now - timedelta(**{SPAN_UNITS[span.group(2).lower()]: int(span.group(1))})
    try:
        when = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError as exc:
        raise RefusedError(
            f"cannot read {text!r} as a time. Use a span back from now (90m, 24h, 7d, 2w) "
            "or a date or date-time (2026-09-17, 2026-09-17T14:30)."
        ) from exc
    return when if when.tzinfo else when.astimezone()


def window(since: str, until: str | None, now: datetime | None = None) -> tuple[datetime, datetime]:
    now = now or datetime.now().astimezone()
    start, end = parse_when(since, now), parse_when(until, now) if until else now
    if start >= end:
        raise RefusedError(
            f"the window is empty: {start.isoformat()} is not before {end.isoformat()}"
        )
    if end > now + timedelta(minutes=1):
        raise RefusedError(f"--until {end.isoformat()} is in the future")
    return start, end


def millis(when: datetime) -> int:
    return int(when.timestamp() * 1000)


def describe_window(start: datetime, end: datetime) -> str:
    def both(when: datetime) -> str:
        utc = when.astimezone(UTC)
        return f"{when:%Y-%m-%d %H:%M} {when:%Z} ({utc:%Y-%m-%d %H:%M} UTC)"

    return f"from {both(start)}\n  to   {both(end)}   [{end - start}]"


# --------------------------------------------------------------------------
# searching


def matches(row: dict, needle: str | None) -> bool:
    return not needle or needle.lower() in json.dumps(row, default=str).lower()


def api_filters(source: Source, start: datetime, end: datetime, args: argparse.Namespace) -> list:
    filters = [
        {"field": "timestamp", "operator": "gte", "value": millis(start)},
        {"field": "timestamp", "operator": "lte", "value": millis(end)},
    ]
    for flag, field, values in (
        ("--user", source.user_field, args.user),
        ("--result", source.result_field, [v.upper() for v in args.result]),
        ("--type", source.type_field, args.type),
        ("--sub-type", source.subtype_field, args.sub_type),
    ):
        if not values:
            continue
        if not field:
            raise RefusedError(f"{source.name} cannot be filtered with {flag}; use --contains.")
        filters.append({"field": field, "operator": "in", "value": values})
    return filters


def search_api(
    client: CortexClient,
    source: Source,
    start: datetime,
    end: datetime,
    args: argparse.Namespace,
) -> tuple[list[dict], int, int]:
    """(rows newest first, rows the tenant matched, rows read). Costs no quota."""
    filters = api_filters(source, start, end, args)
    rows: list[dict] = []
    read = total = 0
    while len(rows) < args.limit and read < args.max_scan:
        request = {
            "search_from": read,
            "search_to": read + PAGE,
            "filters": filters,
            "sort": {"field": "timestamp", "keyword": "desc"},
        }
        reply = client.post(source.endpoint, request).get("reply", {})
        page = reply.get("data") or []
        total = int(reply.get("total_count") or 0)
        read += len(page)
        rows.extend(row for row in page if matches(row, args.contains))
        if args.contains and read % 2000 == 0:
            print(f"  … {read} of {total} read, {len(rows)} match", file=sys.stderr)
        if len(page) < PAGE:
            break
    return rows[: args.limit], total, read


def build_query(dataset: str, where: list[str], limit: int) -> str:
    if not DATASET_NAME.match(dataset):
        raise RefusedError(f"{dataset!r} is not a dataset name")
    stages = [f"dataset = {dataset}", *(f"| filter {clause}" for clause in where)]
    return "\n".join([*stages, "| sort desc _time", f"| limit {limit}"])


# --------------------------------------------------------------------------
# output


def when_of(row: dict, source: Source) -> str:
    value = row.get(source.time_field)
    if isinstance(value, (int, float)) and value > 0:
        return f"{datetime.fromtimestamp(value / 1000).astimezone():%Y-%m-%d %H:%M:%S}"
    return str(value or "")


def print_rows(rows: list[dict], source: Source) -> None:
    """One record per block: time and the telling fields, then its text in full."""
    for row in rows:
        head = "  ".join(str(row.get(c)) for c in source.columns if row.get(c) not in (None, ""))
        print(f"{when_of(row, source)}  {head}".rstrip())
        text = next((row[f] for f in DESCRIPTION_FIELDS if row.get(f)), None)
        if text:
            print(f"    {text}")
        elif not source.columns:
            shown = {k: v for k, v in row.items() if v not in (None, "") and k != source.time_field}
            print(f"    {json.dumps(shown, default=str)}")


def safe_csv_path(raw: Path) -> Path:
    out = raw.expanduser().resolve()
    repo = Path(__file__).resolve().parent.parent
    if repo in out.parents:
        raise RefusedError(
            f"refusing to write tenant data inside the repository ({out}).\n"
            "Log rows name users and hosts — write outside the working tree, e.g. ~/xsiam/output/"
        )
    out.parent.mkdir(parents=True, exist_ok=True)
    return out


def write_csv(path: Path, rows: list[dict], source: Source) -> None:
    fields = ["when", *dict.fromkeys(key for row in rows for key in row)]
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields)
        writer.writeheader()
        for row in rows:
            flat = {
                k: json.dumps(v, default=str) if isinstance(v, (dict, list)) else v
                for k, v in row.items()
            }
            writer.writerow({"when": when_of(row, source), **flat})
    path.chmod(0o600)


def print_sources() -> None:
    for source in SOURCES.values():
        cost = "spends XQL quota" if source.spends_quota else "no quota"
        where = source.dataset or source.endpoint
        print(f"  {source.name:16} {source.about}\n  {'':16} {where}  [{cost}]")
    print("\n  --dataset NAME   any other dataset, by name  [spends XQL quota]")


# --------------------------------------------------------------------------


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        prog="search_logs",
        description="Search the tenant's audit, integration and rule logs over a time frame.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    ap.add_argument("source", nargs="?", choices=sorted(SOURCES), help="which log to search")
    ap.add_argument("--list", action="store_true", help="list the sources and stop")
    ap.add_argument("--dataset", metavar="NAME", help="search this dataset instead of a source")
    ap.add_argument("--profile", default=None, help="credentials.yaml profile (default: default)")

    frame = ap.add_argument_group("the time frame")
    frame.add_argument(
        "--since", metavar="WHEN", help="start: 90m, 24h, 7d, 2w, 2026-09-17 or 2026-09-17T14:30"
    )
    frame.add_argument("--until", metavar="WHEN", help="end, same forms (default: now)")

    find = ap.add_argument_group("narrowing")
    find.add_argument("--contains", metavar="TEXT", help="text anywhere in a row, any case")
    find.add_argument(
        "--user", action="append", default=[], metavar="EMAIL", help="management: who; repeatable"
    )
    find.add_argument(
        "--result",
        action="append",
        default=[],
        metavar="RESULT",
        help="audit APIs: SUCCESS, FAIL or PARTIAL; repeatable",
    )
    find.add_argument(
        "--type",
        action="append",
        default=[],
        metavar="TYPE",
        help="audit APIs: the entity, as the log prints it (INCIDENT_MANAGEMENT); repeatable",
    )
    find.add_argument(
        "--sub-type",
        action="append",
        default=[],
        metavar="SUBTYPE",
        help='audit APIs: the action ("Change Case Status"); repeatable',
    )
    find.add_argument(
        "--where",
        action="append",
        default=[],
        metavar="XQL",
        help="datasets: a filter expression run on the tenant; repeatable",
    )
    find.add_argument("--limit", type=int, default=200, metavar="N", help="rows to return")
    find.add_argument(
        "--max-scan",
        type=int,
        default=20000,
        metavar="N",
        help="audit APIs: rows to read at most while looking for --contains",
    )

    out = ap.add_argument_group("output")
    out.add_argument("--csv", type=Path, metavar="PATH", help="write every field of every row")
    out.add_argument("--json", action="store_true", help="print the rows as JSON")
    out.add_argument(
        "--print-query", action="store_true", help="datasets: show the XQL and window, send nothing"
    )
    out.add_argument("--wait", type=int, default=180, metavar="SECS", help="how long to poll XQL")
    out.add_argument("--timeout", type=int, default=90, help="seconds to wait on each request")
    args = ap.parse_args(argv)

    if args.list:
        print_sources()
        return 0
    if bool(args.source) == bool(args.dataset):
        ap.error("name one source, or --dataset NAME; --list shows the sources")
    if not args.since:
        ap.error("--since is required: 90m, 24h, 7d, or a date")
    if args.limit < 1:
        ap.error("--limit must be at least 1")

    source = (
        SOURCES[args.source] if args.source else Source(args.dataset, "", (), dataset=args.dataset)
    )
    if source.spends_quota and (args.user or args.result or args.type or args.sub_type):
        ap.error("--user, --result, --type and --sub-type are for the audit APIs; use --where")
    if not source.spends_quota and args.where:
        ap.error("--where is XQL, for datasets; the audit APIs take --user, --result, --contains")

    start, end = window(args.since, args.until)
    csv_path = safe_csv_path(args.csv) if args.csv else None
    query = build_query(source.dataset, args.where, args.limit) if source.spends_quota else ""

    note = sys.stderr if args.json else sys.stdout
    if args.print_query:
        print(f"  {describe_window(start, end)}\n\n{query or '(an audit API; there is no query)'}")
        return 0

    profile = load_profile(args.profile)
    client = CortexClient(profile, timeout=args.timeout)
    print(f"tenant : {profile.public_api_url}", file=note)
    print(f"source : {source.name}  ({source.dataset or source.endpoint})", file=note)
    print(f"  {describe_window(start, end)}\n", file=note)

    try:
        if source.spends_quota:
            result = run_query(
                client,
                query,
                minutes=0,
                limit=args.limit,
                wait=args.wait,
                window=(millis(start), millis(end)),
            )
            # The results stream does not keep the query's order.
            fetched = sorted(result.rows, key=lambda r: r.get("_time") or 0, reverse=True)
            rows = [row for row in fetched if matches(row, args.contains)]
            summary = f"{len(rows)} row(s) shown; quota cost {result.cost:g}"
            if result.remaining is not None:
                summary += f", {result.remaining:,.2f} remaining"
            if len(fetched) >= args.limit:
                summary += f"\nnewest {args.limit} only — the limit was reached, there may be more"
                if args.contains:
                    summary += "; --contains saw only these, so narrow with --where"
        else:
            rows, total, read = search_api(client, source, start, end, args)
            summary = (
                f"{len(rows)} row(s) shown; {total} in the window, {read} read; no quota spent"
            )
            if args.contains and read >= args.max_scan and read < total:
                summary += f"\nstopped at --max-scan {args.max_scan}; older rows were not searched"
            elif not args.contains and total > len(rows):
                summary += f"\nnewest {len(rows)} only; raise --limit, or narrow the window"
    except CortexApiError as exc:
        print(f"HTTP {exc.status}: {(exc.body or '')[:500]}", file=sys.stderr)
        return 1
    except XqlError as exc:
        print(f"XQL: {exc}", file=sys.stderr)
        return 1

    if args.json:
        print(json.dumps(rows, indent=2, default=str))
    else:
        print_rows(rows, source)
    if csv_path:
        write_csv(csv_path, rows, source)
        summary += f"\nwrote {len(rows)} row(s) to {csv_path}"
    print(f"\n{summary}", file=note)
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except RefusedError as exc:
        print(f"\nrefused: {exc}", file=sys.stderr)
        raise SystemExit(2) from None
