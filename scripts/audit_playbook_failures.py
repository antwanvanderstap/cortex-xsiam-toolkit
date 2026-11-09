"""Why are playbooks failing on XSIAM? The evidence, grouped, from the tenant's own datasets.

    # the last seven days on the default profile: failed and waiting runs, task
    # errors grouped by playbook, task and message, and the alerts behind them
    python scripts/audit_playbook_failures.py

    # a longer window, another tenant, the report as a PDF for the team
    python scripts/audit_playbook_failures.py --days 14 --pdf ~/xsiam/output/playbooks.pdf

    # every error group as a row, for a spreadsheet
    python scripts/audit_playbook_failures.py --csv ~/xsiam/output/playbook-failures.csv

    # keep what the tenant answered, and rerun the analysis from it without the tenant
    python scripts/audit_playbook_failures.py --save-dir ~/xsiam/output/playbooks-2026-09-22
    python scripts/audit_playbook_failures.py --from-dir ~/xsiam/output/playbooks-2026-09-22

What it reads
-------------
XSIAM keeps its automation's history in three datasets, and this reads them by
XQL, which spends a little quota (well under one unit for a week):

* ``playbook_runs`` — one row per status change of each (issue, playbook)
  pair. The newest row per pair is the run's final status: ``completed``,
  ``failed`` or ``waiting``. A run left in ``waiting`` after a task errored is
  what an analyst sees as a failed playbook on the alert.
* ``playbook_tasks`` — one row per task execution, with ``task_status``
  ``Error`` for the ones that failed. Built-in and custom scripts record an
  error with **no message**; condition tasks and the playbook's own error
  handling carry text. So the message alone rarely says why.
* ``alerts`` — joined on the issue id for the alert's name and source. That
  join is what usually says why: a task that errors on every alert of one
  kind and completes on every alert of another is a playbook run on the wrong
  alerts, whatever the empty message says.

What it shows
-------------
Runs by playbook and final status; every task-error group — playbook, task,
script, message — with how many errors, over how many issues, in what window,
and the alert names behind them; and errors per day. A task of type
``playbook`` in ``Error`` is a sub-playbook that failed, so it is marked as a
cascade and the root is the group underneath it.

For the largest groups whose error has no message, the alerts on which the
same task **completed** are fetched too, and the two lists are set side by
side (``--contrast``, on by default for the top five): names that appear only
on the errored side are the finding.

The management audit log, on XSIAM and on XSOAR where a playbook reaches
across, is where the change history behind a one-off cluster lives;
``search_logs.py management`` reads it, and this script says which windows to
look at. Nothing here decides a root cause; the tables are the evidence and
the conclusion belongs to whoever owns the playbook.

The output holds alert and rule names, so ``--csv``, ``--pdf`` and
``--save-dir`` are refused inside the repository and written owner-only.
Nothing is written to the tenant.
"""

from __future__ import annotations

import argparse
import collections
import csv
import json
import os
import re
import sys
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from xsoar_dev.client import CortexClient  # noqa: E402
from xsoar_dev.config import load_profile  # noqa: E402
from xsoar_dev.xql import XqlError, run_query  # noqa: E402

DEFAULT_OUT = "~/xsiam/output"

# Issue ids are numbers; a job's run carries "job-<uuid>" and has no alert.
ISSUE_ID = re.compile(r"^\d+$")

# How many alert ids go in one `in (...)` filter.
CHUNK = 500

# Rows fetched per listing query; the summary queries aggregate on the tenant.
LIMIT = 5000

# Final run statuses that are not a clean finish.
STUCK = ("failed", "waiting")

# Task types whose error is another playbook's failure, not this one's.
CASCADE_TYPES = ("playbook",)

# Alert names listed per group.
TOP_NAMES = 6


@dataclass
class Evidence:
    """What the tenant answered, enough to rerun the analysis without it."""

    tenant: str
    days: int
    read_at: str
    runs: list[dict]  # per playbook and final status: runs
    stuck: list[dict]  # failed / waiting (issue, playbook) pairs
    errors: list[dict]  # task executions in Error
    alerts: dict[str, dict]  # issue id -> alert name, source, severity
    completed: dict[str, list[str]] = field(default_factory=dict)  # group key -> issue ids
    cost: float = 0.0

    def to_json(self) -> dict:
        return {
            "tenant": self.tenant,
            "days": self.days,
            "read_at": self.read_at,
            "runs": self.runs,
            "stuck": self.stuck,
            "errors": self.errors,
            "alerts": self.alerts,
            "completed": self.completed,
            "cost": self.cost,
        }

    @classmethod
    def from_json(cls, data: dict) -> Evidence:
        return cls(
            tenant=str(data.get("tenant") or ""),
            days=int(data.get("days") or 0),
            read_at=str(data.get("read_at") or ""),
            runs=list(data.get("runs") or []),
            stuck=list(data.get("stuck") or []),
            errors=list(data.get("errors") or []),
            alerts=dict(data.get("alerts") or {}),
            completed=dict(data.get("completed") or {}),
            cost=float(data.get("cost") or 0.0),
        )


@dataclass
class Group:
    """One kind of task error: the same playbook, task, script and message."""

    playbook_id: str
    playbook: str
    task: str
    script: str
    message: str
    kind: str
    count: int = 0
    issues: set = field(default_factory=set)
    first: int = 0
    last: int = 0
    names: collections.Counter = field(default_factory=collections.Counter)

    @property
    def cascade(self) -> bool:
        return self.kind in CASCADE_TYPES

    @property
    def key(self) -> str:
        return "|".join((self.playbook_id, self.task, self.script, self.message))


# --------------------------------------------------------------------------
# reading


def progress(message: str) -> None:
    if sys.stderr.isatty():
        print(f"  … {message}", file=sys.stderr, flush=True)


def query(
    client: CortexClient, xql: str, minutes: int, limit: int, spent: list[float]
) -> list[dict]:
    result = run_query(client, xql, minutes=minutes, limit=limit, wait=300)
    spent.append(result.cost)
    if result.truncated:
        print(
            f"warning: {result.matched} rows matched and {len(result.rows)} were read; "
            "the picture is partial. Narrow --days.",
            file=sys.stderr,
        )
    return result.rows


def message_of(row: dict) -> str:
    """The error text a task row carries, or blank: scripts record none."""
    text = row.get("error") or ""
    if not text and isinstance(row.get("errors"), list):
        text = " | ".join(str(e) for e in row["errors"] if e)
    return " ".join(str(text).split())


def read_alerts(
    client: CortexClient, ids: set[str], minutes: int, spent: list[float]
) -> dict[str, dict]:
    """The alert behind each issue id, in chunks; jobs have none and are skipped."""
    wanted = sorted(i for i in ids if ISSUE_ID.match(i))
    found: dict[str, dict] = {}
    for start in range(0, len(wanted), CHUNK):
        chunk = ", ".join(wanted[start : start + CHUNK])
        rows = query(
            client,
            f"dataset = alerts | filter alert_id in ({chunk}) "
            "| fields alert_id, alert_name, alert_source, severity",
            minutes,
            CHUNK,
            spent,
        )
        for row in rows:
            found[str(row.get("alert_id"))] = {
                "alert_name": row.get("alert_name") or "",
                "alert_source": row.get("alert_source") or "",
                "severity": row.get("severity") or "",
            }
    return found


def read_tenant(profile_name: str | None, days: int, contrast: int, timeout: int) -> Evidence:
    profile = load_profile(profile_name)
    print(f"tenant : {profile.public_api_url}", file=sys.stderr)
    print(f"profile: {profile.name}\n", file=sys.stderr)
    client = CortexClient(profile, timeout=timeout)
    minutes = days * 1440
    spent: list[float] = []

    progress("runs by playbook and final status")
    runs = query(
        client,
        "dataset = playbook_runs | sort desc _time | dedup entity_id, playbook_id "
        "| comp count() as runs by playbook_id, playbook_name, playbook_status",
        minutes,
        LIMIT,
        spent,
    )
    progress("runs that ended failed or waiting")
    statuses = ", ".join(f'"{status}"' for status in STUCK)
    stuck = query(
        client,
        "dataset = playbook_runs | sort desc _time | dedup entity_id, playbook_id "
        f"| filter playbook_status in ({statuses}) "
        "| fields entity_id, playbook_id, playbook_name, playbook_status, is_sub_playbook, "
        "parent_playbooks, _time",
        minutes,
        LIMIT,
        spent,
    )
    progress("task executions in Error")
    errors = query(
        client,
        'dataset = playbook_tasks | filter task_status = "Error" '
        "| fields entity_id, task_playbook_id, task_name, script_name, type, error, errors, _time",
        minutes,
        LIMIT,
        spent,
    )
    for row in errors:
        row["message"] = message_of(row)
        row.pop("errors", None)

    ids = {str(r.get("entity_id")) for r in [*stuck, *errors]}
    progress(f"the alerts behind {len(ids)} issues")
    alerts = read_alerts(client, ids, minutes, spent)

    evidence = Evidence(
        tenant=profile.public_api_url,
        days=days,
        read_at=datetime.now(UTC).isoformat(timespec="seconds"),
        runs=runs,
        stuck=stuck,
        errors=errors,
        alerts=alerts,
    )
    names = playbook_names(evidence)
    for group in [g for g in groups_of(evidence, names) if not g.message and not g.cascade][
        :contrast
    ]:
        progress(f"where {group.task!r} completed instead")
        rows = query(
            client,
            f'dataset = playbook_tasks | filter task_status = "Completed" and task_playbook_id = '
            f'"{group.playbook_id}" and task_name = "{group.task}" | fields entity_id',
            minutes,
            CHUNK,
            spent,
        )
        done = sorted({str(r.get("entity_id")) for r in rows})
        evidence.completed[group.key] = done
        evidence.alerts.update(
            read_alerts(client, set(done) - set(evidence.alerts), minutes, spent)
        )
    evidence.cost = round(sum(spent), 4)
    return evidence


# --------------------------------------------------------------------------
# the analysis, offline


def playbook_names(evidence: Evidence) -> dict[str, str]:
    names: dict[str, str] = {}
    for row in [*evidence.runs, *evidence.stuck]:
        if row.get("playbook_id") and row.get("playbook_name"):
            names.setdefault(str(row["playbook_id"]), str(row["playbook_name"]))
    return names


def alert_name(evidence: Evidence, issue: str) -> str:
    found = evidence.alerts.get(str(issue))
    if found:
        return found.get("alert_name") or "(unnamed alert)"
    return "(job, no alert)" if not ISSUE_ID.match(str(issue)) else "(alert not in window)"


def stamp_of(row: dict) -> int:
    """The row's ``_time`` as epoch milliseconds; the tenant has sent it as a number and,
    since November 2026, as text such as ``2026-11-04 18:33:38.539721 UTC``."""
    raw = row.get("_time")
    if raw in (None, ""):
        return 0
    if isinstance(raw, (int, float)):
        return int(raw)
    text = str(raw).strip()
    if text.isdigit():
        return int(text)
    text = re.sub(r"\s*UTC$", "", text)
    try:
        parsed = datetime.fromisoformat(text.replace(" ", "T"))
    except ValueError:
        return 0
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return int(parsed.timestamp() * 1000)


def groups_of(evidence: Evidence, names: dict[str, str] | None = None) -> list[Group]:
    """Task errors grouped by playbook, task, script and message, largest first."""
    names = names or playbook_names(evidence)
    found: dict[str, Group] = {}
    for row in evidence.errors:
        pid = str(row.get("task_playbook_id") or "")
        group = Group(
            playbook_id=pid,
            playbook=names.get(pid, pid or "(unknown playbook)"),
            task=str(row.get("task_name") or ""),
            script=str(row.get("script_name") or ""),
            message=row.get("message") or message_of(row),
            kind=str(row.get("type") or ""),
        )
        group = found.setdefault(group.key, group)
        stamp = stamp_of(row)
        group.count += 1
        group.issues.add(str(row.get("entity_id")))
        group.first = min(group.first or stamp, stamp)
        group.last = max(group.last, stamp)
        group.names[alert_name(evidence, str(row.get("entity_id")))] += 1
    return sorted(found.values(), key=lambda g: (-g.count, g.playbook, g.task))


def stuck_by_playbook(evidence: Evidence) -> list[tuple[str, str, int]]:
    """(playbook, status, runs) for every playbook with a run not completed."""
    counts: collections.Counter = collections.Counter()
    for row in evidence.runs:
        if row.get("playbook_status") in STUCK:
            counts[(str(row.get("playbook_name")), str(row.get("playbook_status")))] += int(
                row.get("runs") or 0
            )
    return sorted(((p, s, n) for (p, s), n in counts.items()), key=lambda t: (-t[2], t[0]))


def run_totals(evidence: Evidence) -> collections.Counter:
    totals: collections.Counter = collections.Counter()
    for row in evidence.runs:
        totals[str(row.get("playbook_status"))] += int(row.get("runs") or 0)
    return totals


def timeline(evidence: Evidence) -> list[tuple[str, str, int]]:
    """(UTC day, task, errors), by day then by count."""
    counts: collections.Counter = collections.Counter()
    for row in evidence.errors:
        day = datetime.fromtimestamp(stamp_of(row) / 1000, UTC).strftime("%Y-%m-%d")
        counts[(day, str(row.get("task_name") or ""))] += 1
    return sorted(((d, t, n) for (d, t), n in counts.items()), key=lambda t: (t[0], -t[2]))


def contrast(evidence: Evidence, group: Group) -> tuple[collections.Counter, list[str]]:
    """(alert names where the task completed, names seen only where it errored)."""
    done: collections.Counter = collections.Counter()
    for issue in evidence.completed.get(group.key, []):
        done[alert_name(evidence, issue)] += 1
    if not done:
        return done, []
    only = [name for name in group.names if name not in done]
    return done, only


def when(stamp: int) -> str:
    return datetime.fromtimestamp(stamp / 1000, UTC).strftime("%Y-%m-%d %H:%M") if stamp else "?"


def top_names(counter: collections.Counter, limit: int = TOP_NAMES) -> str:
    listed = ", ".join(f"{name} ({n})" for name, n in counter.most_common(limit))
    more = len(counter) - limit
    return listed + (f", and {more} more" if more > 0 else "")


# --------------------------------------------------------------------------
# output


def report(evidence: Evidence) -> None:
    totals = run_totals(evidence)
    print(f"tenant : {evidence.tenant}   last {evidence.days} day(s), read {evidence.read_at}")
    print(
        f"runs   : {sum(totals.values())} — "
        + ", ".join(f"{n} {s}" for s, n in totals.most_common())
    )
    kinds = len(groups_of(evidence))
    print(f"errors : {len(evidence.errors)} task execution(s) across {kinds} kind(s)")
    print(f"quota  : {evidence.cost:g}\n")

    stuck = stuck_by_playbook(evidence)
    if stuck:
        print("runs that did not complete, by playbook (final status per issue and playbook):")
        for playbook, status, n in stuck:
            print(f"  {n:>5}  {status:9} {playbook}")
        print()

    print("task errors, largest group first:")
    for i, group in enumerate(groups_of(evidence), start=1):
        head = f"{group.playbook} › {group.task}"
        if group.script:
            head += f" [{group.script}]"
        print(f"\n  {i}. {head}")
        print(
            f"     {group.count} error(s) on {len(group.issues)} issue(s), "
            f"{when(group.first)} to {when(group.last)} UTC"
        )
        if group.cascade:
            print("     a sub-playbook that failed; the cause is in that playbook's own group")
        print(
            f"     message: {group.message or '(none recorded — the alert names are the evidence)'}"
        )
        print(f"     alerts : {top_names(group.names)}")
        done, only = contrast(evidence, group)
        if done:
            print(f"     completed on: {top_names(done)}")
            if only:
                print(f"     errors only on: {', '.join(only)}")

    days = timeline(evidence)
    if days:
        print("\nerrors per day (UTC):")
        for day, task, n in days:
            print(f"  {day}  {n:>4}  {task}")
    print(
        "\nOne-off clusters: search_logs.py management --since/--until around the window above, "
        "on this tenant and on XSOAR where a task reaches across."
    )


CSV_COLUMNS = (
    "playbook",
    "task",
    "script",
    "task_type",
    "cascade",
    "message",
    "errors",
    "issues",
    "first_utc",
    "last_utc",
    "alert_names",
    "completed_on",
    "errors_only_on",
)


def csv_rows(evidence: Evidence) -> list[dict]:
    rows = []
    for group in groups_of(evidence):
        done, only = contrast(evidence, group)
        rows.append(
            {
                "playbook": group.playbook,
                "task": group.task,
                "script": group.script,
                "task_type": group.kind,
                "cascade": "yes" if group.cascade else "",
                "message": group.message,
                "errors": group.count,
                "issues": len(group.issues),
                "first_utc": when(group.first),
                "last_utc": when(group.last),
                "alert_names": "; ".join(f"{n} ({c})" for n, c in group.names.most_common()),
                "completed_on": "; ".join(f"{n} ({c})" for n, c in done.most_common()),
                "errors_only_on": "; ".join(only),
            }
        )
    return rows


def safe_path(raw: Path) -> Path:
    out = raw.expanduser().resolve()
    repo = Path(__file__).resolve().parent.parent
    if out == repo or repo in out.parents:
        raise SystemExit(
            f"refusing to write tenant data inside the repository ({out}). "
            f"Alert and rule names are tenant data; use {DEFAULT_OUT}"
        )
    out.parent.mkdir(parents=True, exist_ok=True)
    return out


def private(path: Path) -> None:
    os.chmod(path, 0o600)


def write_csv(path: Path, evidence: Evidence) -> None:
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=CSV_COLUMNS)
        writer.writeheader()
        writer.writerows(csv_rows(evidence))
    private(path)


def write_pdf(path: Path, evidence: Evidence) -> None:
    """The same evidence as a document: summary, runs, error groups, timeline."""
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import letter
    from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
    from reportlab.lib.units import inch
    from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

    ss = getSampleStyleSheet()
    h1 = ParagraphStyle("h1", parent=ss["Heading1"], fontSize=16, spaceAfter=6)
    h2 = ParagraphStyle("h2", parent=ss["Heading2"], fontSize=12.5, spaceBefore=12, spaceAfter=5)
    body = ParagraphStyle("body", parent=ss["Normal"], fontSize=9.5, leading=13, spaceAfter=6)
    small = ParagraphStyle(
        "small", parent=body, fontSize=8, leading=10.5, textColor=colors.HexColor("#555555")
    )
    cell = ParagraphStyle("cell", parent=body, fontSize=8.5, leading=11, spaceAfter=0)

    def esc(text: object) -> str:
        return str(text).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")

    def table(data: list[list[object]], widths: list[float]) -> Table:
        made = Table(
            [[Paragraph(esc(c), cell) for c in row] for row in data], colWidths=widths, repeatRows=1
        )
        made.setStyle(
            TableStyle(
                [
                    ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#c8ced6")),
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#e8edf3")),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ("TOPPADDING", (0, 0), (-1, -1), 3),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
                ]
            )
        )
        return made

    def footer(canvas, doc):
        canvas.saveState()
        canvas.setFont("Helvetica", 8)
        canvas.setFillColor(colors.HexColor("#777777"))
        canvas.drawString(0.9 * inch, 0.55 * inch, "Internal: holds alert and rule names.")
        canvas.drawRightString(letter[0] - 0.9 * inch, 0.55 * inch, f"Page {doc.page}")
        canvas.restoreState()

    totals = run_totals(evidence)
    story = [
        Paragraph("Playbook failures on XSIAM", h1),
        Paragraph(
            f"{esc(evidence.tenant)}, last {evidence.days} day(s), read {esc(evidence.read_at)}. "
            "Evidence from the tenant's playbook_runs, playbook_tasks and alerts datasets, "
            "read-only. "
            "The tables are the evidence; the conclusion belongs to whoever owns each playbook.",
            small,
        ),
        Spacer(1, 4),
        Paragraph(
            f"{sum(totals.values())} runs: "
            + ", ".join(f"{n} {esc(s)}" for s, n in totals.most_common())
            + f". {len(evidence.errors)} task executions ended in error, "
            + f"in {len(groups_of(evidence))} kinds.",
            body,
        ),
    ]
    stuck = stuck_by_playbook(evidence)
    if stuck:
        story.append(Paragraph("Runs that did not complete", h2))
        story.append(
            table(
                [["Playbook", "Final status", "Runs"], *[[p, s, n] for p, s, n in stuck]],
                [4.4 * inch, 1.2 * inch, 0.8 * inch],
            )
        )
    story.append(Paragraph("Task errors, largest group first", h2))
    for i, group in enumerate(groups_of(evidence), start=1):
        head = f"{i}. {esc(group.playbook)} › {esc(group.task)}"
        if group.script:
            head += f" [{esc(group.script)}]"
        story.append(Paragraph(f"<b>{head}</b>", body))
        lines = [
            f"{group.count} error(s) on {len(group.issues)} issue(s), "
            f"{when(group.first)} to {when(group.last)} UTC."
        ]
        if group.cascade:
            lines.append("A sub-playbook that failed; the cause is in that playbook's own group.")
        lines.append(
            f"Message: {esc(group.message) or '(none recorded; the alert names are the evidence)'}"
        )
        story.append(Paragraph(" ".join(lines), body))
        rows = [["Alert", "Errors"], *[[n, c] for n, c in group.names.most_common(12)]]
        done, only = contrast(evidence, group)
        if done:
            names = sorted(set(group.names) | set(done), key=lambda n: -(group.names[n] + done[n]))[
                :14
            ]
            rows = [
                ["Alert", "Errors", "Completed"],
                *[[n, group.names[n] or "", done[n] or ""] for n in names],
            ]
            story.append(table(rows, [4.4 * inch, 1.0 * inch, 1.0 * inch]))
            if only:
                story.append(Paragraph(f"Errors only on: {esc(', '.join(only))}", small))
        else:
            story.append(table(rows, [5.4 * inch, 1.0 * inch]))
        story.append(Spacer(1, 6))
    days = timeline(evidence)
    if days:
        story.append(Paragraph("Errors per day (UTC)", h2))
        story.append(
            table(
                [["Day", "Task", "Errors"], *[[d, t, n] for d, t, n in days]],
                [1.1 * inch, 4.5 * inch, 0.8 * inch],
            )
        )
    doc = SimpleDocTemplate(
        str(path),
        pagesize=letter,
        leftMargin=0.9 * inch,
        rightMargin=0.9 * inch,
        topMargin=0.8 * inch,
        bottomMargin=0.9 * inch,
        title="Playbook failures on XSIAM",
        subject=f"{evidence.tenant}, {evidence.days} days",
    )
    doc.build(story, onFirstPage=footer, onLaterPages=footer)
    private(path)


def save(evidence: Evidence, out: Path) -> Path:
    out.mkdir(parents=True, exist_ok=True)
    out.chmod(0o700)
    path = out / "playbook_failures.json"
    path.write_text(json.dumps(evidence.to_json(), indent=1), encoding="utf-8")
    private(path)
    return path


def load(source: Path) -> Evidence:
    path = source.expanduser()
    if path.is_dir():
        path = path / "playbook_failures.json"
    return Evidence.from_json(json.loads(path.read_text(encoding="utf-8")))


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        description="Why playbooks fail on XSIAM: runs, task errors and the alerts behind them.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    ap.add_argument("--profile", default=None, help="credentials.yaml profile (default: default)")
    ap.add_argument("--days", type=int, default=7, help="how far back to read (default 7)")
    ap.add_argument(
        "--contrast",
        type=int,
        default=5,
        metavar="N",
        help="for the N largest groups with no message, also fetch where the task completed "
        "(default 5; 0 off)",
    )
    ap.add_argument(
        "--from-dir",
        type=Path,
        metavar="DIR",
        help="rerun the analysis from a --save-dir, no tenant",
    )
    out = ap.add_argument_group("output (outside the repository)")
    out.add_argument("--csv", type=Path, metavar="PATH", help="one row per error group")
    out.add_argument("--pdf", type=Path, metavar="PATH", help="the report as a document")
    out.add_argument("--json", action="store_true", help="print the evidence as JSON")
    out.add_argument("--save-dir", type=Path, metavar="DIR", help="keep what the tenant answered")
    ap.add_argument("--timeout", type=int, default=120)
    return ap


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    for chosen in (args.csv, args.pdf):
        if chosen:
            safe_path(chosen)
    try:
        if args.from_dir:
            evidence = load(args.from_dir)
        else:
            evidence = read_tenant(args.profile, args.days, args.contrast, args.timeout)
    except XqlError as exc:
        print(f"✗ the tenant refused a query: {exc}", file=sys.stderr)
        return 1
    if args.save_dir:
        print(f"saved: {save(evidence, safe_path(args.save_dir / 'x').parent)}", file=sys.stderr)
    if args.json:
        print(json.dumps(evidence.to_json(), indent=1))
    else:
        report(evidence)
    if args.csv:
        write_csv(safe_path(args.csv), evidence)
        print(f"\nwrote {safe_path(args.csv)}")
    if args.pdf:
        write_pdf(safe_path(args.pdf), evidence)
        print(f"wrote {safe_path(args.pdf)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
