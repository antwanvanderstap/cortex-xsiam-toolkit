"""Build and deploy the ``KB CDA - Playbook Context and Long Tasks`` dashboard.

    python scripts/playbook_load_dashboard.py                    # build only, print the widgets
    python scripts/playbook_load_dashboard.py --check            # run every query once (quota)
    python scripts/playbook_load_dashboard.py --commit           # write to DEV
    python scripts/playbook_load_dashboard.py --profile default --commit       # write to PROD

What it shows, over the last seven days
---------------------------------------
Where playbooks keep too much and where they wait too long, from the tenant's own
``playbook_tasks`` and ``playbook_runs`` datasets:

* how many task outputs the tenant flagged as over-size, how much output tasks kept in
  all, and how many issues hold more than 1 MB of it;
* the tasks, and the issues, that keep the most;
* ``XDR Scan on Hostname``: scans per day by outcome, how many timed out, and the hours
  playbooks spent waiting on them;
* the slowest automated tasks and the longest-running playbooks.

On "context size"
-----------------
The context itself is not in any dataset. ``playbook_tasks.size`` is the size of what one
task execution kept, and ``over_size`` is the tenant's own flag on it; their sum per issue
follows the measured context closely (one PROD issue: 258 KB of task output against a
209 KB context) and ranks issues the same way. ``audit_context_size.py`` is the exact
measurement, one request per issue; this dashboard is the standing view.

Every widget is plain XQL, so there is no automation to deploy. No widget joins
``alerts``: that join cost 0.75 quota units for one table, against under 0.01 for
everything else together.

Routes
------
The dashboard goes through ``siem_parameter_dashboard.put_dashboard``: the tenant's
dashboards are saved to ``~/xsiam/output``, the dashboard is upserted by ``global_id``
(derived from its name, so a second run updates the same one), re-read and compared.
Never send ``/public_api/v1/dashboards/delete`` an empty body: it deletes every dashboard.
"""

from __future__ import annotations

import argparse
import sys
import uuid
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent / "src"))

from siem_parameter_dashboard import NS, put_dashboard  # noqa: E402

from xsoar_dev.client import CortexClient  # noqa: E402
from xsoar_dev.xql import XqlError, run_query  # noqa: E402

NAME = "KB CDA - Playbook Context and Long Tasks"
DESCRIPTION = (
    "Where playbooks keep too much data and where they wait too long: over-size task "
    "outputs, the tasks and issues that keep the most, endpoint scan timeouts, and the "
    "slowest tasks and playbooks. Last 7 days. Built by scripts/playbook_load_dashboard.py."
)
DASHBOARD_ID = uuid.uuid5(NS, NAME).hex
CREATED = 1796240000000  # fixed, so a rebuild is byte-identical
WEEK = 604_800_000
SCAN = 'task_name = "XDR Scan on Hostname"'
MB = 1_048_576

# The playbook a task belongs to, by name: playbook_tasks only has the id.
PLAYBOOK_OF_TASK = (
    "| join type = left (dataset = playbook_runs | fields playbook_id, playbook_name "
    "| dedup playbook_id) as p p.playbook_id = task_playbook_id"
)
# The top-level playbook that ran on an issue.
PLAYBOOK_OF_ISSUE = (
    "| join type = left (dataset = playbook_runs | filter is_sub_playbook = false "
    "| fields entity_id as run_issue, playbook_name | dedup run_issue) as r "
    "r.run_issue = entity_id"
)


def single(field: str) -> str:
    return f"single subtype = standard yaxis = {field}"


# (title, description, width %, height px, query, view) — view None is a table.
ROWS: list[list[tuple[str, str, float, int, str, str | None]]] = [
    [
        (
            "Over-size task outputs",
            "Task executions whose output the tenant flagged as over-size.",
            20,
            190,
            "dataset = playbook_tasks\n| filter over_size = true\n"
            "| comp count() as over_size_tasks",
            single("over_size_tasks"),
        ),
        (
            "Task output kept (MB)",
            "Everything task executions kept, added up.",
            20,
            190,
            "dataset = playbook_tasks\n| comp sum(size) as bytes\n"
            f"| alter output_mb = round(divide(bytes, {MB}))\n| fields output_mb",
            single("output_mb"),
        ),
        (
            "Issues over 1 MB of task output",
            "Issues whose tasks kept more than 1 MB between them.",
            20,
            190,
            "dataset = playbook_tasks\n| comp sum(size) as bytes by entity_id\n"
            f"| filter bytes > {MB}\n| comp count() as issues",
            single("issues"),
        ),
        (
            "Endpoint scans timed out",
            "XDR Scan on Hostname executions that ended in error (the poll timed out).",
            20,
            190,
            f'dataset = playbook_tasks\n| filter {SCAN} and task_status = "Error"\n'
            "| comp count() as timed_out",
            single("timed_out"),
        ),
        (
            "Hours waiting on endpoint scans",
            "Time playbooks spent inside XDR Scan on Hostname.",
            20,
            190,
            f"dataset = playbook_tasks\n| filter {SCAN}\n| comp sum(duration) as ms\n"
            "| alter hours = round(divide(ms, 3600000))\n| fields hours",
            single("hours"),
        ),
    ],
    [
        (
            "Task output kept per day (MB)",
            "Daily total of what task executions kept.",
            34,
            340,
            "dataset = playbook_tasks\n| bin _time span = 1d\n| comp sum(size) as bytes by _time\n"
            "| sort asc _time\n"
            f"| alter output_mb = round(divide(bytes, {MB})), "
            'day = format_timestamp("%m-%d", _time)\n| fields day, output_mb',
            "line xaxis = day yaxis = output_mb",
        ),
        (
            "Over-size task outputs per day",
            "Daily count of task executions flagged over-size.",
            33,
            340,
            "dataset = playbook_tasks\n| filter over_size = true\n| bin _time span = 1d\n"
            "| comp count() as over_size_tasks by _time\n| sort asc _time\n"
            '| alter day = format_timestamp("%m-%d", _time)\n| fields day, over_size_tasks',
            "column subtype = grouped xaxis = day yaxis = over_size_tasks",
        ),
        (
            "Endpoint scans per day, by outcome",
            "XDR Scan on Hostname executions: completed against timed out.",
            33,
            340,
            f"dataset = playbook_tasks\n| filter {SCAN}\n"
            '| alter outcome = if(task_status = "Error", "timed out", lowercase(task_status))\n'
            "| bin _time span = 1d\n| comp count() as scans by _time, outcome\n| sort asc _time\n"
            '| alter day = format_timestamp("%m-%d", _time)\n| fields day, outcome, scans',
            "column subtype = stacked xaxis = day yaxis = scans series = outcome",
        ),
    ],
    [
        (
            "Tasks that keep the most data",
            "By playbook and task: executions, total kept, the largest single output, and "
            "how many were flagged over-size.",
            100,
            520,
            'dataset = playbook_tasks\n| filter type in ("regular", "condition", "collection")\n'
            f"{PLAYBOOK_OF_TASK}\n"
            "| comp count() as executions, sum(size) as bytes, max(size) as biggest, "
            "sum(if(over_size = true, 1, 0)) as over_size_count "
            "by playbook_name, task_name, script_name\n"
            "| sort desc bytes\n| limit 40\n"
            f"| alter total_mb = divide(round(divide(multiply(bytes, 10), {MB})), 10), "
            "largest_kb = round(divide(biggest, 1024))\n"
            "| sort desc bytes\n"
            "| fields playbook_name, task_name, script_name, executions, total_mb, "
            "largest_kb, over_size_count",
            None,
        ),
    ],
    [
        (
            "Issues with the most task output",
            "The issues whose tasks kept the most, with the playbook that ran on them. "
            "Measure one exactly with audit_context_size.py --issue <id>.",
            100,
            480,
            "dataset = playbook_tasks\n"
            "| comp sum(size) as bytes, max(size) as biggest, count() as tasks, "
            "sum(if(over_size = true, 1, 0)) as over_size_count, max(_time) as last_task "
            "by entity_id\n"
            "| sort desc bytes\n| limit 30\n"
            f"{PLAYBOOK_OF_ISSUE}\n"
            f"| alter total_mb = divide(round(divide(multiply(bytes, 10), {MB})), 10), "
            "largest_kb = round(divide(biggest, 1024))\n"
            "| sort desc bytes\n"
            "| fields entity_id as issue_id, playbook_name, total_mb, largest_kb, tasks, "
            "over_size_count, last_task",
            None,
        ),
    ],
    [
        (
            "Slowest automated tasks",
            "Automated tasks by total time spent: executions, average and longest in "
            "seconds, total in hours.",
            50,
            520,
            "dataset = playbook_tasks\n| filter automated = true and duration > 0\n"
            f"{PLAYBOOK_OF_TASK}\n"
            "| comp count() as executions, avg(duration) as avg_ms, max(duration) as max_ms, "
            "sum(duration) as total_ms by playbook_name, task_name, script_name\n"
            "| sort desc total_ms\n| limit 30\n"
            "| alter avg_seconds = round(divide(avg_ms, 1000)), "
            "longest_seconds = round(divide(max_ms, 1000)), "
            "total_hours = divide(round(divide(total_ms, 360000)), 10)\n"
            "| sort desc total_ms\n"
            "| fields playbook_name, task_name, script_name, executions, avg_seconds, "
            "longest_seconds, total_hours",
            None,
        ),
        (
            "Longest-running playbooks",
            "Top-level playbooks that completed, by average run time in minutes.",
            50,
            520,
            "dataset = playbook_runs\n"
            '| filter is_sub_playbook = false and playbook_status = "completed" '
            "and run_time > 0\n"
            "| comp count() as runs, avg(run_time) as avg_ms, max(run_time) as max_ms "
            "by playbook_name\n"
            "| filter runs >= 5\n| sort desc avg_ms\n| limit 30\n"
            "| alter avg_minutes = divide(round(divide(avg_ms, 6000)), 10), "
            "longest_minutes = divide(round(divide(max_ms, 6000)), 10)\n"
            "| sort desc avg_ms\n"
            "| fields playbook_name, runs, avg_minutes, longest_minutes",
            None,
        ),
    ],
]


def view_commands(view: str) -> list[dict]:
    """``line xaxis = day yaxis = n`` as the command list the console stores beside it."""
    words = view.split()
    return [
        {"command": {"op": "=", "name": words[i], "value": words[i + 2]}}
        for i in range(1, len(words), 3)
    ]


def widget_data(query: str, view: str | None) -> dict:
    phrase = query if view is None else f"{query}\n| view graph type = {view} "
    return {
        "phrase": phrase,
        "time_frame": {"relativeTime": WEEK},
        "viewOptions": {
            "type": "table" if view is None else view.split()[0],
            "commands": [] if view is None else view_commands(view),
        },
    }


def build_dashboard() -> dict:
    """One object of the shape ``dashboards/get`` returns and ``dashboards/insert`` takes."""
    layout, widgets, number = [], [], 0
    for row_number, row in enumerate(ROWS, 1):
        cells = []
        for title, description, width, height, query, view in row:
            number += 1
            key = f"xql_{CREATED + number}"
            data = widget_data(query, view)
            cells.append(
                {
                    "key": key,
                    "data": {"type": "Custom XQL", "width": width, "height": height, **data},
                }
            )
            widgets.append(
                {
                    "widget_key": key,
                    "title": title,
                    "creation_time": CREATED + number,
                    "description": description,
                    "data": data,
                    "support_time_range": True,
                    "additional_info": {
                        "query_tables": sorted(
                            t for t in ("playbook_runs", "playbook_tasks") if t in query
                        ),
                        "query_uses_library": False,
                    },
                    "is_public": True,
                    "is_predefined": False,
                }
            )
        layout.append({"id": f"row-{row_number}", "data": cells})
    dashboard = {
        "name": NAME,
        "description": DESCRIPTION,
        "status": "ENABLED",
        "layout": layout,
        "default_dashboard_id": None,
        "global_id": DASHBOARD_ID,
        "metadata": {"params": []},
        "dynamic_layout": None,
    }
    return {"dashboards_data": [dashboard], "widgets_data": widgets}


def check(client: CortexClient, dashboard: dict) -> bool:
    """Run each widget's query over the dashboard's window; say what came back and the cost."""
    ok, spent = True, 0.0
    for widget in dashboard["widgets_data"]:
        query = widget["data"]["phrase"].split("\n| view graph")[0]
        try:
            result = run_query(client, query, minutes=WEEK // 60_000, limit=50)
        except XqlError as exc:
            ok = False
            print(f"  FAIL  {widget['title']}: {exc}")
            continue
        spent += result.cost
        first = result.rows[0] if result.rows else {}
        shown = {k: v for k, v in first.items() if not k.startswith("_")}
        print(f"  ok    {widget['title']}: {result.matched} row(s), cost {result.cost:.4f}")
        print(f"        {str(shown)[:200]}")
        if not result.rows:
            print("        (no rows in the window)")
    print(f"  quota spent: {spent:.4f}")
    return ok


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument(
        "--profile",
        default="xsiam_dev",
        help="target tenant profile (default: xsiam_dev; 'default' = PROD)",
    )
    parser.add_argument(
        "--check", action="store_true", help="run every widget query once on the tenant (quota)"
    )
    parser.add_argument(
        "--commit", action="store_true", help="write to the tenant (otherwise build only)"
    )
    parser.add_argument("--timeout", type=int, default=120)
    args = parser.parse_args()

    dashboard = build_dashboard()
    print(f"dashboard  {DASHBOARD_ID}  '{NAME}'  {len(dashboard['widgets_data'])} widgets")
    for widget in dashboard["widgets_data"]:
        print(f"  {widget['data']['viewOptions']['type']:7} {widget['title']}")

    if not (args.check or args.commit):
        print("\nbuild only; --check runs the queries, --commit writes to the tenant")
        return 0

    client = CortexClient.from_profile(args.profile, timeout=args.timeout)
    if args.check and not check(client, dashboard):
        print("\na query failed; nothing written")
        return 1
    if not args.commit:
        return 0
    ok = put_dashboard(client, args.profile, dashboard)
    print("\nwritten and verified" if ok else "\nsomething was not verified; see above")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
