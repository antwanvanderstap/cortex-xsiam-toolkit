"""Build and deploy the ``Siem Alert Parameter Change Dashboard`` and its three script widgets.

    python scripts/siem_parameter_dashboard.py                       # build only, DEV shapes
    python scripts/siem_parameter_dashboard.py --commit              # write to DEV
    python scripts/siem_parameter_dashboard.py --profile default --commit      # write to PROD
    python scripts/siem_parameter_dashboard.py --only automations --commit

The dashboard is the XSIAM home of XSOAR's "XSIAM SIEM Parameter Change Dashboard": the
secondary review of every change to a correlation rule. Its three widgets are script
widgets, ports of the XSOAR automations of the same name, kept under ``Packs/KeyBank/Scripts``:

* ``Key-Widget-SIEMAlertReportGatheringNumber``  how many change alerts in the window
* ``Key-Widget-SIEMAlertReportGathering``        those alerts, one row each
* ``Key-Widget-SIEMAlertParameterChangeTable``   the closed ones in review detail

Ids are derived from fixed names, so a second run updates the same three automations
and the same dashboard and never makes a namesake.

Routes
------
Automations go through ``sync_content.put_script`` (``POST /xsoar/automation``, version
locked, re-read and compared). The dashboard goes through the public API:
``POST /public_api/v1/dashboards/get`` reads every dashboard with its widgets, and
``POST /public_api/v1/dashboards/insert`` takes a *list* of those objects and upserts by
``global_id``. Before a write the tenant's dashboards are saved to ``~/xsiam/output``.
``insert`` keeps the layout (each cell carries its script id, params and view) and does not
add script widgets to the widget library.

Never send ``/public_api/v1/dashboards/delete`` an empty body: it reads that as
"everything" and deletes every dashboard on the tenant (DEV, 2026-11-13; restored from
the export taken minutes before). ``insert`` refuses a dashboard whose ``layout`` is
empty, so one that only has a ``dynamic_layout`` needs a row layout sent with it.

Not done here: the daily report. Reports have no API route (``/public_api/v1/reports/*``
answers the gateway's 500); it is scheduled in the console from this dashboard.
"""

from __future__ import annotations

import argparse
import json
import sys
import uuid
from datetime import UTC, datetime
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent / "src"))

from sync_content import Tenant, body_of, put_script  # noqa: E402

from xsoar_dev.client import CortexClient  # noqa: E402

PACK = HERE.parent / "Packs" / "KeyBank"
SHAPE_AUTOMATION = (
    "xsiam_dev",
    "84c99bef-d31c-403a-8e81-8c25cdb4f44d",
)  # a house automation's envelope
NS = uuid.UUID("6ba7b811-9dad-11d1-80b4-00c04fd430c8")  # uuid.NAMESPACE_URL
OUTPUT_DIR = Path("~/xsiam/output").expanduser()
TAGS = ["widget", "SIEM", "CDA"]

DASHBOARD_NAME = "Siem Alert Parameter Change Dashboard"
DASHBOARD_ID = uuid.uuid5(NS, "keybank/xsiam/siem-alert-parameter-change/dashboard").hex
RULE_NAME = "KB SIEM - SIEM Alert Parameter Changes"
CREATION_TIME = 1794528000000  # 2026-11-13T00:00:00Z, fixed so a rebuild is identical

WINDOW_ARGS = [
    {
        "name": "days",
        "description": "Window in days when the dashboard passes no from/to",
        "defaultValue": "1",
    },
    {"name": "from", "description": "Window start, passed by a dashboard with a time range"},
    {"name": "to", "description": "Window end, passed by a dashboard with a time range"},
]
ALERT_NAME_ARG = {
    "name": "alertName",
    "description": "Alert (correlation rule) name to look for",
    "required": True,
}

# key, automation name, folder, extra arguments, widget title, view type, widget params, height
WIDGETS = [
    {
        "key": "scr_1794528000001",
        "name": "Key-Widget-SIEMAlertReportGatheringNumber",
        "folder": "KeyWidgetSIEMAlertReportGatheringNumber",
        "arguments": [
            ALERT_NAME_ARG,
            {
                "name": "alert_text",
                "description": "Kept for the XSOAR parameters; the widget title shows it",
            },
        ],
        "title": "SIEM Alert Parameter Change Alerts",
        "description": "Number of KB SIEM - SIEM Alert Parameter Changes alerts in the last 24 "
        "hours",
        "view": "single",
        "params": {
            "alertName": RULE_NAME,
            "alert_text": "SIEM Alert Parameter Change Alerts",
            "days": "1",
        },
        "height": 200,
    },
    {
        "key": "scr_1794528000002",
        "name": "Key-Widget-SIEMAlertReportGathering",
        "folder": "KeyWidgetSIEMAlertReportGathering",
        "arguments": [ALERT_NAME_ARG],
        "title": "Table 1: All SIEM Secondary Review Alerts",
        "description": "Every KB SIEM - SIEM Alert Parameter Changes alert of the last 24 hours",
        "view": "table",
        "params": {"alertName": RULE_NAME, "days": "1"},
        "height": 400,
    },
    {
        "key": "scr_1794528000003",
        "name": "Key-Widget-SIEMAlertParameterChangeTable",
        "folder": "KeyWidgetSIEMAlertParameterChangeTable",
        "arguments": [
            {
                "name": "query",
                "description": "Alert search; empty: the closed alerts of the rule, without "
                "Integrity Check and TEST",
            }
        ],
        "title": "SIEM Rule Changes Detailed Review",
        "description": "Closed SIEM Alert Parameter Changes alerts of the last 24 hours with SLA "
        "timer, close notes, RITM and SIR ticket",
        "view": "table",
        "params": {"days": "1"},
        "height": 500,
    },
]


def automation_id(widget: dict) -> str:
    return str(uuid.uuid5(NS, f"keybank/xsiam/siem-alert-parameter-change/{widget['name']}"))


def build_automation(shape: dict, widget: dict) -> dict:
    body = body_of(shape)
    for key in (
        "script",
        "scriptTarget",
        "sortValues",
        "searchableName",
        "propagationLabels",
        "prevName",
        "shouldCommit",
        "commitMessage",
        "roles",
        "mappingId",
        "packID",
        "packName",
        "itemVersion",
        "fromServerVersion",
        "toServerVersion",
        "definitionId",
        "vcShouldIgnore",
        "vcShouldKeepItemLegacyProdMachine",
        "outputs",
        "rawTags",
    ):
        body.pop(key, None)
    text = (PACK / "Scripts" / widget["folder"] / f"{widget['folder']}.py").read_text()
    arguments = [
        {"required": False, "isArray": False, "secret": False, **argument}
        for argument in widget["arguments"] + WINDOW_ARGS
    ]
    body.update(
        {
            "id": automation_id(widget),
            "name": widget["name"],
            "version": -1,
            "script": text,
            "comment": text.split('"""')[1].strip(),
            "tags": TAGS,
            "arguments": arguments,
            "enabled": True,
            "system": False,
            "locked": False,
            "hidden": False,
        }
    )
    return body


def widget_data(widget: dict) -> dict:
    return {
        "params": widget["params"],
        "scriptId": automation_id(widget),
        "viewOptions": {"type": widget["view"], "commands": []},
    }


def build_dashboard() -> dict:
    """One object of the shape ``dashboards/get`` returns and ``dashboards/insert`` takes."""
    layout = [
        {
            "id": f"row-{number}",
            "data": [
                {
                    "key": widget["key"],
                    "data": {
                        "type": "Custom Script",
                        "width": 100,
                        "height": widget["height"],
                        **widget_data(widget),
                    },
                }
            ],
        }
        for number, widget in enumerate(WIDGETS, 1)
    ]
    widgets = [
        {
            "widget_key": widget["key"],
            "title": widget["title"],
            "creation_time": CREATION_TIME,
            "description": widget["description"],
            "data": widget_data(widget),
            "support_time_range": False,
            "additional_info": {},
            "is_public": True,
            "is_predefined": False,
        }
        for widget in WIDGETS
    ]
    dashboard = {
        "name": DASHBOARD_NAME,
        "description": (
            "Secondary review of correlation rule changes: the KB SIEM - SIEM Alert Parameter "
            "Changes "
            "alerts of the last 24 hours, counted, listed, and the closed ones in review detail. "
            "Successor of XSOAR's XSIAM SIEM Parameter Change Dashboard."
        ),
        "status": "ENABLED",
        "layout": layout,
        "default_dashboard_id": None,
        "global_id": DASHBOARD_ID,
        "metadata": {"params": []},
        "dynamic_layout": None,
    }
    return {"dashboards_data": [dashboard], "widgets_data": widgets}


def dashboards(client: CortexClient) -> list[dict]:
    return client.post("/public_api/v1/dashboards/get", {}).get("objects") or []


def put_dashboard(client: CortexClient, profile_name: str, wanted: dict) -> bool:
    """Back up, upsert by global_id, re-read and compare."""
    before = dashboards(client)
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%S")
    backup = OUTPUT_DIR / f"dashboards_{profile_name}_{stamp}.json"
    backup.write_text(json.dumps({"objects": before}, indent=1))
    print(f"  {len(before)} dashboards on {profile_name} kept at {backup}")

    namesakes = [
        d["global_id"]
        for o in before
        for d in o["dashboards_data"]
        if d.get("name") == DASHBOARD_NAME and d.get("global_id") != DASHBOARD_ID
    ]
    if namesakes:
        print(
            f"  refused: {profile_name} already has a '{DASHBOARD_NAME}' under another id: "
            f"{', '.join(namesakes)}"
        )
        return False

    reply = client.post("/public_api/v1/dashboards/insert", {"request_data": [wanted]})
    print(f"  insert: {json.dumps(reply)[:300]}")
    if reply.get("errors") or not (reply.get("added_objects") or reply.get("updated_objects")):
        return False

    after = dashboards(client)
    held = next(
        (o for o in after if o["dashboards_data"][0].get("global_id") == DASHBOARD_ID), None
    )
    if held is None:
        print(f"  NOT VERIFIED: {profile_name} does not return the dashboard")
        return False
    want_dash, have_dash = wanted["dashboards_data"][0], held["dashboards_data"][0]
    same_layout = (
        have_dash.get("layout") == want_dash["layout"] and have_dash.get("name") == DASHBOARD_NAME
    )
    # insert stores the layout, where each cell carries its script id, params and view.
    # It does not add script widgets to the widget library (DEV, 2026-11-13: widgets_data
    # comes back empty for them), so the library is reported, not required.
    library = len(held.get("widgets_data") or [])
    kept = [o for o in before if o["dashboards_data"][0].get("global_id") != DASHBOARD_ID]
    others = len(after) - 1 == len(kept)
    print(
        f"  re-read: layout {'same' if same_layout else 'DIFFERS'}, {library} of "
        f"{len(wanted['widgets_data'])} widgets in the widget library, "
        f"other dashboards {'all still there' if others else 'COUNT CHANGED'} ({len(after)} now)"
    )
    return same_layout and others


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument(
        "--profile",
        default="xsiam_dev",
        help="target tenant profile (default: xsiam_dev; 'default' = PROD)",
    )
    parser.add_argument(
        "--commit", action="store_true", help="write to the tenant (otherwise build only)"
    )
    parser.add_argument(
        "--only",
        choices=["automations", "dashboard"],
        default=None,
        help="with --commit: write just this part",
    )
    parser.add_argument("--timeout", type=int, default=120)
    args = parser.parse_args()

    shape = Tenant(SHAPE_AUTOMATION[0], timeout=args.timeout).call(
        f"/automation/load/{SHAPE_AUTOMATION[1]}", {}
    )
    automations = [build_automation(shape, widget) for widget in WIDGETS]
    for automation in automations:
        print(
            f"automation {automation['id']}  '{automation['name']}'  {len(automation['script'])} "
            "chars"
        )
    dashboard = build_dashboard()
    print(
        f"dashboard  {DASHBOARD_ID}  '{DASHBOARD_NAME}'  {len(dashboard['widgets_data'])} widgets"
    )

    if not args.commit:
        print("\nbuild only; add --commit to write to the tenant")
        return 0

    ok = True
    if args.only in (None, "automations"):
        target = Tenant(args.profile, timeout=args.timeout)
        for automation in automations:
            ok = put_script(target, args.profile, automation) and ok
    if args.only in (None, "dashboard"):
        ok = (
            put_dashboard(
                CortexClient.from_profile(args.profile, timeout=args.timeout),
                args.profile,
                dashboard,
            )
            and ok
        )
    print("\nwritten and verified" if ok else "\nsomething was not verified; see above")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
