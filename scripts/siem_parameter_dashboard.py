"""Build and deploy the two SIEM Alert Parameter Change dashboards and their script widgets.

    python scripts/siem_parameter_dashboard.py                       # build only, DEV shapes
    python scripts/siem_parameter_dashboard.py --commit              # write to DEV
    python scripts/siem_parameter_dashboard.py --profile default --commit      # write to PROD
    python scripts/siem_parameter_dashboard.py --only automations --commit
    python scripts/siem_parameter_dashboard.py --dashboard integrity --commit

``--dashboard change`` (the default) is the ``Siem Alert Parameter Change Dashboard``, the
XSIAM home of XSOAR's "XSIAM SIEM Parameter Change Dashboard": the secondary review of
every change to a correlation rule, over the last 24 hours.

``--dashboard integrity`` is the ``SIEM Alert Parameter Change Integrity Check Dashboard``
(CSCD-2057), the home of XSOAR's "XSIAM SIEM Parameter Change Integrity Check Dashboard":
the same review for the Integrity Check rule's alerts, over the last 7 days.

Each has three script widgets, ports of the XSOAR automations of the same name, kept
under ``Packs/KeyBank/Scripts``. The first two are shared and take the rule as a parameter:

* ``Key-Widget-SIEMAlertReportGatheringNumber``           how many alerts in the window
* ``Key-Widget-SIEMAlertReportGathering``                 those alerts, one row each
* ``Key-Widget-SIEMAlertParameterChangeTable``            change: the closed ones in detail
* ``Key-Widget-SIEMAlertParameterChangeIntegrityTable``   integrity: the closed ones in detail

Ids are derived from fixed names, so a second run updates the same automations and the
same dashboard and never makes a namesake.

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

RULE_NAME = "KB SIEM - SIEM Alert Parameter Changes"
INTEGRITY_RULE_NAME = "KB SIEM - SIEM Alert Parameter Changes Integrity Check"

WINDOW_ARGS = [
    {
        "name": "days",
        "description": "Window in days when the dashboard passes no from/to",
    },
    {"name": "from", "description": "Window start, passed by a dashboard with a time range"},
    {"name": "to", "description": "Window end, passed by a dashboard with a time range"},
]
ALERT_NAME_ARG = {
    "name": "alertName",
    "description": "Alert (correlation rule) name to look for",
    "required": True,
}
ALERT_TEXT_ARG = {
    "name": "alert_text",
    "description": "Kept for the XSOAR parameters; the widget title shows it",
}

# One entry per automation: folder under Packs/KeyBank/Scripts, its own arguments, and
# the window it takes when the dashboard passes none.
AUTOMATIONS = {
    "Key-Widget-SIEMAlertReportGatheringNumber": {
        "folder": "KeyWidgetSIEMAlertReportGatheringNumber",
        "arguments": [ALERT_NAME_ARG, ALERT_TEXT_ARG],
        "days": "1",
    },
    "Key-Widget-SIEMAlertReportGathering": {
        "folder": "KeyWidgetSIEMAlertReportGathering",
        "arguments": [ALERT_NAME_ARG],
        "days": "1",
    },
    "Key-Widget-SIEMAlertParameterChangeTable": {
        "folder": "KeyWidgetSIEMAlertParameterChangeTable",
        "arguments": [
            {
                "name": "query",
                "description": "Alert search; empty: the closed alerts of the rule, without "
                "Integrity Check and TEST",
            }
        ],
        "days": "1",
    },
    "Key-Widget-SIEMAlertParameterChangeIntegrityTable": {
        "folder": "KeyWidgetSIEMAlertParameterChangeIntegrityTable",
        "arguments": [
            {
                "name": "query",
                "description": "Alert search; empty: the closed alerts of the Integrity Check rule",
            }
        ],
        "days": "7",
    },
}

# Per dashboard: name, id seed, description, creation time (fixed so a rebuild is
# identical) and its widgets: key, automation name, title, view type, params, height.
DASHBOARDS = {
    "change": {
        "name": "Siem Alert Parameter Change Dashboard",
        "id": uuid.uuid5(NS, "keybank/xsiam/siem-alert-parameter-change/dashboard").hex,
        "description": (
            "Secondary review of correlation rule changes: the KB SIEM - SIEM Alert Parameter "
            "Changes "
            "alerts of the last 24 hours, counted, listed, and the closed ones in review detail. "
            "Successor of XSOAR's XSIAM SIEM Parameter Change Dashboard."
        ),
        "creation_time": 1794528000000,  # 2026-11-13T00:00:00Z
        "widgets": [
            {
                "key": "scr_1794528000001",
                "name": "Key-Widget-SIEMAlertReportGatheringNumber",
                "title": "SIEM Alert Parameter Change Alerts",
                "description": "Number of KB SIEM - SIEM Alert Parameter Changes alerts in the "
                "last 24 hours",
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
                "title": "Table 1: All SIEM Secondary Review Alerts",
                "description": "Every KB SIEM - SIEM Alert Parameter Changes alert of the last "
                "24 hours",
                "view": "table",
                "params": {"alertName": RULE_NAME, "days": "1"},
                "height": 400,
            },
            {
                "key": "scr_1794528000003",
                "name": "Key-Widget-SIEMAlertParameterChangeTable",
                "title": "SIEM Rule Changes Detailed Review",
                "description": "Closed SIEM Alert Parameter Changes alerts of the last 24 hours "
                "with SLA timer, close notes, RITM and SIR ticket",
                "view": "table",
                "params": {"days": "1"},
                "height": 500,
            },
        ],
    },
    "integrity": {
        "name": "SIEM Alert Parameter Change Integrity Check Dashboard",
        "id": uuid.uuid5(NS, "keybank/xsiam/siem-alert-parameter-change-integrity/dashboard").hex,
        "description": (
            "Secondary review of the correlation rule integrity check: the KB SIEM - SIEM "
            "Alert Parameter Changes Integrity Check alerts of the last 7 days, counted, "
            "listed, and the closed ones in review detail. Successor of XSOAR's XSIAM SIEM "
            "Parameter Change Integrity Check Dashboard (CSCD-2057)."
        ),
        "creation_time": 1795478400000,  # 2026-11-24T00:00:00Z
        "widgets": [
            {
                "key": "scr_1795478400001",
                "name": "Key-Widget-SIEMAlertReportGatheringNumber",
                "title": "SIEM Alert Parameter Change Integrity Alerts",
                "description": "Number of KB SIEM - SIEM Alert Parameter Changes Integrity "
                "Check alerts in the last 7 days",
                "view": "single",
                "params": {
                    "alertName": INTEGRITY_RULE_NAME,
                    "alert_text": "SIEM Alert Parameter Changes Integrity Alerts",
                    "days": "7",
                },
                "height": 200,
            },
            {
                "key": "scr_1795478400002",
                "name": "Key-Widget-SIEMAlertReportGathering",
                "title": "Table 1: All SIEM Integrity Check Alerts",
                "description": "Every KB SIEM - SIEM Alert Parameter Changes Integrity Check "
                "alert of the last 7 days",
                "view": "table",
                "params": {"alertName": INTEGRITY_RULE_NAME, "days": "7"},
                "height": 400,
            },
            {
                "key": "scr_1795478400003",
                "name": "Key-Widget-SIEMAlertParameterChangeIntegrityTable",
                "title": "SIEM Integrity Check Detailed Review",
                "description": "Closed SIEM Alert Parameter Changes Integrity Check alerts of "
                "the last 7 days with SLA timer, close notes, RITM and SIR ticket",
                "view": "table",
                "params": {"days": "7"},
                "height": 500,
            },
        ],
    },
}


def automation_id(name: str) -> str:
    return str(uuid.uuid5(NS, f"keybank/xsiam/siem-alert-parameter-change/{name}"))


def build_automation(shape: dict, name: str) -> dict:
    spec = AUTOMATIONS[name]
    body = body_of(shape)
    for key in (
        "script",
        "sortValues",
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
        "hidden",
    ):
        body.pop(key, None)
    text = (PACK / "Scripts" / spec["folder"] / f"{spec['folder']}.py").read_text()
    window_args = [
        {**argument, "defaultValue": spec["days"]} if argument["name"] == "days" else argument
        for argument in WINDOW_ARGS
    ]
    # The shape the tenant gives an argument back in, so the re-read compares equal.
    blank = {"default": False, "deprecated": False, "hidden": False}
    arguments = [
        {**blank, "required": False, "secret": False, **argument}
        for argument in spec["arguments"] + window_args
    ]
    body.update(
        {
            "id": automation_id(name),
            "name": name,
            "version": -1,
            "script": text,
            "comment": text.split('"""')[1].strip(),
            "tags": TAGS,
            # as the tenant gives them back, so the re-read compares equal
            "rawTags": TAGS,
            "searchableName": name,
            "scriptTarget": 0,
            "arguments": arguments,
            "enabled": True,
            "system": False,
            "locked": False,
        }
    )
    return body


def widget_data(widget: dict) -> dict:
    return {
        "params": widget["params"],
        "scriptId": automation_id(widget["name"]),
        "viewOptions": {"type": widget["view"], "commands": []},
    }


def build_dashboard(spec: dict) -> dict:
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
        for number, widget in enumerate(spec["widgets"], 1)
    ]
    widgets = [
        {
            "widget_key": widget["key"],
            "title": widget["title"],
            "creation_time": spec["creation_time"],
            "description": widget["description"],
            "data": widget_data(widget),
            "support_time_range": False,
            "additional_info": {},
            "is_public": True,
            "is_predefined": False,
        }
        for widget in spec["widgets"]
    ]
    dashboard = {
        "name": spec["name"],
        "description": spec["description"],
        "status": "ENABLED",
        "layout": layout,
        "default_dashboard_id": None,
        "global_id": spec["id"],
        "metadata": {"params": []},
        "dynamic_layout": None,
    }
    return {"dashboards_data": [dashboard], "widgets_data": widgets}


def dashboards(client: CortexClient) -> list[dict]:
    return client.post("/public_api/v1/dashboards/get", {}).get("objects") or []


def put_dashboard(client: CortexClient, profile_name: str, wanted: dict) -> bool:
    """Back up, upsert by global_id, re-read and compare."""
    name, dashboard_id = (wanted["dashboards_data"][0][key] for key in ("name", "global_id"))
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
        if d.get("name") == name and d.get("global_id") != dashboard_id
    ]
    if namesakes:
        print(
            f"  refused: {profile_name} already has a '{name}' under another id: "
            f"{', '.join(namesakes)}"
        )
        return False

    reply = client.post("/public_api/v1/dashboards/insert", {"request_data": [wanted]})
    print(f"  insert: {json.dumps(reply)[:300]}")
    if reply.get("errors") or not (reply.get("added_objects") or reply.get("updated_objects")):
        return False

    after = dashboards(client)
    held = next(
        (o for o in after if o["dashboards_data"][0].get("global_id") == dashboard_id), None
    )
    if held is None:
        print(f"  NOT VERIFIED: {profile_name} does not return the dashboard")
        return False
    want_dash, have_dash = wanted["dashboards_data"][0], held["dashboards_data"][0]
    same_layout = have_dash.get("layout") == want_dash["layout"] and have_dash.get("name") == name
    # insert stores the layout, where each cell carries its script id, params and view.
    # It does not add script widgets to the widget library (DEV, 2026-11-13: widgets_data
    # comes back empty for them), so the library is reported, not required.
    library = len(held.get("widgets_data") or [])
    kept = [o for o in before if o["dashboards_data"][0].get("global_id") != dashboard_id]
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
        "--dashboard",
        choices=sorted(DASHBOARDS),
        default="change",
        help="which dashboard, with the automations it uses (default: change)",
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
    spec = DASHBOARDS[args.dashboard]
    automations = [build_automation(shape, widget["name"]) for widget in spec["widgets"]]
    for automation in automations:
        print(
            f"automation {automation['id']}  '{automation['name']}'  {len(automation['script'])} "
            "chars"
        )
    dashboard = build_dashboard(spec)
    print(f"dashboard  {spec['id']}  '{spec['name']}'  {len(dashboard['widgets_data'])} widgets")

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
