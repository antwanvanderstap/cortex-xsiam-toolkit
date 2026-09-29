"""Turn a report definition into XSIAM dashboard content.

    python scripts/build_xsiam_dashboard.py reports/entra_service_accounts.yaml
    python scripts/build_xsiam_dashboard.py reports/... --pack KeyBank --force

The same YAML that ``run_report.py`` renders to HTML also becomes a native
dashboard, so a query is written once and cannot drift between the two. Change
the report, rebuild, and both outputs move together.

The file lands at ``Packs/<Pack>/XSIAMDashboards/<Name>.json`` and ships the way
all content does — ``demisto-sdk upload``. There is no content API.

What is verified here, and what is not
--------------------------------------
The **wrapper** is built against demisto-sdk's own schema
(``commands/common/schemas/xsiamdashboard.yml``): ``dashboards_data`` and
``widgets_data``, their required fields and types. ``make validate`` checks it.

The **inner** ``data`` map of each widget is ``allowempty: true`` in that schema,
so nothing validates it and nothing here can prove it correct. The shape written
below — ``phrase``, ``time_frame``, ``viewType`` — is a reconstruction. The way
to settle it is to export one working dashboard from your console and diff:

    Dashboards -> (a dashboard) -> Export, then compare its widgets_data.

Until that is done, treat an uploaded dashboard that renders empty as a payload
problem rather than a query problem — the queries themselves are proven by
``run_report.py``.

On timestamps
-------------
``creation_time`` is required to be a number. It defaults to a fixed constant
rather than "now" so that rebuilding an unchanged report produces an identical
file: a generator whose output churns on every run makes its diffs unreadable,
and the diff is the reason content lives in git.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

import yaml  # noqa: E402

# 2026-01-01T00:00:00Z. Any fixed value works; see the docstring.
DEFAULT_CREATION_TIME = 1767225600000
FROM_VERSION = "6.10.0"

# Two widgets per row, each half the grid width.
COLUMNS = 2
WIDGET_WIDTH = 6
WIDGET_HEIGHT = 4


_PARAM = re.compile(r"\$([A-Za-z_][A-Za-z0-9_]*)")


def expand_query(query: str, params: dict | None) -> str:
    """The same ``$name`` substitution ``run_report`` applies, so both outputs agree."""
    params = params or {}

    def sub(match: re.Match) -> str:
        name = match.group(1)
        if name not in params:
            raise SystemExit(f"✗ query uses ${name} but the report defines no such param")
        value = params[name]
        if isinstance(value, (list, tuple)):
            return ", ".join('"' + str(v).replace('"', '\\"') + '"' for v in value)
        return str(value)

    return _PARAM.sub(sub, query)


def slug(text: str) -> str:
    """A stable, file-safe key. Stable because the layout references it."""
    return re.sub(r"[^a-z0-9]+", "_", text.lower()).strip("_")


def widget_of(panel: dict, report: dict, creation_time: int) -> dict:
    """One widget: the panel's query, its window, and how to draw it."""
    minutes = int(panel.get("minutes", report.get("minutes", 1440)))
    return {
        "widget_key": slug(panel["id"]),
        "title": panel["title"],
        "creation_time": creation_time,
        "description": " ".join(str(panel.get("note", "")).split()),
        "data": {
            "phrase": expand_query(panel["query"], report.get("params")).strip(),
            "time_frame": {"relativeTime": minutes * 60_000},
            "viewType": panel.get("view", "table"),
        },
        "support_time_range": True,
        "additional_info": {"query_tables": [], "query_uses_library": False},
    }


def layout_of(panels: list[dict]) -> list[dict]:
    """Rows of widgets, two across.

    The grid is positional, so a widget key that does not match one in
    widgets_data leaves a hole rather than an error; both are built from the
    same panel list to keep them in step.
    """
    rows: list[dict] = []
    for index in range(0, len(panels), COLUMNS):
        chunk = panels[index : index + COLUMNS]
        row_number = index // COLUMNS
        rows.append(
            {
                "id": f"row-{row_number + 1}",
                "data": [
                    {
                        "key": slug(panel["id"]),
                        "data": {
                            "key": slug(panel["id"]),
                            "position": {
                                "x": position * WIDGET_WIDTH,
                                "y": row_number * WIDGET_HEIGHT,
                                "w": WIDGET_WIDTH,
                                "h": WIDGET_HEIGHT,
                            },
                        },
                    }
                    for position, panel in enumerate(chunk)
                ],
            }
        )
    return rows


def xql_panels(report: dict) -> list[dict]:
    """The panels a native widget can run. ``api:`` panels are REST-only."""
    return [p for p in report["panels"] if not p.get("api")]


def build(report: dict, name: str, creation_time: int) -> dict:
    panels = xql_panels(report)
    dashboard_id = slug(name)
    return {
        "dashboards_data": [
            {
                "id": dashboard_id,
                "global_id": dashboard_id,
                "name": report.get("name", name),
                "description": " ".join(str(report.get("description", "")).split()),
                "status": "ENABLED",
                "default_dashboard_id": 1,
                "layout": layout_of(panels),
                "metadata": {},
            }
        ],
        "widgets_data": [widget_of(p, report, creation_time) for p in panels],
        "fromVersion": FROM_VERSION,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="build_xsiam_dashboard",
        description="Generate XSIAM dashboard content from a report definition.",
        epilog="Writes files only; nothing is sent to the tenant.",
    )
    parser.add_argument("report", help="path to the report YAML")
    parser.add_argument("--pack", default="KeyBank", help="content pack (default: KeyBank)")
    parser.add_argument("--name", default=None, help="dashboard file name (default: from report)")
    parser.add_argument(
        "--root",
        default=str(Path(__file__).resolve().parent.parent),
        help="content root holding Packs/ (default: the repository root)",
    )
    parser.add_argument("--creation-time", type=int, default=DEFAULT_CREATION_TIME)
    parser.add_argument("--force", action="store_true", help="overwrite an existing file")
    args = parser.parse_args(argv)

    report_path = Path(args.report)
    report = yaml.safe_load(report_path.read_text())
    if not isinstance(report, dict) or not report.get("panels"):
        raise SystemExit(f"✗ {report_path} defines no panels")
    for index, panel in enumerate(report["panels"]):
        required = ("id", "title") if panel.get("api") else ("id", "title", "query")
        for field in required:
            if not panel.get(field):
                raise SystemExit(f"✗ panel {index + 1} has no {field}")
    skipped = [p["id"] for p in report["panels"] if p.get("api")]
    if not xql_panels(report):
        raise SystemExit(f"✗ {report_path} has only api panels; a dashboard needs XQL")

    name = args.name or "".join(
        word.capitalize() for word in re.split(r"[^A-Za-z0-9]+", report_path.stem) if word
    )
    out = Path(args.root) / "Packs" / args.pack / "XSIAMDashboards" / f"{name}.json"
    if out.exists() and not args.force:
        raise SystemExit(f"✗ {out} exists. Use --force to overwrite.")

    dashboard = build(report, name, args.creation_time)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(dashboard, indent=4) + "\n")

    widgets = len(dashboard["widgets_data"])
    rows = len(dashboard["dashboards_data"][0]["layout"])
    print(f"✓ {out}")
    print(f"  {widgets} widgets, {rows} rows")
    if skipped:
        print(f"  skipped {len(skipped)} api panel(s) — REST, not XQL: {', '.join(skipped)}")
    print("\nNext:")
    print("  make validate")
    print(f"  demisto-sdk upload -i {Path(args.root) / 'Packs' / args.pack}")
    print("\nThe widget `data` payload is unverified — see this script's docstring.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
