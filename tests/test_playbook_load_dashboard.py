"""The dashboard object playbook_load_dashboard.py builds, without a tenant."""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))

import playbook_load_dashboard as pld


def test_every_layout_cell_has_a_library_widget_with_the_same_query():
    built = pld.build_dashboard()
    dashboard = built["dashboards_data"][0]
    cells = {c["key"]: c["data"] for row in dashboard["layout"] for c in row["data"]}
    widgets = {w["widget_key"]: w for w in built["widgets_data"]}
    assert cells.keys() == widgets.keys()
    assert len(cells) == sum(len(row) for row in pld.ROWS)
    for key, cell in cells.items():
        assert cell["type"] == "Custom XQL"
        assert cell["phrase"] == widgets[key]["data"]["phrase"]
        assert cell["time_frame"] == {"relativeTime": pld.WEEK}


def test_rows_fill_the_width_and_the_id_is_stable():
    built = pld.build_dashboard()
    for row in built["dashboards_data"][0]["layout"]:
        assert sum(c["data"]["width"] for c in row["data"]) == 100
    assert built["dashboards_data"][0]["global_id"] == pld.DASHBOARD_ID
    assert built == pld.build_dashboard()


def test_a_chart_carries_its_view_as_commands_and_a_table_has_none():
    chart = pld.widget_data("dataset = playbook_tasks", "column subtype = stacked xaxis = day")
    assert chart["phrase"].endswith("| view graph type = column subtype = stacked xaxis = day ")
    assert chart["viewOptions"] == {
        "type": "column",
        "commands": [
            {"command": {"op": "=", "name": "subtype", "value": "stacked"}},
            {"command": {"op": "=", "name": "xaxis", "value": "day"}},
        ],
    }
    table = pld.widget_data("dataset = playbook_tasks", None)
    assert table["phrase"] == "dataset = playbook_tasks"
    assert table["viewOptions"] == {"type": "table", "commands": []}


def test_no_widget_joins_the_alerts_dataset():
    for widget in pld.build_dashboard()["widgets_data"]:
        assert "dataset = alerts" not in widget["data"]["phrase"]
