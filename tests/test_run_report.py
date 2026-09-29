"""Offline tests for the report runner's api panels and the dashboard builder's skip.

An ``api:`` panel is answered from REST rather than XQL. The mistakes that
matter are quiet ones: a panel with neither query nor api that would be paid
for and render nothing, an api name that does not exist, and an api panel that
lands in a native dashboard as a widget with no query.
"""

from __future__ import annotations

from pathlib import Path

import build_xsiam_dashboard as bxd
import pytest
import run_report as rr
import yaml

RULES = [
    {
        "attack_surface_rule_id": "A",
        "attack_surface_rule_name": "Alpha",
        "priority": "High",
        "enabled_status": "Off",
        "category": "Attack Surface Reduction",
        "modified_by": None,
    },
    {
        "attack_surface_rule_id": "B",
        "attack_surface_rule_name": "Beta",
        "priority": "High",
        "enabled_status": "On",
        "category": "Attack Surface Reduction",
        "modified_by": "someone",
    },
    {
        "attack_surface_rule_id": "C",
        "attack_surface_rule_name": "Gamma",
        "priority": "Low",
        "enabled_status": "Off",
        "category": "Brand Protection",
        "modified_by": None,
    },
]


def _write(tmp_path: Path, panels: list[dict]) -> Path:
    path = tmp_path / "r.yaml"
    path.write_text(yaml.safe_dump({"name": "t", "minutes": 10, "panels": panels}))
    return path


def test_api_panel_needs_no_query(tmp_path: Path) -> None:
    report = rr.load_report(
        _write(tmp_path, [{"id": "a", "title": "A", "api": "attack_surface_rules"}])
    )
    assert report["panels"][0]["api"] == "attack_surface_rules"


def test_unknown_api_is_refused(tmp_path: Path) -> None:
    with pytest.raises(SystemExit, match="unknown api"):
        rr.load_report(_write(tmp_path, [{"id": "a", "title": "A", "api": "nope"}]))


def test_panel_with_neither_query_nor_api_is_refused(tmp_path: Path) -> None:
    with pytest.raises(SystemExit, match="no query"):
        rr.load_report(_write(tmp_path, [{"id": "a", "title": "A"}]))


def test_panel_with_both_is_refused(tmp_path: Path) -> None:
    with pytest.raises(SystemExit, match="both api and query"):
        rr.load_report(
            _write(
                tmp_path, [{"id": "a", "title": "A", "api": "attack_surface_rules", "query": "x"}]
            )
        )


def test_rules_posture_rows(monkeypatch: pytest.MonkeyPatch) -> None:
    import asm.rules

    monkeypatch.setattr(asm.rules, "fetch_rules", lambda client, **kw: RULES)
    rows = rr.API_PANELS["attack_surface_rules"](client=None)
    by_priority = {r["priority"]: r for r in rows}
    assert by_priority["High"] == {"priority": "High", "on": 1, "off": 1, "total": 2}
    assert by_priority["Low"] == {"priority": "Low", "on": 0, "off": 1, "total": 1}
    assert by_priority["Medium"]["total"] == 0
    assert by_priority["all"] == {"priority": "all", "on": 1, "off": 2, "total": 3}
    assert by_priority["customised (modified_by set)"]["total"] == 1


def test_high_off_lists_only_high_and_off(monkeypatch: pytest.MonkeyPatch) -> None:
    import asm.rules

    monkeypatch.setattr(asm.rules, "fetch_rules", lambda client, **kw: RULES)
    rows = rr.API_PANELS["attack_surface_rules_high_off"](client=None)
    assert [r["rule"] for r in rows] == ["Alpha"]


def test_html_renders_api_panel_without_query_block() -> None:
    panel = {"id": "a", "title": "Rules", "api": "attack_surface_rules"}
    page = rr.render_html(
        {"name": "t"},
        [
            {
                "panel": panel,
                "columns": ["priority"],
                "table": [["High"]],
                "matched": 1,
                "cost": 0.0,
                "minutes": 0,
                "truncated": False,
            }
        ],
        0.0,
    )
    assert "REST API (attack_surface_rules)" in page
    assert "<summary>Query</summary>" not in page


def test_dashboard_skips_api_panels() -> None:
    report = {
        "name": "t",
        "minutes": 10,
        "panels": [
            {"id": "rules", "title": "R", "api": "attack_surface_rules"},
            {"id": "q", "title": "Q", "query": "dataset = alerts"},
        ],
    }
    dashboard = bxd.build(report, "T", 1)
    keys = [w["widget_key"] for w in dashboard["widgets_data"]]
    assert keys == ["q"]
    assert dashboard["dashboards_data"][0]["layout"][0]["data"][0]["key"] == "q"


def test_shipped_asm_report_loads() -> None:
    path = Path(__file__).resolve().parent.parent / "reports" / "asm_attack_surface.yaml"
    report = rr.load_report(path)
    ids = [p["id"] for p in report["panels"]]
    assert len(ids) == len(set(ids))
    assert sum(1 for p in report["panels"] if p.get("api")) == 7
    assert all(p["api"] in rr.API_PANELS for p in report["panels"] if p.get("api"))
    for panel in report["panels"]:
        if panel.get("query"):
            assert 'alert_source = "ASM"' not in panel["query"], panel["id"]  # enum, not string


def test_print_css_lets_wide_tables_wrap() -> None:
    page = rr.render_html({"name": "t"}, [], 0.0)
    assert "@media print" in page
    assert ".scroll { overflow: visible; }" in page


def test_pdf_without_chrome_says_so(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(rr, "find_chrome", lambda: None)
    html = tmp_path / "r.html"
    html.write_text("<p>x</p>")
    with pytest.raises(SystemExit, match="needs Google Chrome"):
        rr.html_to_pdf(html, tmp_path / "r.pdf")


def test_params_expand_lists_and_scalars() -> None:
    q = rr.expand_query(
        'filter rule_id in ($ids) | filter x = $n | filter y = "$ids"',
        {"ids": ["A", 'B"C'], "n": 7},
    )
    assert q == 'filter rule_id in ("A", "B\\"C") | filter x = 7 | filter y = ""A", "B\\"C""'


def test_unknown_param_is_refused_at_load(tmp_path: Path) -> None:
    path = tmp_path / "r.yaml"
    path.write_text(
        yaml.safe_dump(
            {
                "name": "t",
                "minutes": 1,
                "params": {"ids": ["A"]},
                "panels": [{"id": "a", "title": "A", "query": "x in ($nope)"}],
            }
        )
    )
    with pytest.raises(SystemExit, match=r"\$nope"):
        rr.load_report(path)


def test_dashboard_expands_params_the_same_way() -> None:
    report = {
        "name": "t",
        "minutes": 1,
        "params": {"ids": ["A", "B"]},
        "panels": [
            {"id": "q", "title": "Q", "query": "dataset = alerts | filter rule_id in ($ids)"}
        ],
    }
    phrase = bxd.build(report, "T", 1)["widgets_data"][0]["data"]["phrase"]
    assert phrase == rr.expand_query(report["panels"][0]["query"], report["params"])
    assert '("A", "B")' in phrase


def test_watched_rules_panel_marks_unknown_ids(monkeypatch: pytest.MonkeyPatch) -> None:
    import asm.rules

    monkeypatch.setattr(
        asm.rules,
        "fetch_rules",
        lambda client, **kw: [
            {
                "attack_surface_rule_id": "VpnDevice",
                "attack_surface_rule_name": "VPN Device",
                "priority": "Medium",
                "enabled_status": "On",
                "category": "Attack Surface Reduction",
            }
        ],
    )
    rows = rr.API_PANELS["attack_surface_rules_watched"](None, {"rule_ids": ["VpnDevice", "Nope"]})
    assert rows[0]["rule"] == "VPN Device" and rows[0]["priority"] == "Medium"
    assert rows[1]["rule"] == "(not in the catalogue)"
    with pytest.raises(SystemExit, match="rule_ids"):
        rr.API_PANELS["attack_surface_rules_watched"](None, {})


def test_shipped_watchlist_report_loads() -> None:
    path = Path(__file__).resolve().parent.parent / "reports" / "asm_watched_rules.yaml"
    report = rr.load_report(path)
    assert "VpnDevice" in report["params"]["rule_ids"]
    assert all(
        "$rule_ids" in p["query"] or "$name_prefixes" in p["query"]
        for p in report["panels"]
        if p.get("query")
    )
