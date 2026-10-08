"""Offline tests for the PROD/DEV rule comparison.

The cases that matter are the quiet ones: two copies of one name paired
wrongly, so a rule identical on both tenants reads as changed; a null mapping
counted as a difference; a reformatted query reported as a real change.
"""

from __future__ import annotations

import json
from pathlib import Path

import compare_correlation as cc
import pytest


def rule(rule_id: int, name: str, query: str = "dataset = x", fields=None, enabled=True) -> dict:
    return {
        "rule_id": rule_id,
        "name": name,
        "xql_query": query,
        "alert_fields": fields or {},
        "is_enabled": enabled,
    }


def by_name(rows: list[dict]) -> dict[str, dict]:
    return {r["name"]: r for r in rows}


def test_rules_pair_by_name_not_id() -> None:
    rows = cc.compare([rule(1766, "Same")], [rule(12, "Same")])
    assert len(rows) == 1
    assert (rows[0]["a"]["id"], rows[0]["b"]["id"], rows[0]["status"]) == (1766, 12, "same")


def test_query_and_field_differences_are_reported() -> None:
    prod = rule(1, "R", "dataset = x | filter a = 1", {"hostname": "host", "username": "user"})
    dev = rule(2, "R", "dataset = x | filter a = 2", {"hostname": "dst_host", "srcip": "ip"})
    row = cc.compare([prod], [dev])[0]
    assert row["status"] == "differs"
    assert row["query"] == "differs"
    assert any(line.startswith("+") and "a = 2" in line for line in row["diff"])
    assert row["fields"] == [
        {"field": "hostname", "a": "host", "b": "dst_host", "change": "changed"},
        {"field": "srcip", "a": None, "b": "ip", "change": "only_b"},
        {"field": "username", "a": "user", "b": None, "change": "only_a"},
    ]


def test_whitespace_only_query_change_is_not_a_difference() -> None:
    row = cc.compare(
        [rule(1, "R", "dataset = x\n| limit 1")], [rule(2, "R", "dataset = x | limit 1")]
    )[0]
    assert row["query"] == "whitespace"
    assert row["status"] == "same"
    assert row["diff"]  # still shown


def test_null_mapping_is_no_mapping() -> None:
    row = cc.compare(
        [rule(1, "R", fields={"a": "x", "b": None})], [rule(2, "R", fields={"a": "x", "b": ""})]
    )[0]
    assert row["fields"] == []


def test_enabled_difference_is_flagged() -> None:
    row = cc.compare([rule(1, "R")], [rule(2, "R", enabled=False)])[0]
    assert row["enabled_differs"] and row["status"] == "differs"


def test_rules_on_one_tenant_only() -> None:
    rows = by_name(
        cc.compare([rule(1, "Prod only"), rule(2, "Both")], [rule(9, "Both"), rule(8, "Dev only")])
    )
    assert rows["Prod only"]["status"] == "only_a" and rows["Prod only"]["b"] is None
    assert rows["Dev only"]["status"] == "only_b" and rows["Dev only"]["a"] is None
    assert cc.tally(list(rows.values()))["on both"] == 1


def test_a_name_held_twice_pairs_identical_copies_first() -> None:
    """PROD 1379 and 1592 share a name; DEV lists them in the other order."""
    prod = [rule(1379, "KVM", "dataset = proc"), rule(1592, "KVM", "dataset = files")]
    dev = [rule(5, "KVM", "dataset = files"), rule(6, "KVM", "dataset = proc")]
    pairs = {(r["a"]["id"], r["b"]["id"]) for r in cc.compare(prod, dev)}
    assert pairs == {(1379, 6), (1592, 5)}
    assert all(r["status"] == "same" for r in cc.compare(prod, dev))


def test_rules_returned_twice_count_once() -> None:
    rows = cc.compare([rule(1, "R"), rule(1, "R")], [rule(2, "R")])
    assert len(rows) == 1 and rows[0]["status"] == "same"


def test_page_is_refused_inside_the_repository() -> None:
    with pytest.raises(SystemExit):
        cc.safe_html_path(Path(__file__).resolve().parent / "compare.html")


def test_page_embeds_data_that_cannot_close_its_script(tmp_path: Path) -> None:
    path = tmp_path / "compare.html"
    rows = cc.compare([rule(1, "</script><b>x")], [])
    cc.write_page(path, {"meta": {}, "rules": rows})
    html = path.read_text()
    assert "</script><b>x" not in html
    start = html.index("const COMPARE = ") + len("const COMPARE = ")
    data = json.loads(html[start : html.index(";\n", start)])
    assert data["rules"][0]["name"] == "</script><b>x"
    assert path.stat().st_mode & 0o777 == 0o600


def audit_row(desc: str, millis: int, sub_type: str = "Change", who: str = "Pat Lee") -> dict:
    return {
        "AUDIT_DESCRIPTION": desc,
        "AUDIT_INSERT_TIME": millis,
        "AUDIT_ENTITY_SUBTYPE": sub_type,
        "AUDIT_OWNER_NAME": who,
        "AUDIT_OWNER_EMAIL": "N/A",
    }


def test_audit_rows_are_matched_by_rule_id_and_the_latest_wins() -> None:
    events = [
        audit_row("Correlations rule edited - name: R, id: 1787, type: Scheduled", 1000),
        audit_row(
            "Correlation rule enabled - name: R, id: 1787, type: Scheduled", 3000, "Enable", "Sam"
        ),
        audit_row("Correlation rule #21 (Proofpoint TAP) has been disabled", 2000, "Disable"),
        audit_row("Enabled 73 correlation rules", 9000, "Enable"),  # names no rule
        audit_row("BIOC changed - id: 1787", 9000),  # same entity, not a correlation rule
    ]
    latest = cc.latest_changes(events)
    assert set(latest) == {1787, 21}
    assert (latest[1787]["by"], latest[1787]["action"]) == ("Sam", "enabled")
    assert latest[21]["action"] == "disabled"
    assert latest[1787]["email"] == ""  # "N/A" is not an address


def test_last_change_lands_on_its_own_side() -> None:
    changes = cc.latest_changes([audit_row("Correlations rule edited - name: R, id: 5", 1000)])
    row = cc.compare([rule(1, "R")], [rule(5, "R")], b_changes=changes)[0]
    assert "last" not in row["a"]
    assert row["b"]["last"]["by"] == "Pat Lee"
    assert "millis" not in row["b"]["last"]


class AuditClient:
    """An audit API with a small Change history and a huge Create one."""

    def __init__(self) -> None:
        self.changes = [
            audit_row(f"Correlations rule edited - name: R, id: {i}", i) for i in range(150)
        ]

    def post(self, endpoint: str, payload: dict) -> dict:
        sub_type = payload["filters"][1]["value"][0]
        if sub_type == "Create":
            return {"reply": {"total_count": 15_000_000, "data": [{}] * 100}}
        rows = self.changes if sub_type == "Change" else []
        start, end = payload["search_from"], payload["search_to"]
        return {"reply": {"total_count": len(rows), "data": rows[start:end]}}


def test_audit_pages_small_kinds_and_skips_huge_ones() -> None:
    rows, coverage = cc.read_audit(AuditClient())
    assert len(rows) == 150
    assert coverage["skipped"] == ["Create (15,000,000 events)"]


def test_a_dropped_audit_request_is_tried_again(monkeypatch: pytest.MonkeyPatch) -> None:
    import requests

    monkeypatch.setattr(cc.time, "sleep", lambda _s: None)

    class Flaky(AuditClient):
        def __init__(self) -> None:
            super().__init__()
            self.drops = 2

        def post(self, endpoint: str, payload: dict) -> dict:
            if self.drops:
                self.drops -= 1
                raise requests.ConnectionError("Remote end closed connection")
            return super().post(endpoint, payload)

    rows, _ = cc.read_audit(Flaky())
    assert len(rows) == 150
