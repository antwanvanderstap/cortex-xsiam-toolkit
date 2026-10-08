"""Offline tests for the DEV-against-PROD mapping check.

PROD is the reference: a field PROD maps is correct on DEV only under the same
column. The quiet failures are a rule enabled or disabled on PROD counted as
edited, an API edit kept under --by-hand, and a field "missing" on DEV that DEV
in fact maps under another field.
"""

from __future__ import annotations

import csv
from datetime import datetime
from pathlib import Path

import check_dev_mappings as cdm


def rule(rule_id: int, name: str, fields: dict, query: str = "dataset = x") -> dict:
    return {
        "rule_id": rule_id,
        "name": name,
        "xql_query": query,
        "alert_fields": fields,
        "is_enabled": True,
    }


def event(rule_id: int, millis: int, sub_type: str = "Change", who: str = "Pat Lee") -> dict:
    verb = {"Change": "Correlations rule edited", "Enable": "Correlation rule enabled"}[sub_type]
    return {
        "AUDIT_DESCRIPTION": f"{verb} - name: R, id: {rule_id}, type: Scheduled",
        "AUDIT_INSERT_TIME": millis,
        "AUDIT_ENTITY_SUBTYPE": sub_type,
        "AUDIT_OWNER_NAME": who,
        "AUDIT_OWNER_EMAIL": "N/A",
    }


def test_only_edits_bring_a_rule_into_scope() -> None:
    edits = cdm.edited_rules([event(1, 1000), event(2, 2000, "Enable")], None, False)
    assert set(edits) == {1}


def test_by_hand_drops_api_edits_and_since_drops_old_ones() -> None:
    events = [event(1, 1000, who="Public API - 76"), event(2, 1000), event(3, 5_000_000_000_000)]
    assert set(cdm.edited_rules(events, None, True)) == {2, 3}
    assert set(cdm.edited_rules(events, datetime(2100, 1, 1), False)) == {3}


def test_each_prod_field_gets_a_verdict_on_dev() -> None:
    prod = rule(1, "R", {"hostname": "host", "username": "user", "srcip": "ip", "remote": "rip"})
    dev = rule(9, "R", {"hostname": "host", "username": "actor", "local": "rip", "extra": "x"})
    checked, extra = cdm.check_fields(prod, dev)
    verdicts = {f["field"]: (f["verdict"], f["note"]) for f in checked}
    assert verdicts == {
        "hostname": ("correct", ""),
        "remote": ("missing", "DEV maps rip to local"),
        "srcip": ("missing", ""),
        "username": ("different_column", ""),
    }
    assert extra == [{"field": "extra", "dev": "x"}, {"field": "local", "dev": "rip"}]


def test_build_keeps_prod_edited_rules_and_flags_a_lagging_dev() -> None:
    prod = [rule(1, "Edited", {"a": "x"}), rule(2, "Untouched", {"a": "x"})]
    dev = [rule(7, "Edited", {"a": "x"}), rule(8, "Untouched", {"a": "y"})]
    edits = cdm.edited_rules([event(1, 2000)], None, False)
    dev_changes = cdm.latest_changes([event(7, 1000, who="Public API - 76")])
    rows = cdm.build(prod, dev, edits, dev_changes)
    assert [(r["prod_id"], r["dev_id"]) for r in rows] == [(1, 7)]
    assert rows[0]["dev_older"] is True
    assert rows[0]["fields"][0]["verdict"] == "correct"
    assert "millis" not in rows[0]["edited"]


def test_a_rule_missing_from_dev_is_reported_not_dropped() -> None:
    rows = cdm.build(
        [rule(1, "R", {"a": "x"})], [], cdm.edited_rules([event(1, 1)], None, False), {}
    )
    assert rows[0]["dev_id"] is None
    assert rows[0]["fields"][0]["verdict"] == "no_dev_rule"
    assert cdm.tally(rows)["rule not on DEV"] == 1


def test_csv_has_one_row_per_prod_field(tmp_path: Path) -> None:
    prod = [rule(1, "R", {"a": "x", "b": "y"})]
    dev = [rule(7, "R", {"a": "x"})]
    rows = cdm.build(prod, dev, cdm.edited_rules([event(1, 1)], None, False), {})
    path = tmp_path / "check.csv"
    cdm.write_csv(path, rows, {"a": "Field A"})
    got = list(csv.DictReader(path.open()))
    assert [(r["alert_field"], r["label"], r["verdict"]) for r in got] == [
        ("a", "Field A", "correct"),
        ("b", "", "missing"),
    ]
