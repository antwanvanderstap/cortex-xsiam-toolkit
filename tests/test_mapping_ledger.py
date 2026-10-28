"""Offline tests for the mapping ledger and the scripts that read and write it.

A mapping made on one rule is a decision that holds for every rule ending with
the same column. The ledger keeps it; these tests hold that recording a
mapping finds the other rules it fits, that the audit proposes it there, and
that a key is always written the way the console shows it as a label.
"""

from __future__ import annotations

import argparse
import datetime
import json

import audit_correlation_mappings as acm
import pytest
import sync_correlation as sc
import update_correlation as uc

from xsoar_dev import mapping_ledger as ml
from xsoar_dev.alert_fields import Catalog, copy_definition

CATALOG = Catalog.from_reply(
    [
        {
            "id": "incident_hostname",
            "cliName": "hostname",
            "name": "Host Name",
            "type": "shortText",
            "associatedToAll": True,
            "x2_fields": "agent_hostname",
        },
        {
            "id": "incident_sourceaccount",
            "cliName": "sourceaccount",
            "name": "Source Account",
            "type": "shortText",
            "associatedToAll": True,
        },
    ]
)


def rule(rule_id, query, alert_fields=None, **extra):
    return {
        "rule_id": rule_id,
        "name": f"rule {rule_id}",
        "action": "ALERTS",
        "is_enabled": True,
        "xql_query": query,
        "alert_fields": alert_fields or {},
        **extra,
    }


# --- the ledger itself ----------------------------------------------------------


def test_a_mapping_is_recorded_once_and_later_rules_join_it(tmp_path):
    path = tmp_path / "ledger.json"
    today = datetime.date(2026, 9, 22)
    entry, new = ml.record(path, "agent_hostname", "Host_Name", 1766, "default", "csv", today)
    assert new and entry.decided == "2026-09-22" and entry.rules == {"default": [1766]}
    entry, new = ml.record(path, "agent_hostname", "host_name", 227, "xsiam_dev", "flag")
    assert (
        not new and entry.reason == "csv" and entry.rules == {"default": [1766], "xsiam_dev": [227]}
    )
    assert [e.key for e in ml.load(path)] == [("agent_hostname", "hostname")]
    assert json.loads(path.read_text())["version"] == 1
    assert ml.load(tmp_path / "absent.json") == []


def test_decisions_and_conflicts():
    entries = [
        ml.Entry("agent_hostname", "Host_Name", "2026-09-22", rules={"default": [1, 2]}),
        ml.Entry("sourceaccount", "user", "2026-09-22"),
        ml.Entry("destinationaccount", "User", "2026-09-23"),
    ]
    assert ml.decisions(entries) == {
        "hostname": ("agent_hostname", "ledger: decided 2026-09-22 on 2 rule(s)")
    }
    assert ml.conflicts(entries) == [("user", ["destinationaccount", "sourceaccount"])]


def test_a_query_provides_a_column_it_ends_with_or_names_while_open():
    assert ml.provides("dataset = x | alter Host_Name = h", "host_name")
    assert ml.provides("dataset = x | filter agent_hostname != null", "agent_hostname")
    assert ml.provides("dataset = x | fields _time, user_name, *", "user_name")
    assert not ml.provides(
        "dataset = x | filter agent_hostname != null | comp count() as n", "agent_hostname"
    )
    assert not ml.provides("dataset = x | alter Host_Name = h | fields - Host_Name", "Host_Name")


def test_the_rules_a_decision_also_fits_are_the_ones_that_end_with_the_column_and_lack_the_field():
    rules = [
        rule(1, "dataset = x | alter Host_Name = h"),
        rule(2, "dataset = x | alter Host_Name = h", {"agent_hostname": "Host_Name"}),
        rule(3, "dataset = x | alter Host_Name = h", {"hostname": "Host_Name"}),
        rule(4, "dataset = x | alter Other = h"),
        rule(5, "dataset = x | alter Host_Name = h", action="DATASET"),
        rule(6, "dataset = x | alter host_name = h"),
    ]
    fits = ml.also_fits(rules, "agent_hostname", "Host_Name", also=("hostname",), skip=6)
    assert [r["rule_id"] for r in fits] == [1]
    assert [r["rule_id"] for r in ml.also_fits(rules, "agent_hostname", "Host_Name")] == [1, 3, 6]


# --- the editor writes the key the console shows as a label --------------------


def test_a_field_named_any_way_is_written_under_the_key_the_console_writes(capsys):
    assert uc.resolve_key("hostname", CATALOG) == "agent_hostname"
    assert uc.resolve_key("Host Name", CATALOG) == "agent_hostname"
    assert uc.resolve_key("sourceaccount", CATALOG) == "sourceaccount"
    assert uc.resolve_key("agent_hostname", CATALOG) == "agent_hostname"
    assert uc.resolve_key("hostname", None) == "hostname"
    pairs = uc.resolve_pairs(["hostname=Host_Name", "sourceaccount=user"], CATALOG)
    assert pairs == ["agent_hostname=Host_Name", "sourceaccount=user"]
    assert "hostname is written as agent_hostname" in capsys.readouterr().out


def test_a_csv_mapping_keyed_by_machine_name_lands_under_the_native_key():
    class _Client:
        def get(self, endpoint, params=None):
            return [
                {
                    "id": "incident_hostname",
                    "cliName": "hostname",
                    "name": "Host Name",
                    "type": "shortText",
                    "x2_fields": "agent_hostname",
                }
            ]

    args = argparse.Namespace(
        set_query_file=None,
        add_filter=None,
        add_mapping=[],
        rekey_mapping=[],
        set_mapping=[],
        no_field_check=False,
        enable=False,
        disable=False,
        set_name=None,
        set_alert_name=None,
        set_description=None,
        set_alert_description=None,
        drop_field=[],
        allow_xql=False,
        set_severity=None,
        set_search_window=None,
        set_suppression_fields=None,
        set_suppression_duration=None,
        set_mitre=None,
    )
    updated = uc.build_update(
        _Client(), rule(1, "dataset = x"), args, {"mappings": ["hostname=Host_Name"]}, {}
    )
    assert updated["alert_fields"] == {"agent_hostname": "Host_Name"}


def test_a_verified_commit_records_the_mapping_and_names_the_rules_it_also_fits(tmp_path, capsys):
    rules = [
        rule(1, "dataset = x | alter Host_Name = h"),
        rule(2, "dataset = x | alter Host_Name = h"),
        rule(3, "dataset = x | alter Other = h"),
    ]
    before, after = rules[0], {**rules[0], "alert_fields": {"agent_hostname": "Host_Name"}}
    uc.remember(rules, before, after, "xsiam_dev", tmp_path / "l.json", "csv", CATALOG)
    out = capsys.readouterr().out
    assert "agent_hostname <- Host_Name recorded the ledger" in out
    assert "also fits 1 other rule(s) that end with Host_Name and do not map agent_hostname." in out
    assert (  # paste-ready: the ids after one --rule
        "--rule 2 --add-mapping agent_hostname=Host_Name" in out
    )
    assert ml.load(tmp_path / "l.json")[0].rules == {"xsiam_dev": [1]}
    uc.remember(rules, before, before, "xsiam_dev", tmp_path / "l.json")
    assert capsys.readouterr().out == ""
    uc.remember(rules, before, after, "xsiam_dev", None)
    assert "ledger:" not in capsys.readouterr().out


# --- the audit reads it back -----------------------------------------------------


def test_the_ledger_decides_a_column_for_the_audit_and_the_convention_wins_over_it():
    entries = [ml.Entry("agent_hostname", "Host_Name", "2026-09-22", rules={"default": [1]})]
    assert acm.ledger_overrides(entries, None) == {"hostname": "agent_hostname"}
    assert acm.ledger_overrides(entries, {"Host_Name": "sourcehostname"}) == {
        "hostname": "sourcehostname"
    }
    rules = [
        rule(1, "dataset = x | alter Host_Name = h", {"agent_hostname": "Host_Name"}),
        rule(2, "dataset = x | alter Host_Name = h"),
    ]
    results, decided, _ = acm.audit(rules, overrides=acm.ledger_overrides(entries, None))
    proposed = next(r for r in results if r["rule_id"] == 2)["proposals"]
    assert proposed["agent_hostname"] == ("Host_Name", "convention file")


def test_the_audit_ends_with_what_each_ledger_entry_still_fits(capsys):
    entries = [
        ml.Entry("agent_hostname", "Host_Name", "2026-09-22"),
        ml.Entry("sourceaccount", "Host_Name"),
    ]
    rules = [
        rule(1, "dataset = x | alter Host_Name = h"),
        rule(2, "dataset = x | alter Host_Name = h", {"agent_hostname": "Host_Name"}),
    ]
    checked = acm.ledger_check(entries, rules, ())
    assert [(e.field, [r["rule_id"] for r in fits]) for e, fits in checked] == [
        ("sourceaccount", [1, 2]),
        ("agent_hostname", [1]),
    ]
    acm.print_ledger_check(checked, ml.conflicts(entries))
    out = capsys.readouterr().out
    assert "fits   1 more rule(s) 1" in out
    assert "the ledger maps it to agent_hostname and sourceaccount" in out


def test_check_csv_warns_about_a_machine_name_key_the_console_will_not_show_as_a_label():
    row = {
        "rule_id": "1",
        "alert_field": "hostname",
        "xql_column": "Host_Name",
        "status": "missing",
    }
    errors, warnings = acm.check_rows(
        [row], [rule(1, "dataset = x | alter Host_Name = h")], CATALOG
    )
    assert errors == []
    assert any("the console writes agent_hostname" in w for w in warnings)


# --- the sync creates the fields the target lacks ------------------------------------


RAW_CUSTOM = {
    "id": "incident_sourceaccount",
    "version": 3,
    "cliName": "sourceaccount",
    "name": "Source Account",
    "type": "shortText",
    "description": "KeyBank Standard Alert Field",
    "associatedToAll": True,
    "unsearchable": False,
    "modified": "2026-09-19",
    "packID": "",
    "content": False,
}
RAW_PACK = {
    **RAW_CUSTOM,
    "id": "incident_hostname",
    "cliName": "hostname",
    "packID": "CoreAlertFields",
    "packName": "Core Alert Fields",
    "content": True,
}


def test_a_tenant_made_definition_is_copied_without_the_servers_stamps_and_a_pack_field_is_not():
    body = copy_definition(RAW_CUSTOM)
    assert body["id"] == "incident_sourceaccount" and body["version"] == -1
    assert (
        body["name"] == "Source Account" and body["description"] == "KeyBank Standard Alert Field"
    )
    assert "modified" not in body and body["content"] is False
    with pytest.raises(ValueError, match="Core Alert Fields pack"):
        copy_definition(RAW_PACK)


def test_the_sync_names_the_mapped_fields_the_target_lacks_and_what_can_be_copied():
    copies = [
        sc.Copy(
            rule(1, "q"),
            None,
            {"alert_fields": {"sourceaccount": "u", "agent_hostname": "h", "mystery": "m"}},
        ),
        sc.Copy(rule(2, "q"), None, {"alert_fields": {"sourceaccount": "u"}}),
    ]
    target = Catalog.from_reply([RAW_PACK])
    assert sc.missing_fields(copies, target) == {"mystery": [1], "sourceaccount": [1, 2]}
    bodies, refused = sc.field_bodies(
        ["mystery", "sourceaccount", "hostname"], [RAW_CUSTOM, RAW_PACK]
    )
    assert [b["cliName"] for b in bodies] == ["sourceaccount"]
    assert "broken there too" in refused["mystery"] and "pack" in refused["hostname"]
