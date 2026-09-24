"""Offline tests for audit_field_demand.py.

What matters: the playbooks that ran on a rule's issues become that rule's
demand and nobody else's; a read is folded through the catalog before it is
held against a mapping; what the platform fills, what a serialiser reads
wholesale and what could not be read are each said and none is a gap; and the
rows come out in the shape the mapping audit's check and apply accept.
"""

from __future__ import annotations

import csv
import json

import audit_correlation_mappings as acm
import audit_field_demand as afd

from xsoar_dev.alert_fields import Catalog


def definition(cli, name="", **extra):
    return {"id": f"incident_{cli}", "cliName": cli, "name": name, "type": "shortText", **extra}


FIELDS = [
    definition("sourceaccount", "Source Account"),
    definition("hostname", "Host Name", x2_fields="agent_hostname"),
    definition("sourcehostname", aliasTo="hostname"),
    definition("localip", "Local IP", x2_fields="action_local_ip"),
    definition("sourceip", "Source IP", aliasTo="localip"),
    definition("name", "Name", x2_fields="alert_name"),
    definition("severity", "Severity", x2_fields="severity"),
    definition("vaultname", "Vault Name"),
]
CATALOG = Catalog.from_reply(FIELDS)

PB_TRIAGE, PB_ENRICH, PB_LOCKED = "pb-triage", "pb-enrich", "pb-locked"
SCRIPT = "a725ba9d-0000-4000-8000-000000000001"
BULK = "a725ba9d-0000-4000-8000-000000000002"


def rule(rule_id, name, query, fields=None, enabled=True):
    return {
        "rule_id": rule_id,
        "name": name,
        "action": "ALERTS",
        "is_enabled": enabled,
        "xql_query": query,
        "alert_fields": fields or {},
        "mapping_strategy": "CUSTOM",
    }


def playbook(name, *reads, scripts=(), sets=()):
    tasks = {
        "1": {
            "task": {},
            "scriptArguments": {"v": {"simple": " ".join(f"${{alert.{r}}}" for r in reads)}},
        }
    }
    for n, script in enumerate(scripts, 2):
        tasks[str(n)] = {"type": "regular", "task": {"scriptId": script}}
    if sets:
        tasks["9"] = {
            "task": {"scriptName": "setAlert"},
            "scriptArguments": {s: {"simple": "x"} for s in sets},
        }
    return {"name": name, "tasks": tasks}


def automation(name, *reads):
    code = "\n".join(f'x = incident["CustomFields"]["{r}"]' for r in reads)
    return {"id": name, "name": name, "script": code, "system": False}


def pair(rule_id, playbook_id, name, issues):
    return {
        "rule_id": str(rule_id),
        "playbook_id": playbook_id,
        "playbook_name": name,
        "issues": issues,
    }


def evidence(**over):
    data = {
        "tenant": "https://api-test",
        "days": 30,
        "read_at": "2026-09-23T00:00:00+00:00",
        "pairs": [
            pair(290, PB_TRIAGE, "Triage", 100),
            pair(290, PB_ENRICH, "Enrich", 90),
            pair(290, PB_LOCKED, "Locked", 80),
            pair(16, PB_TRIAGE, "Triage", 5),
            pair(999, PB_TRIAGE, "Triage", 1),  # not a rule the tenant has
        ],
        "rules": [
            rule(
                290, "Custom Role Creation", "dataset = gcp | fields _time, sourceAccount, project"
            ),
            rule(
                16,
                "VPN Suspicious",
                "dataset = vpn | fields _time, user",
                {"sourceaccount": "user"},
            ),
            rule(7, "Nobody ran", "dataset = x | fields a"),
        ],
        "raw_fields": FIELDS,
        "playbooks": {
            PB_TRIAGE: playbook("Triage", "sourceaccount", "name", "id", scripts=[SCRIPT, BULK]),
            PB_ENRICH: playbook("Enrich", "sourceip", "parentxdrincident", sets=["sourceaccount"]),
        },
        "automations": {
            SCRIPT: automation("Key-Tuning", "sourcehostname"),
            BULK: automation("Key-SetAlertsJSON", *(f"field{i}" for i in range(30))),
        },
    }
    data.update(over)
    return afd.Evidence(**data)


def by_rule(demands):
    return {str(d.rule["rule_id"]): d for d in demands}


# --------------------------------------------------------------------------
# whose demand is it


def test_the_playbooks_on_a_rules_issues_are_that_rules_demand_most_run_first():
    demands = afd.demand(evidence(), CATALOG)
    assert [d.rule["rule_id"] for d in demands] == [290, 16]  # 999 is nobody; 7 never ran
    top = demands[0]
    assert [(r.name, r.issues) for r in top.readers] == [
        ("Triage", 100),
        ("Enrich", 90),
        ("Locked", 80),
    ]
    assert top.issues == 100
    assert "sourceaccount" in top.fields and "sourceaccount" in by_rule(demands)["16"].fields
    assert "localip" not in by_rule(demands)["16"].fields  # Enrich did not run on 16


def test_reads_are_folded_through_the_catalog_before_they_are_held_against_a_rule():
    top = by_rule(afd.demand(evidence(), CATALOG))["290"]
    # Enrich reads sourceip, an alias of localip; Key-Tuning reads sourcehostname, of hostname
    assert top.fields["localip"].readers == {"Enrich": 90}
    assert top.fields["hostname"].readers == {"Triage → Key-Tuning": 100}


def test_what_the_platform_fills_and_platform_properties_are_not_demands():
    top = by_rule(afd.demand(evidence(), CATALOG))["290"]
    assert "name" in top.platform and "name" not in top.fields  # alert_name is the rule's own
    assert "id" not in top.fields and "id" not in top.unknown  # a platform property
    assert top.unknown["parentxdrincident"].readers == {"Enrich": 90}  # read, and not a field


def test_a_playbook_that_could_not_be_read_is_counted_named_and_marked_unread():
    top = by_rule(afd.demand(evidence(), CATALOG))["290"]
    assert [r.name for r in top.unread] == ["Locked"]
    assert top.issues == 100 and len(top.readers) == 3
    assert "[unread]" in afd.readers_text(top.readers, {PB_LOCKED})


def test_an_automation_reading_fields_wholesale_is_held_against_no_rule():
    top = by_rule(afd.demand(evidence(), CATALOG))["290"]
    assert not any(name.startswith("field") for name in top.fields)
    assert afd.bulk_readers(evidence()) == {"Key-SetAlertsJSON": 30}
    wide = by_rule(afd.demand(evidence(), CATALOG, bulk=100))["290"]
    assert "field3" in wide.unknown  # asked for, it is a reader like any other


def test_a_field_the_playbook_also_sets_is_said_not_dropped():
    top = by_rule(afd.demand(evidence(), CATALOG))["290"]
    found = top.fields["sourceaccount"]
    assert found.writers == {"Enrich"}
    assert found.text() == "read by Triage (100 issues); also set by Enrich"


def test_min_issues_and_rule_filters():
    only = afd.demand(evidence(), CATALOG, only={"16"})
    assert [d.rule["rule_id"] for d in only] == [16]
    busy = by_rule(afd.demand(evidence(), CATALOG, min_issues=85))["290"]
    assert [r.name for r in busy.readers] == ["Triage", "Enrich"]


def test_script_references_are_ids_or_names_and_never_builtins_or_commands():
    tasks = {
        "1": {"task": {"scriptId": SCRIPT}},
        "2": {"task": {"scriptId": "PrintErrorEntry"}},
        "3": {"task": {"scriptId": "Builtin|||setParentIncidentFields"}},
        "4": {"task": {"script": "mail-sender|||send-mail"}},
        "5": {"task": {"scriptName": " Key-Other "}},
    }
    assert afd.script_refs({"tasks": tasks}) == {SCRIPT, "PrintErrorEntry", "Key-Other"}


def test_what_the_tenant_said_is_kept_to_one_line():
    assert (
        afd.one_line(
            RuntimeError(
                '(403)\nReason: Forbidden\n{"error":"Playbook X is not permitted to user"}'
            )
        )
        == afd.FORBIDDEN
    )
    assert "400" in afd.one_line(RuntimeError('{"id":"createPlaybookErr","status":400}'))
    assert "\n" not in afd.one_line(RuntimeError("a\nb HTTP response body: {...}"))


# --------------------------------------------------------------------------
# the rows


def rows_for(rule_id, ev=None):
    ev = ev or evidence()
    demands = by_rule(afd.demand(ev, CATALOG))
    audit = afd.Audit.prime(ev.rules, CATALOG, None)
    return {r["alert_field"]: r for r in audit.rows(demands[str(rule_id)])}


def test_rows_come_in_the_mapping_audits_shape_and_say_who_reads_them():
    rows = rows_for(290)
    assert set(rows) == {"sourceaccount", "agent_hostname", "action_local_ip"}
    assert all(set(r) == set(acm.CSV_COLUMNS) for r in rows.values())
    # the query ends with sourceAccount: a column to confirm, not a query change
    assert rows["sourceaccount"]["status"] == "proposed"
    assert rows["sourceaccount"]["xql_column"] == "sourceAccount"
    assert rows["sourceaccount"]["reason"].startswith(
        "read by Triage (100 issues); also set by Enrich; "
    )
    # nothing in the query holds a host name or an IP: missing, and left for later
    assert rows["agent_hostname"]["status"] == "missing"
    assert (
        rows["agent_hostname"]["xql_column"] == "" and rows["agent_hostname"]["suggested_xql"] == ""
    )
    assert acm.NOT_PROVIDED in rows["agent_hostname"]["reason"]
    assert rows["action_local_ip"]["reason"].startswith("read by Enrich (90 issues); ")


def test_a_field_the_rule_already_maps_is_a_mapped_row_with_its_readers():
    rows = rows_for(16)
    assert set(rows) == {"sourceaccount", "agent_hostname"}
    assert rows["sourceaccount"] == {
        **rows["sourceaccount"],
        "status": "mapped",
        "xql_column": "user",
        "reason": "read by Triage (5 issues)",
    }
    assert rows["agent_hostname"]["status"] == "missing"  # Triage's automation reads it


def test_a_native_field_the_rule_maps_under_the_machine_name_still_counts(tmp_path):
    ev = evidence(rules=[rule(290, "R", "dataset = x | fields h", {"hostname": "h"})])
    rows = rows_for(290, ev)
    assert rows["hostname"]["status"] == "mapped"
    assert "agent_hostname" not in rows


# --------------------------------------------------------------------------
# end to end, from a saved directory


def test_a_saved_directory_runs_without_the_tenant_and_writes_the_csv(tmp_path, capsys):
    ev = evidence()
    (tmp_path / "demand.json").write_text(json.dumps(ev.to_json()), encoding="utf-8")
    assert afd.Evidence.from_json(json.loads(json.dumps(ev.to_json()))).pairs == ev.pairs
    out = tmp_path / "demand.csv"
    assert afd.main(["--from-dir", str(tmp_path), "--csv", str(out)]) == 0
    text = capsys.readouterr().out
    assert "3 playbook(s) ran; 2 read, calling 2 automation(s)" in text
    assert "1 playbook(s) could not be read" in text and "  Locked" in text
    assert "Key-SetAlertsJSON reads 30 fields wholesale" in text
    assert "rule 290: Custom Role Creation — 100 issue(s)" in text
    assert "filled by the platform: name" in text
    assert "parentxdrincident" in text.split("Read, and not a field")[1]
    assert "2 rule(s) held to what their playbooks read; 2 with a field not mapped." in text
    assert "--check-csv" in text
    with out.open(newline="", encoding="utf-8") as handle:
        rows = list(csv.DictReader(handle))
    assert [tuple(r) for r in rows][0] == acm.CSV_COLUMNS
    assert {(r["rule_id"], r["alert_field"], r["status"]) for r in rows} == {
        ("290", "sourceaccount", "proposed"),
        ("290", "agent_hostname", "missing"),
        ("290", "action_local_ip", "missing"),
        ("16", "sourceaccount", "mapped"),
        ("16", "agent_hostname", "missing"),
    }
