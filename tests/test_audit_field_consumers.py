"""Offline tests for audit_field_consumers.py.

The counting is only as good as the folding: a rule that maps ``sourceip``, a
rule that maps ``action_local_ip`` and a playbook that reads ``localip`` are
one value, and reported apart they are a gap that does not exist.
"""

from __future__ import annotations

import audit_field_consumers as afc

from xsoar_dev.alert_fields import Catalog


def definition(cli, name="", **extra):
    return {"id": f"incident_{cli}", "cliName": cli, "name": name, "type": "shortText", **extra}


XSIAM = Catalog.from_reply(
    [
        definition("localip", "Local IP", x2_fields="action_local_ip"),
        definition("sourceip", "Source IP", aliasTo="localip"),
        definition("hostname", "Host Name"),
        definition("sourcehostname", aliasTo="hostname"),
        definition("destinationhostname", aliasTo="hostname"),
        definition("sourceaccount", "Source Account"),
        definition("vaultname", "Vault Name"),
        definition("closenotes", "Close Notes", system=True),
    ]
)
XSOAR = Catalog.from_reply(
    [definition("sourceip"), definition("xsoaronly"), definition("closenotes")]
)


def rule(rule_id, fields, enabled=True):
    return {"rule_id": rule_id, "is_enabled": enabled, "alert_fields": fields}


def playbook(name, *reads):
    text = " ".join(f"${{incident.{r}}}" for r in reads)
    return {"name": name, "tasks": {"1": {"task": {}, "scriptArguments": {"v": {"simple": text}}}}}


def tenants():
    lead = afc.Tenant(
        "xsiam",
        XSIAM,
        [playbook("Triage", "localip", "parentxdrincident", "id")],
        [],
        [
            rule(1, {"sourceip": "src", "sourceaccount": "user"}),
            rule(2, {"action_local_ip": "ip"}),
            rule(3, {"sourceaccount": "user"}, enabled=False),
            rule(4, {"sourcehostname": "a", "destinationhostname": "b"}),
            rule(5, {"sourcehostname": "h", "hostname": "h"}),
        ],
    )
    other = afc.Tenant(
        "xsoar", XSOAR, [playbook("Respond", "sourceip", "xsoaronly", "closenotes")], []
    )
    return [lead, other]


def test_aliases_and_native_columns_are_one_value_across_tenants():
    rows = afc.compare(tenants(), [])
    assert rows["localip"].rules == 2
    assert rows["localip"].spellings == {"localip", "sourceip", "action_local_ip"}
    assert rows["localip"].read_count("xsiam") == 1
    assert rows["localip"].read_count("xsoar") == 1
    assert "sourceip" not in rows


def test_a_disabled_rule_fills_nothing():
    assert afc.compare(tenants(), [])["sourceaccount"].rules == 1


def test_a_mandatory_field_nothing_reads_is_on_the_list_with_zero():
    rows = afc.compare(tenants(), ["Vault Name", "Local IP"])
    assert rows["vaultname"].mandatory and rows["vaultname"].read_count() == 0
    assert rows["localip"].mandatory


def test_a_platform_property_is_not_an_unknown_field_but_a_misspelling_is():
    rows = afc.compare(tenants(), [])
    assert rows["id"].platform and not rows["id"].known_in
    assert not rows["parentxdrincident"].platform and not rows["parentxdrincident"].known_in


def test_only_a_field_a_rule_could_fill_counts_as_unfilled():
    rows = afc.compare(tenants(), [])
    assert not rows["xsoaronly"].fillable  # not a field where the rules live
    assert not rows["closenotes"].fillable  # the platform's own
    assert rows["vaultname" if "vaultname" in rows else "localip"].fillable


def test_two_aliases_of_one_field_on_different_columns_is_a_collision():
    found = afc.collisions(tenants()[0])
    assert [(r["rule_id"], name) for r, name, _mapped in found] == [(4, "hostname")]


def test_a_row_is_headed_by_the_label_the_console_shows():
    rows = afc.compare(tenants(), [])
    assert rows["hostname"].shown == "Host Name"
    assert rows["localip"].shown == "Local IP"  # not the alias's "Source IP"
    assert rows["xsoaronly"].shown == "xsoaronly"  # no label anywhere: the name it was read by
    assert afc.also(rows["hostname"]) == "hostname  (as destinationhostname, sourcehostname)"


def test_a_mandatory_field_is_called_what_the_convention_calls_it():
    rows = afc.compare(tenants(), ["Hostname", "Local IP"])
    assert rows["hostname"].shown == "Hostname"  # the catalog says "Host Name"
    assert rows["localip"].shown == "Local IP"


def test_one_field_is_found_by_its_label(capsys):
    both = tenants()
    assert afc.show_field(both, afc.compare(both, []), "Host Name") == 0
    assert capsys.readouterr().out.startswith("Host Name: hostname")


def test_the_report_and_csv_run_end_to_end(tmp_path, capsys):
    both = tenants()
    rows = afc.compare(both, ["Vault Name"])
    afc.report(both, rows, limit=10)
    out = capsys.readouterr().out
    assert "one field, two columns" in out and "parentxdrincident" in out
    assert "Host Name (hostname): 1 rule(s)" in out
    afc.write_csv(tmp_path / "f.csv", both, rows)
    assert "Local IP,localip,action_local_ip sourceip" in (tmp_path / "f.csv").read_text()


def test_saved_content_round_trips(tmp_path):
    lead = tenants()[0]
    lead.raw_fields = [definition("localip", "Local IP")]
    afc.save_tenant(lead, tmp_path)
    again = afc.load_tenant("xsiam", tmp_path)
    assert len(again.rules) == 5 and "localip" in again.catalog.fields
