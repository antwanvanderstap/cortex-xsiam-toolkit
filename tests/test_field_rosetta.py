"""Offline tests for field_rosetta.py: every name a field goes by, in one row."""

from __future__ import annotations

import csv
import json

import field_rosetta as fr
import pytest


def definition(cli, pretty, name=None, **extra):
    return {
        "id": f"incident_{cli}",
        "cliName": cli,
        "name": pretty if name is None else name,
        "pretty_name": pretty,
        "type": "shortText",
        "associatedToAll": True,
        **extra,
    }


XSIAM = [
    definition(
        "hostname",
        "Host Name",
        "Hostname",
        x2_fields="agent_hostname",
        packID="CoreAlertFields",
        packName="Core Alert Fields",
    ),
    definition("sourcehostname", "Source Hostname", aliasTo="hostname", packID="CoreAlertFields"),
    definition("closenotes", "Resolution Comment", "closeNotes", system=True),
    definition("sourceaccount", "Source Account"),
    definition("vaultname", "Vault Name", hidden=True, isReadOnly=True, associatedToAll=False),
    {
        "id": "indicator_hostname",
        "cliName": "hostname",
        "name": "Hostname",
        "pretty_name": "Hostname",
    },
]
XSOAR = [
    definition("hostname", "Hostname"),
    definition("sourcehostname", "Source Hostname"),
]


@pytest.fixture
def convention(tmp_path):
    path = tmp_path / "convention.yaml"
    path.write_text("mandatory:\n  - field: Host Name\n    column: Host_Name\n  - Vault Name\n")
    return path


@pytest.fixture
def run(monkeypatch, tmp_path):
    def _run(*argv, tenants=None):
        replies = dict(tenants or {"default": XSIAM})
        monkeypatch.setattr(fr, "read_tenant", lambda name, timeout: fr.Tenant(name, replies[name]))
        return fr.main(list(argv))

    return _run


def table(convention=None):
    base = fr.Tenant("default", XSIAM)
    names = fr.convention_names(convention, base.catalog)
    return {r["machine_name"]: r for r in fr.rows(base, [], names)}


def test_a_row_carries_every_name_the_field_goes_by(convention):
    host = table(convention)["hostname"]
    assert host["console_name"] == "Host Name"
    assert host["name_key"] == "Hostname"
    assert host["rule_key"] == host["native_column"] == "agent_hostname"
    assert host["aliases"] == "sourcehostname"
    assert host["origin"] == "Core Alert Fields"
    assert (host["convention_field"], host["convention_column"]) == ("Host Name", "Host_Name")


def test_the_name_key_is_shown_only_where_it_differs_from_the_console():
    rows = table()
    assert rows["closenotes"]["name_key"] == "closeNotes"
    assert rows["closenotes"]["console_name"] == "Resolution Comment"
    assert rows["sourceaccount"]["name_key"] == ""


def test_an_alias_points_at_its_field_and_a_plain_field_is_keyed_by_machine_name():
    rows = table()
    assert rows["sourcehostname"]["alias_of"] == "hostname"
    assert rows["sourceaccount"]["rule_key"] == "sourceaccount"
    assert rows["sourceaccount"]["origin"] == "tenant-made"
    assert rows["closenotes"]["origin"] == "platform"
    assert rows["vaultname"]["flags"] == "hidden; read-only; some alert types only"
    assert "indicator" not in " ".join(rows)


def test_a_convention_entry_by_bare_name_still_finds_its_field(convention):
    assert table(convention)["vaultname"]["convention_field"] == "Vault Name"


def test_another_tenant_gets_a_column_saying_what_it_calls_the_field():
    base, other = fr.Tenant("default", XSIAM), fr.Tenant("xsoar-prod", XSOAR)
    rows = {r["machine_name"]: r for r in fr.rows(base, [other], {})}
    assert rows["hostname"]["xsoar-prod"] == "Hostname"
    assert rows["sourceaccount"]["xsoar-prod"] == "—"
    assert rows["sourcehostname"]["alias_of"] == "hostname"
    assert rows["sourcehostname"]["xsoar-prod"] == "Source Hostname"


def test_a_field_the_base_tenant_lacks_is_listed_from_the_other():
    base = fr.Tenant("default", XSIAM)
    other = fr.Tenant("xsoar-prod", XSOAR + [definition("xsoaronly", "XSOAR Only")])
    rows = {r["machine_name"]: r for r in fr.rows(base, [other], {})}
    assert rows["xsoaronly"]["default"] == "—"
    assert rows["xsoaronly"]["xsoar-prod"] == "XSOAR Only"


def test_the_csv_holds_every_field_and_is_private(run, tmp_path, convention):
    out = tmp_path / "rosetta.csv"
    assert run("--convention", str(convention), "--csv", str(out)) == 0
    with out.open(encoding="utf-8") as handle:
        rows = list(csv.DictReader(handle))
    assert [r["machine_name"] for r in rows] == sorted(
        d["cliName"] for d in XSIAM if d["id"].startswith("incident_")
    )
    assert oct(out.stat().st_mode)[-3:] == "600"


def test_a_field_is_found_by_any_of_its_names(run, capsys, convention):
    for asked in ("hostname", "Host Name", "Hostname", "agent_hostname"):
        assert run("--convention", str(convention), "--field", asked) == 0
        out = capsys.readouterr().out
        assert "console shows  Host Name" in out and "rule key       agent_hostname" in out
    assert run("--convention", str(convention), "--field", "hostnam") == 1
    assert "did you mean hostname" in capsys.readouterr().out


def test_a_saved_reply_stands_in_for_the_tenant(run, tmp_path, capsys, convention):
    saved = tmp_path / "fields.json"
    saved.write_text(json.dumps(XSIAM))
    assert run("--convention", str(convention), "--fields-file", str(saved), "--all") == 0
    out = capsys.readouterr().out
    assert "closenotes" in out and "Resolution Comment" in out
