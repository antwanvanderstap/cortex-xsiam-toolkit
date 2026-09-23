"""Offline tests for the alert-field catalog.

The catalog is trusted in three different amounts, and the tests are about
keeping them apart: what exists is a fact, an exact name is a proposal, and a
similar name is only ever a candidate. The expensive mistake is the middle one
reaching too far — a vendor pack's field, or the platform's own ``type``,
proposed because a query happened to name a column after it.
"""

from __future__ import annotations

import pytest

from xsoar_dev.alert_fields import Catalog, copy_definition, is_native
from xsoar_dev.alert_fields import definition as definition_of


def definition(cli, name="", kind="incident", **extra):
    return {
        "id": f"{kind}_{cli}",
        "cliName": cli,
        "name": name,
        "type": "shortText",
        "associatedToAll": True,
        "packID": "CoreAlertFields",
        **extra,
    }


REPLY = [
    definition("username", "Username", type="multiSelect"),
    definition("username", "Username", kind="indicator"),
    definition("domainname", "Domain Name"),
    definition("classification", "Classification"),
    definition("sourcetla", "Source TLA", packID="", associatedToAll=False),
    definition("logpointusername", packID="LogPoint", associatedToAll=False),
    definition("type", "Type", system=True, packID=""),
    definition("closinguserid", "closingUserId", isReadOnly=True),
    definition("evidencegrid", "Evidence", type="grid"),
    definition("accountname", "Account Name", aliasTo="username"),
    definition("os", "OS"),
]


@pytest.fixture
def catalog():
    return Catalog.from_reply(REPLY)


def test_only_alert_field_definitions_are_kept(catalog):
    """The reply mixes kinds; an indicator field of the same name is not an alert field."""
    assert len(catalog) == len(REPLY) - 1
    assert catalog.fields["username"].type == "multiSelect"


def test_a_reply_that_is_not_a_list_is_refused():
    with pytest.raises(ValueError, match="list of field definitions"):
        Catalog.from_reply({"error": "nope"})


def test_native_columns_are_told_apart_by_their_underscore():
    assert is_native("agent_hostname")
    assert not is_native("destinationtla")


# --- validation -----------------------------------------------------------


def test_a_field_that_exists_has_no_problems(catalog):
    assert catalog.problems("username") == ([], [])


def test_a_field_nobody_uses_yet_still_exists(catalog):
    """The false alarm this module was written to end."""
    assert catalog.problems("sourcetla") == ([], [])


def test_a_native_column_is_not_looked_up(catalog):
    assert catalog.problems("agent_hostname") == ([], [])


def test_a_field_that_does_not_exist_is_an_error_with_the_nearest_names(catalog):
    errors, _ = catalog.problems("clasification")
    assert "no alert field named clasification" in errors[0]
    assert "did you mean classification?" in errors[0]


def test_an_unknown_field_with_nothing_near_it_says_only_that(catalog):
    errors, _ = catalog.problems("zzzqqq")
    assert errors == ["no alert field named zzzqqq on the tenant"]


def test_a_vendor_pack_field_exists_even_though_it_is_never_proposed(catalog):
    assert catalog.problems("logpointusername") == ([], [])


@pytest.mark.parametrize(
    "field, text",
    [("closinguserid", "read-only"), ("evidencegrid", "grid field"), ("accountname", "alias of")],
)
def test_a_field_that_exists_but_will_not_take_a_column_is_a_warning(catalog, field, text):
    errors, warnings = catalog.problems(field)
    assert errors == []
    assert text in warnings[0]


# --- exact proposals ------------------------------------------------------


@pytest.mark.parametrize("column", ["User_Name", "username", "USERNAME", "user.name"])
def test_a_column_named_after_a_field_finds_it(catalog, column):
    assert catalog.exact(column).cli_name == "username"


def test_a_display_name_finds_its_field(catalog):
    assert catalog.exact("Source_TLA").cli_name == "sourcetla"


@pytest.mark.parametrize("column", ["type", "closingUserId", "evidencegrid", "logpointusername"])
def test_fields_a_rule_should_not_fill_are_never_proposed(catalog, column):
    """Platform-owned, read-only, non-scalar, and vendor-pack fields, in that order."""
    assert catalog.exact(column) is None


def test_a_tenant_defined_field_is_proposable_without_being_associated_to_all(catalog):
    assert catalog.fields["sourcetla"].proposable


# --- near misses ----------------------------------------------------------


def test_a_column_that_ends_with_a_field_name_is_a_candidate(catalog):
    assert catalog.close("Base_user_name") == ["username"]


def test_a_typo_is_a_candidate(catalog):
    assert catalog.close("Clasification") == ["classification"]


@pytest.mark.parametrize("column", ["roleName", "id", "my_os", "username_count"])
def test_loose_resemblance_is_not_a_candidate(catalog, column):
    """A short field ending a column, or a field that merely starts one, means nothing."""
    assert catalog.close(column) == []


# --- creating a field -----------------------------------------------------


def test_a_new_definition_gets_the_machine_name_the_audit_looks_for():
    body = definition_of("Local Host")
    assert (body["id"], body["cliName"], body["name"]) == (
        "incident_localhost",
        "localhost",
        "Local Host",
    )


def test_a_new_definition_can_only_be_a_create_and_fits_every_alert_type():
    body = definition_of("Vault Name")
    assert body["version"] == -1
    assert body["associatedToAll"] is True


@pytest.mark.parametrize(
    "label, kind", [("Evidence", "grid"), ("!!!", "shortText"), ("9 Lives", "shortText")]
)
def test_a_definition_no_column_could_fill_or_name_is_refused(label, kind):
    with pytest.raises(ValueError):
        definition_of(label, type=kind)


def test_a_name_is_taken_by_any_field_however_it_is_spelled(catalog):
    """Read-only and system fields hold their names too; proposable is not the test."""
    assert catalog.named("closing user id").cli_name == "closinguserid"
    assert catalog.named("Type").cli_name == "type"
    assert catalog.named("domainname").cli_name == "domainname"
    assert catalog.named("Vault Name") is None


# --- the name the console shows ------------------------------------------


def test_the_display_name_is_pretty_name_and_name_is_only_a_fallback():
    """The platform's own fields carry their raw name in ``name`` (closeNotes)
    and the label in ``pretty_name`` (Resolution Comment); Hostname's
    pretty_name is Host Name. The console shows pretty_name."""
    catalog = Catalog.from_reply(
        [
            definition("closenotes", "closeNotes", pretty_name="Resolution Comment"),
            definition("hostname", "Hostname", pretty_name="Host Name"),
            definition("accountname", "", pretty_name="accountname"),
            definition("legacy", "Legacy Field"),
        ]
    )
    assert catalog.fields["closenotes"].name == "Resolution Comment"
    assert catalog.fields["hostname"].name == "Host Name"
    assert catalog.named("Host Name").cli_name == "hostname"
    assert catalog.fields["accountname"].name == "accountname"
    assert catalog.fields["legacy"].name == "Legacy Field"


def test_a_new_or_copied_definition_carries_the_name_the_console_shows():
    assert definition_of("Local Host")["pretty_name"] == "Local Host"
    raw = definition("vaultname", "Vault Name", pretty_name="Vault Name", packID="", version=4)
    assert copy_definition(raw)["pretty_name"] == "Vault Name"
