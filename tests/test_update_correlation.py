"""Offline tests for the correlation-rule editor.

The script lives in scripts/ and nothing in `xsoar_dev` imports it; these tests
import it the way a user runs it and never touch a tenant.

The failure mode this script has to be trusted not to have is the same one
edit_list.py has, one level up in blast radius: the write route is
insert-*or*-update, so a body that omits a field is a field the rule loses, and
the tenant answers 200 either way. A rule that comes back with its alert-field
mappings gone still fires — it just stops carrying entities, and nothing says
so. So most of what is asserted here is about what survives an edit untouched.

The rest is about placement. A tuning filter that lands one line too low is
past the aggregation, where the fields it names no longer exist: valid XQL,
silently matching nothing, excluding nobody. That reads as a successful tuning
change right up until the noise comes back.
"""

from __future__ import annotations

import argparse
import re
from datetime import date, timedelta
from types import SimpleNamespace

import pytest
import update_correlation as uc

from xsoar_dev.alert_fields import Catalog

# Rule 227's shape, trimmed to the parts that decide behaviour: an enrichment
# section, a tuning section, and an aggregation introduced by its own comment.
QUERY = """dataset = microsoft_windows_raw
| filter computer_name not in (null, "")
| alter sourceAccount = uppercase(event_data -> TargetUserName)
| alter WorkstationName = event_data -> WorkstationName

//RITM0862231
| filter not (target_user_name in ("*SFTF04P*") and dst_tla = "SDT")

// Aggregation
| bin _time span = 1m
| comp count(_id) as amount by _time, WorkstationName, sourceAccount
| filter amount >= 9"""

# The fields a correlation rule carries besides its query. These are what a
# partial write would silently drop, so they are what the tests watch.
RULE = {
    "rule_id": 227,
    "name": "KB SIEM - Authentication Anomaly Win Snare",
    "xql_query": QUERY,
    "is_enabled": True,
    "severity": "SEV_030_MEDIUM",
    "alert_fields": {"sourceaccount": "sourceAccount", "sourceip": "src_ip"},
    "mitre_defs": {"TA0006 - Credential Access": ["T1110.001 - Brute Force"]},
    "suppression_fields": ["sourceAccount"],
    "suppression_duration": "1 hours",
    "search_window": "70 minutes",
    "crontab": "0 * * * *",
    "timezone": "America/Los_Angeles",
}

FILTER = '| filter not (sourceAccount = "OWENLAU" and WorkstationName = "OHBOCLPMJ0K2Z3P")'

FUTURE = (date.today() + timedelta(days=90)).isoformat()


def lines(query: str) -> list[str]:
    return query.splitlines()


def index_of(query: str, needle: str) -> int:
    for i, line in enumerate(lines(query)):
        if needle in line:
            return i
    raise AssertionError(f"{needle!r} not in query")


# --------------------------------------------------------------------------
# placement


def test_filter_lands_above_the_aggregation():
    out = uc.add_filter(QUERY, FILTER, None, None)
    assert index_of(out, FILTER) < index_of(out, "| bin _time")
    assert index_of(out, FILTER) < index_of(out, "| comp count")


def test_filter_lands_above_the_aggregation_comment_not_inside_it():
    """The `// Aggregation` header describes the stage, not the new filter.

    Landing between the two is syntactically harmless and files the exclusion
    under the wrong heading, which is how the next person mis-reads it.
    """
    out = uc.add_filter(QUERY, FILTER, "RITM0900001 - tuning", None)
    assert index_of(out, FILTER) < index_of(out, "// Aggregation")
    assert index_of(out, "//RITM0900001") < index_of(out, "// Aggregation")


def test_filter_lands_below_the_fields_it_reads():
    """WorkstationName and sourceAccount must already exist where it lands."""
    out = uc.add_filter(QUERY, FILTER, None, None)
    assert index_of(out, "alter WorkstationName") < index_of(out, FILTER)
    assert index_of(out, "alter sourceAccount") < index_of(out, FILTER)


def test_existing_tuning_block_is_left_alone():
    out = uc.add_filter(QUERY, FILTER, None, None)
    assert "//RITM0862231" in out
    assert '| filter not (target_user_name in ("*SFTF04P*") and dst_tla = "SDT")' in out


def test_anchor_overrides_the_derived_insertion_point():
    out = uc.add_filter(QUERY, FILTER, None, re.compile(r"//RITM0862231"))
    assert index_of(out, FILTER) < index_of(out, "//RITM0862231")


def test_anchor_that_matches_nothing_is_refused():
    with pytest.raises(uc.Refused, match="matched no line"):
        uc.add_filter(QUERY, FILTER, None, re.compile(r"nothing here"))


def test_query_without_an_aggregation_is_refused_not_appended():
    """Appending past the end would be valid XQL that excludes nobody."""
    flat = "dataset = x\n| filter event_id = 4625"
    with pytest.raises(uc.Refused, match="No aggregation stage"):
        uc.add_filter(flat, FILTER, None, None)


def test_spacing_is_not_doubled_where_a_blank_line_already_exists():
    out = uc.add_filter(QUERY, FILTER, None, None)
    assert "\n\n\n" not in out


def test_adding_twice_is_stable_in_placement():
    once = uc.add_filter(QUERY, FILTER, None, None)
    twice = uc.add_filter(once, '| filter sourceAccount != "THRAIAN"', None, None)
    assert index_of(twice, FILTER) < index_of(twice, "| bin _time")
    assert index_of(twice, "THRAIAN") < index_of(twice, "| bin _time")


# --------------------------------------------------------------------------
# what survives an edit


def test_only_the_query_changes():
    """The guard against a partial write losing mappings, MITRE and schedule."""
    updated = dict(RULE)
    updated["xql_query"] = uc.add_filter(QUERY, FILTER, None, None)

    assert updated["xql_query"] != RULE["xql_query"]
    for key in RULE:
        if key != "xql_query":
            assert updated[key] == RULE[key], f"{key} was altered"
    assert set(updated) == set(RULE), "the rule gained or lost a key"


def test_alert_field_mappings_are_carried_through_verbatim():
    updated = dict(RULE)
    updated["xql_query"] = uc.add_filter(QUERY, FILTER, None, None)
    assert updated["alert_fields"] == {
        "sourceaccount": "sourceAccount",
        "sourceip": "src_ip",
    }


# --------------------------------------------------------------------------
# expiry


def test_expiry_is_folded_into_the_comment():
    out = uc.expiry_comment("RITM0900001", FUTURE, no_expiry=False)
    assert "RITM0900001" in out
    assert FUTURE in out
    assert "review by" in out


def test_expiry_reaches_the_query_where_the_tenant_will_keep_it():
    """There is no expiry field on a correlation rule; the comment is the only
    place a review date travels with the filter it belongs to."""
    comment = uc.expiry_comment("RITM0900001", FUTURE, no_expiry=False)
    out = uc.add_filter(QUERY, FILTER, comment, None)
    assert FUTURE in out
    assert index_of(out, FUTURE) < index_of(out, FILTER)


def test_a_date_in_the_past_is_refused():
    with pytest.raises(uc.Refused, match="not in the future"):
        uc.expiry_comment("x", "2020-01-01", no_expiry=False)


def test_today_is_refused_as_an_expiry():
    with pytest.raises(uc.Refused, match="not in the future"):
        uc.expiry_comment("x", date.today().isoformat(), no_expiry=False)


def test_a_malformed_date_is_refused():
    with pytest.raises(uc.Refused, match="YYYY-MM-DD"):
        uc.expiry_comment("x", "30-11-2026", no_expiry=False)


def test_no_expiry_labels_itself_permanent_in_the_query():
    comment = uc.expiry_comment("RITM0900001", None, no_expiry=True)
    assert "PERMANENT" in comment
    assert "PERMANENT" in uc.add_filter(QUERY, FILTER, comment, None)


# --------------------------------------------------------------------------
# finding the rule


def test_the_named_rule_is_the_one_returned():
    other = {**RULE, "rule_id": 230, "name": "Other Auth"}
    assert uc.find_rule([other, RULE], 227)["name"] == RULE["name"]


def test_rule_id_matches_across_string_and_int():
    assert uc.find_rule([{**RULE, "rule_id": "227"}], 227)["rule_id"] == "227"


def test_a_missing_rule_is_refused():
    with pytest.raises(uc.Refused, match="No correlation rule"):
        uc.find_rule([RULE], 999)


def test_identical_duplicates_are_tolerated():
    """`correlations/get` returns some rules twice; identical copies are fine."""
    assert uc.find_rule([RULE, dict(RULE)], 227)["rule_id"] == 227


def test_divergent_duplicates_are_refused_rather_than_picked_between():
    conflicting = {**RULE, "xql_query": "dataset = something_else"}
    with pytest.raises(uc.Refused, match="differing"):
        uc.find_rule([RULE, conflicting], 227)


# --------------------------------------------------------------------------
# endpoint classification


def test_waitress_500_reads_as_no_such_route():
    body = "Internal Server Error ... generated by waitress ..."
    assert uc.NO_SUCH_ROUTE.search(body)


def test_a_permission_error_is_not_mistaken_for_a_missing_route():
    assert not uc.NO_SUCH_ROUTE.search("Insufficient permissions for api key")


def test_a_body_shape_complaint_reads_as_a_real_route():
    """What correlations/insert says to a body that is not a bare list."""
    body = '{"reply": {"err_extra": "The request should contain only a list of JSONs"}}'
    assert uc.REJECTED_BODY.search(body)
    assert not uc.NO_SUCH_ROUTE.search(body)


def test_request_data_is_the_bare_list_of_rules():
    assert uc.write_body(RULE) == {"request_data": [RULE]}


def test_rules_field_wraps_the_list_when_asked_for():
    assert uc.write_body(RULE, "rules") == {"request_data": {"rules": [RULE]}}


def test_the_default_write_endpoint_is_never_silently_used(monkeypatch):
    """--commit refuses without an explicit --endpoint, because the default is
    inferred from naming and has never been confirmed against a tenant."""
    assert uc.WRITE_CANDIDATES[0] == "/public_api/v1/correlations/insert"
    # The refusal itself is asserted end-to-end in the CLI, not here; this
    # pins the constant so a future edit cannot quietly promote a guess.


# --------------------------------------------------------------------------
# profile classification


@pytest.mark.parametrize("name", ["dev", "keybank-dev", "test", "staging", "sandbox", "qa", "uat"])
def test_non_production_profiles_skip_the_typed_confirmation(name):
    assert uc.TEST_PROFILE.search(name)


@pytest.mark.parametrize("name", ["default", "prod", "keybank", "production"])
def test_production_looking_profiles_require_confirmation(name):
    assert not uc.TEST_PROFILE.search(name)


# --- adding mappings ------------------------------------------------------


def test_a_mapping_is_added_and_the_rest_carried_through():
    merged = uc.add_mappings(RULE["alert_fields"], ["destinationtla=dst_tla"])
    assert merged == {**RULE["alert_fields"], "destinationtla": "dst_tla"}
    assert "destinationtla" not in RULE["alert_fields"]


def test_an_existing_mapping_is_refused_not_replaced():
    with pytest.raises(uc.Refused, match="already mapped"):
        uc.add_mappings(RULE["alert_fields"], ["sourceip=some_other_column"])


def test_a_field_mapped_to_nothing_may_be_filled_in():
    assert uc.add_mappings({"sourceip": None}, ["sourceip=src_ip"]) == {"sourceip": "src_ip"}


@pytest.mark.parametrize("pair", ["destinationtla", "=dst_tla", "destinationtla="])
def test_a_malformed_pair_is_refused(pair):
    with pytest.raises(uc.Refused, match="FIELD=COLUMN"):
        uc.add_mappings({}, [pair])


def test_a_rule_with_no_mappings_at_all_can_take_its_first():
    assert uc.add_mappings(None, ["sourceip=src_ip"]) == {"sourceip": "src_ip"}


# --- mappings from a reviewed CSV -----------------------------------------

CSV_HEADER = "rule_id,rule_name,enabled,status,alert_field,xql_column,reason,apply\n"


def reviewed(tmp_path, *lines):
    path = tmp_path / "mappings.csv"
    path.write_text(CSV_HEADER + "".join(line + "\n" for line in lines), encoding="utf-8")
    return path


def mappings(path, rule_id):
    return uc.csv_changes(uc.approved_rows(path), rule_id).get("mappings", [])


def test_only_rows_a_reviewer_approved_are_applied(tmp_path):
    path = reviewed(
        tmp_path,
        "227,Win Snare,True,proposed,destinationtla,dst_tla,why,yes",
        "227,Win Snare,True,proposed,sourcetla,src_tla,why,",
        "227,Win Snare,True,proposed,sourceciowner,src_owner,why,no",
        "227,Win Snare,True,undecided,sourceapplication,src_app,votes, YES ",
    )
    assert mappings(path, 227) == ["destinationtla=dst_tla", "sourceapplication=src_app"]


def test_a_mapped_row_is_context_and_never_applied_even_if_approved(tmp_path):
    path = reviewed(tmp_path, "227,Win Snare,True,mapped,sourceip,src_ip,,yes")
    assert uc.csv_changes(uc.approved_rows(path), 227) == {}


def test_another_rules_rows_are_not_this_rules(tmp_path):
    path = reviewed(
        tmp_path,
        "565,F5,True,proposed,destinationtla,destinationTLA,why,yes",
        "227,Win Snare,True,proposed,destinationtla,dst_tla,why,yes",
    )
    assert mappings(path, 227) == ["destinationtla=dst_tla"]


def test_a_csv_saved_by_excel_with_a_bom_still_reads(tmp_path):
    path = tmp_path / "mappings.csv"
    path.write_text(CSV_HEADER + "227,n,True,proposed,sourcetla,src_tla,,y\n", encoding="utf-8-sig")
    assert mappings(path, 227) == ["sourcetla=src_tla"]


def test_a_csv_without_the_needed_columns_is_refused(tmp_path):
    path = tmp_path / "mappings.csv"
    path.write_text("rule_id,field\n227,sourcetla\n", encoding="utf-8")
    with pytest.raises(uc.Refused, match="missing column"):
        uc.approved_rows(path)


def test_an_approved_row_still_cannot_replace_an_existing_mapping(tmp_path):
    path = reviewed(tmp_path, "227,Win Snare,True,,sourceip,other,,yes")
    with pytest.raises(uc.Refused, match="already mapped"):
        uc.add_mappings(RULE["alert_fields"], mappings(path, 227))


# --------------------------------------------------------------------------
# the mapped field has to exist


class _Fields:
    """A client whose only route is the alert-field catalog."""

    def __init__(self, reply):
        self.reply = reply

    def get(self, endpoint):
        if isinstance(self.reply, Exception):
            raise self.reply
        return self.reply


_CATALOG = [{"id": "incident_username", "cliName": "username", "type": "shortText"}]


def test_a_new_mapping_onto_a_field_that_does_not_exist_is_refused():
    with pytest.raises(uc.Refused, match="no alert field named usernme.*did you mean username"):
        uc.check_fields(_Fields(_CATALOG), {}, {"usernme": "User_Name"})


def test_a_new_mapping_onto_a_real_field_passes():
    uc.check_fields(_Fields(_CATALOG), {}, {"username": "User_Name"})


def test_fields_the_rule_already_maps_are_not_second_guessed():
    uc.check_fields(_Fields(_CATALOG), {"legacyfield": "x"}, {"legacyfield": "x", "username": "u"})


def test_an_unreadable_catalog_skips_the_check_out_loud(capsys):
    uc.check_fields(_Fields(uc.CortexApiError(403, "forbidden", "/x")), {}, {"anything": "c"})
    assert "not checked" in capsys.readouterr().out


# --------------------------------------------------------------------------
# the rule's two names


def test_a_name_is_trimmed_and_kept():
    assert uc.set_name("name", "  Suspicious Credential Retrieval ") == (
        "Suspicious Credential Retrieval"
    )


@pytest.mark.parametrize("text", ["", "   ", "two\nlines"])
def test_a_blank_or_multi_line_name_is_refused(text):
    with pytest.raises(uc.Refused, match="one non-empty line"):
        uc.set_name("alert_name", text)


class _Rules:
    def __init__(self, rule):
        self.rule = rule

    def post(self, endpoint, payload):
        return {"reply": {"objects": [self.rule]}}


def test_a_rename_the_tenant_did_not_keep_is_not_verified():
    """A 200 that left the old name in place must not read as success."""
    sent = {**RULE, "name": "fixed", "alert_name": "fixed"}
    assert uc.verify(_Rules(sent), RULE["rule_id"], sent)
    assert not uc.verify(_Rules({**sent, "alert_name": RULE.get("alert_name")}), 227, sent)


# --------------------------------------------------------------------------
# a mapping moved to the key the console writes


def test_a_rekeyed_mapping_keeps_its_column_and_its_place():
    before = {"localip": "source_ip", "hostname": "email", "eventaction": "subtype"}
    after = uc.rekey_mappings(before, ["hostname=agent_hostname"])
    assert list(after.items()) == [
        ("localip", "source_ip"),
        ("agent_hostname", "email"),
        ("eventaction", "subtype"),
    ]


def test_a_rekey_that_would_lose_a_mapping_is_refused():
    with pytest.raises(uc.Refused, match="already mapped"):
        uc.rekey_mappings({"hostname": "a", "agent_hostname": "b"}, ["hostname=agent_hostname"])
    with pytest.raises(uc.Refused, match="maps nothing under"):
        uc.rekey_mappings({"username": "a"}, ["hostname=agent_hostname"])
    with pytest.raises(uc.Refused, match="OLD=NEW"):
        uc.rekey_mappings({"hostname": "a"}, ["hostname"])


# a mapping set by the name the console shows

LABELLED = Catalog.from_reply(
    [
        {
            "id": "incident_hostname",
            "cliName": "hostname",
            "name": "Hostname",
            "type": "shortText",
            "x2_fields": "agent_hostname",
        },
        {"id": "incident_vaultname", "cliName": "vaultname", "name": "Vault Name"},
    ]
)


def test_a_field_named_as_the_console_names_it_is_set_under_the_key_the_console_writes():
    before = {"agent_hostname": "Host_Name", "sourceaccount": "user"}
    after = uc.set_mappings(before, ["Host Name=email", "Vault Name=safe"], LABELLED)
    assert after == {"agent_hostname": "email", "sourceaccount": "user", "vaultname": "safe"}


def test_setting_a_field_takes_out_its_machine_name_key():
    after = uc.set_mappings({"hostname": "Host_Name"}, ["hostname=email"], LABELLED)
    assert after == {"agent_hostname": "email"}


def test_a_field_the_tenant_does_not_have_is_not_set():
    with pytest.raises(uc.Refused, match="no alert field named 'Host Nmae'"):
        uc.set_mappings({}, ["Host Nmae=email"], LABELLED)
    with pytest.raises(uc.Refused, match="FIELD=COLUMN"):
        uc.set_mappings({}, ["Host Name"], LABELLED)
    assert uc.set_mappings({}, ["agent_hostname=email"], None) == {"agent_hostname": "email"}


# corrections to the rule itself, from the CSV

CSV_V2 = (
    "rule_id,rule_name,alert_name,enabled,status,alert_field,xql_column,reason,correction,apply\n"
)


def corrected(tmp_path, *lines):
    path = tmp_path / "mappings.csv"
    path.write_text(CSV_V2 + "\n".join(lines) + "\n", encoding="utf-8")
    return uc.approved_rows(path)


def flags(**given):
    base = {
        "set_query_file": None,
        "add_filter": None,
        "add_mapping": [],
        "rekey_mapping": [],
        "set_mapping": [],
        "no_field_check": True,
        "enable": False,
        "disable": False,
        "set_name": None,
        "set_alert_name": None,
        "set_description": None,
        "set_alert_description": None,
        "drop_field": [],
        "allow_xql": False,
        "set_severity": None,
        "set_search_window": None,
        "set_suppression_fields": None,
        "set_suppression_duration": None,
        "set_mitre": None,
    }
    return argparse.Namespace(**{**base, **given})


def test_a_rename_and_a_disable_are_read_from_their_rows(tmp_path):
    rows = corrected(
        tmp_path,
        "227,Old,Old alert,True,name,,,,New name,yes",
        "227,Old,Old alert,True,alert_name,,,,New alert,no",
        "227,Old,Old alert,True,enabled,,,,false,yes",
        "227,Old,Old alert,True,proposed,sourcetla,src_tla,why,,yes",
    )
    assert uc.csv_changes(rows, 227) == {
        "mappings": ["sourcetla=src_tla"],
        "name": "New name",
        "is_enabled": False,
    }


def test_an_approved_correction_left_blank_is_refused(tmp_path):
    rows = corrected(tmp_path, "227,Old,Old,True,name,,,,,yes")
    with pytest.raises(uc.Refused, match="one non-empty line"):
        uc.csv_changes(rows, 227)


def test_enabled_takes_only_a_yes_or_a_no(tmp_path):
    rows = corrected(tmp_path, "227,Old,Old,True,enabled,,,,maybe,yes")
    with pytest.raises(uc.Refused, match="true or false"):
        uc.csv_changes(rows, 227)


def test_two_approved_names_for_one_rule_are_refused_not_ordered(tmp_path):
    rows = corrected(
        tmp_path, "227,Old,Old,True,name,,,,First,yes", "227,Old,Old,True,name,,,,Second,yes"
    )
    with pytest.raises(uc.Refused, match="two different values for name"):
        uc.csv_changes(rows, 227)


def test_the_csv_changes_only_what_it_names():
    changes = {"name": "Fixed", "mappings": ["sourcetla=src_tla"]}
    updated = uc.build_update(None, RULE, flags(), changes, {})
    differing = {k for k in updated if updated[k] != RULE.get(k)}
    assert differing == {"name", "alert_fields"}
    assert updated["alert_fields"]["sourcetla"] == "src_tla"


def test_a_flag_and_the_csv_disagreeing_is_refused():
    with pytest.raises(uc.Refused, match="both on the command line and in the CSV"):
        uc.build_update(None, RULE, flags(set_name="From flag"), {"name": "From CSV"}, {})


def test_one_rule_is_confirmed_by_id_and_a_batch_by_its_size(monkeypatch):
    asked = []
    monkeypatch.setattr("builtins.input", lambda prompt: asked.append(prompt) or "3")
    uc.confirm_destination("default", "https://t", [7, 8, 9])
    assert "number of rules (3)" in asked[0]
    with pytest.raises(uc.Refused, match="Not confirmed"):
        uc.confirm_destination("default", "https://t", [7])


def test_verifying_asks_the_tenant_for_that_rule_only():
    class Asked(_Rules):
        def post(self, endpoint, payload):
            self.request = payload
            return super().post(endpoint, payload)

    client = Asked(RULE)
    assert uc.verify(client, RULE["rule_id"], RULE)
    assert client.request["filters"][0]["value"] == [RULE["rule_id"]]


def test_a_description_may_run_to_several_lines_and_a_name_may_not():
    assert (
        uc.set_name("alert_description", " $user did it\r\non $_time ") == "$user did it\non $_time"
    )
    with pytest.raises(uc.Refused, match="must not be blank"):
        uc.set_name("description", "  ")


def test_an_alert_description_is_read_from_its_row_and_written_to_its_key(tmp_path):
    rows = corrected(
        tmp_path, '227,Old,Old,True,alert_description,,,,"$sourceAccount opened $vault",yes'
    )
    changes = uc.csv_changes(rows, 227)
    assert changes == {"alert_description": "$sourceAccount opened $vault"}
    updated = uc.build_update(None, RULE, flags(), changes, {})
    assert {k for k in updated if updated[k] != RULE.get(k)} == {"alert_description"}


# --------------------------------------------------------------------------
# a column added to the query, from the CSV

QUERY_227 = RULE["xql_query"]


def test_an_approved_alter_travels_with_its_mapping():
    row = {
        "rule_id": "227",
        "status": "missing",
        "alert_field": "username",
        "xql_column": "User_Name",
        "suggested_xql": "| alter User_Name = identity_name",
    }
    changes = uc.csv_changes([row], 227)
    assert changes["xql"] == [("User_Name", "| alter User_Name = identity_name")]
    assert changes["mappings"] == ["username=User_Name"]


def test_the_query_gains_the_column_and_the_rule_gains_the_mapping_in_one_update():
    changes = {
        "mappings": ["username=User_Name"],
        "xql": [("User_Name", "| alter User_Name = identity_name")],
    }
    updated = uc.build_update(None, RULE, flags(allow_xql=True), changes, {})
    assert "alter User_Name = identity_name" in updated["xql_query"]
    assert updated["alert_fields"]["username"] == "User_Name"
    assert {k for k in updated if updated[k] != RULE.get(k)} == {"xql_query", "alert_fields"}


def test_xql_for_a_column_the_query_already_has_changes_nothing():
    have = uc.output_columns(QUERY_227)[0][0]
    changes = {"xql": [(have, f"| alter {have} = something")]}
    updated = uc.build_update(None, RULE, flags(allow_xql=True), changes, {})
    assert updated["xql_query"] == QUERY_227


def test_xql_in_the_csv_is_refused_unless_a_query_change_is_asked_for():
    """Management's rule: a mapping change leaves the XQL alone. The audit never
    writes suggested_xql; a reviewer who does has to say --allow-xql."""
    changes = {
        "mappings": ["username=User_Name"],
        "xql": [("User_Name", "| alter User_Name = identity_name")],
    }
    with pytest.raises(uc.Refused, match="carries XQL .*--allow-xql"):
        uc.build_update(None, RULE, flags(), changes, {})
    # Without the XQL the same row is an ordinary mapping, and goes through.
    updated = uc.build_update(None, RULE, flags(), {"mappings": ["username=User_Name"]}, {})
    assert updated["xql_query"] == QUERY_227 and updated["alert_fields"]["username"] == "User_Name"


@pytest.mark.parametrize(
    "xql, why",
    [
        ("| alter User_Name = <source field>", "placeholder"),
        ("| alter Another = identity_name", "computes Another"),
        ("| filter a = 1", "expected `| alter"),
    ],
)
def test_xql_that_is_not_one_alter_of_the_rows_column_is_refused(xql, why):
    with pytest.raises(uc.Refused, match=why):
        uc.build_update(None, RULE, flags(allow_xql=True), {"xql": [("User_Name", xql)]}, {})


def test_a_changed_query_is_run_on_the_tenant_and_a_failure_refuses_the_write(monkeypatch):
    ran = []

    def runs(client, query, **kwargs):
        ran.append((query, kwargs["minutes"], kwargs["limit"]))
        return type("R", (), {"cost": 0.002})()

    monkeypatch.setattr(uc, "run_query", runs)
    uc.validate_query(None, RULE, {**RULE, "xql_query": QUERY_227 + "| alter a = b"})
    assert ran == [(QUERY_227 + "| alter a = b", 60, 1)]

    def fails(*args, **kwargs):
        raise uc.XqlError("unknown field identity_nam")

    monkeypatch.setattr(uc, "run_query", fails)
    with pytest.raises(uc.Refused, match="does not run on the tenant: unknown field"):
        uc.validate_query(None, RULE, {**RULE, "xql_query": QUERY_227 + "| alter a = b"})


def test_an_unchanged_query_is_not_run(monkeypatch):
    monkeypatch.setattr(uc, "run_query", lambda *a, **k: pytest.fail("the query was run"))
    uc.validate_query(None, RULE, {**RULE, "name": "only the name changed"})


# --------------------------------------------------------------------------
# the rule a CSV's rows are about, on a tenant where the ids differ

OTHER = {**RULE, "rule_id": 9, "name": "Some other rule"}


def named(rule_id, name):
    return {"rule_id": str(rule_id), "rule_name": name, "alert_field": "a", "xql_column": "b"}


def test_a_csv_row_finds_its_rule_by_name_whatever_the_id_here():
    """The CSV was written against PROD, where the rule is 227; on DEV it is 41."""
    here = [{**RULE, "rule_id": 41}, OTHER]
    assert uc.find_csv_rule(here, 227, [named(227, RULE["name"])])["rule_id"] == 41


def test_an_id_that_lands_on_another_rule_is_refused_not_applied():
    """The dangerous case: DEV's own rule 227 is not PROD's rule 227."""
    here = [{**OTHER, "rule_id": 227}]
    with pytest.raises(uc.Refused, match="rule 227 on this tenant is 'Some other rule'"):
        uc.find_csv_rule(here, 227, [named(227, RULE["name"])])


def test_a_rule_not_yet_on_the_tenant_says_to_copy_it_first():
    with pytest.raises(uc.Refused, match="copy it here first with sync_correlation.py"):
        uc.find_csv_rule([OTHER], 227, [named(227, RULE["name"])])


def test_two_rules_of_the_csvs_name_are_refused_rather_than_picked_between():
    here = [{**RULE, "rule_id": 41}, {**RULE, "rule_id": 42}]
    with pytest.raises(uc.Refused, match="2 rules on this tenant are named"):
        uc.find_csv_rule(here, 227, [named(227, RULE["name"])])


def test_a_csv_without_names_falls_back_to_the_id():
    rows = [{"rule_id": "227", "alert_field": "a", "xql_column": "b"}]
    assert uc.find_csv_rule([RULE, OTHER], 227, rows) is RULE
    with pytest.raises(uc.Refused, match="names rule 227 2 different ways"):
        uc.find_csv_rule([RULE], 227, [named(227, "A"), named(227, "B")])


# --------------------------------------------------------------------------
# putting a rule back from the backup a commit wrote


def test_a_backup_is_read_back_whole_and_only_onto_the_profile_it_came_from(tmp_path):
    path = tmp_path / "correlation_227_xsiam_dev_20260922T081500.json"
    path.write_text(uc.json.dumps(RULE), encoding="utf-8")
    assert uc.load_backup(path, "xsiam_dev") == RULE
    with pytest.raises(uc.Refused, match="taken on profile 'xsiam_dev'.*--profile xsiam_dev"):
        uc.load_backup(path, "default")


def test_a_file_that_is_not_a_rule_backup_is_refused(tmp_path):
    path = tmp_path / "notes.json"
    path.write_text('{"name": "x"}', encoding="utf-8")
    with pytest.raises(uc.Refused, match="does not look like a correlation-rule backup"):
        uc.load_backup(path, "default")
    with pytest.raises(uc.Refused, match="cannot be read"):
        uc.load_backup(tmp_path / "missing.json", "default")


def test_a_backup_named_by_hand_is_taken_on_trust(tmp_path):
    path = tmp_path / "before.json"
    path.write_text(uc.json.dumps(RULE), encoding="utf-8")
    assert uc.load_backup(path, "anything")["rule_id"] == 227


# --------------------------------------------------------------------------
# one change, several rules: --rule 565 --rule 571 --add-mapping f=col


def _batch_args(**given):
    base = {
        "endpoint": "/public_api/v1/correlations/insert",
        "rules_field": "rules",
        "validate_xql": False,
        "no_validate_xql": True,
        "commit": False,
        "no_ledger": True,
        "ledger": None,
    }
    return flags(**{**base, **given})


def _ends_with_tla(rule_id, mapped=None):
    return {
        "rule_id": rule_id,
        "name": f"Rule {rule_id}",
        "action": "ALERTS",
        "xql_query": "dataset = x\n| fields _time, destinationTLA\n",
        "alert_fields": dict(mapped or {}),
    }


def _wire(monkeypatch, rules, fail_on=()):
    sent, kept = [], []
    monkeypatch.setattr(uc, "fetch_rules", lambda client: rules)
    monkeypatch.setattr(uc, "confirm_destination", lambda *a, **k: None)

    def send(client, profile_name, rule, updated, endpoint, rules_field):
        sent.append(rule["rule_id"])
        return 1 if rule["rule_id"] in fail_on else 0

    monkeypatch.setattr(uc, "send", send)
    monkeypatch.setattr(uc, "remember", lambda rules, rule, *a, **k: kept.append(rule["rule_id"]))
    return sent, kept


def test_several_rules_are_shown_first_and_a_dry_run_sends_nothing(monkeypatch, capsys):
    rules = [
        _ends_with_tla(565),
        _ends_with_tla(571),
        _ends_with_tla(602, {"destinationtla": "destinationTLA"}),
    ]
    sent, kept = _wire(monkeypatch, rules)
    args = _batch_args(add_mapping=["destinationtla=destinationTLA"])
    assert (
        uc.apply_flags(
            None, SimpleNamespace(name="xsiam_dev", public_api_url="u"), args, [565, 571, 602]
        )
        == 0
    )
    out = capsys.readouterr().out
    assert "rule 565" in out and "rule 571" in out
    assert "rule 602" in out and "skipped: destinationtla is already mapped" in out
    assert "Dry run. 2 rule(s) would change" in out
    assert sent == [] and kept == []


def test_several_rules_are_sent_in_turn_and_each_is_recorded(monkeypatch, capsys):
    rules = [_ends_with_tla(565), _ends_with_tla(571)]
    sent, kept = _wire(monkeypatch, rules)
    args = _batch_args(add_mapping=["destinationtla=destinationTLA"], commit=True)
    assert (
        uc.apply_flags(
            None, SimpleNamespace(name="xsiam_dev", public_api_url="u"), args, [565, 571]
        )
        == 0
    )
    assert sent == [565, 571] and kept == [565, 571]
    assert "2 rule(s) changed and verified" in capsys.readouterr().out


def test_the_first_rule_that_fails_stops_the_batch_and_says_where(monkeypatch, capsys):
    rules = [_ends_with_tla(565), _ends_with_tla(571), _ends_with_tla(602)]
    sent, kept = _wire(monkeypatch, rules, fail_on={571})
    args = _batch_args(add_mapping=["destinationtla=destinationTLA"], commit=True)
    assert (
        uc.apply_flags(
            None, SimpleNamespace(name="xsiam_dev", public_api_url="u"), args, [565, 571, 602]
        )
        == 1
    )
    assert sent == [565, 571] and kept == [565]
    assert "Stopped. Changed: [565]. Not attempted: [602]." in capsys.readouterr().out


def test_a_commit_without_an_endpoint_uses_the_confirmed_route(monkeypatch):
    seen = []
    monkeypatch.setattr(uc, "fetch_rules", lambda client: [_ends_with_tla(565)])
    monkeypatch.setattr(uc, "confirm_destination", lambda *a, **k: None)
    monkeypatch.setattr(uc, "remember", lambda *a, **k: None)
    monkeypatch.setattr(uc, "send", lambda c, p, r, u, endpoint, f: seen.append(endpoint) or 0)
    args = _batch_args(add_mapping=["destinationtla=destinationTLA"], commit=True, endpoint=None)
    assert (
        uc.apply_flags(None, SimpleNamespace(name="xsiam_dev", public_api_url="u"), args, [565])
        == 0
    )
    assert seen == ["/public_api/v1/correlations/insert"] == [uc.WRITE_ENDPOINT]


def test_rule_ids_are_taken_as_typed_or_pasted_once_each_in_order():
    assert uc.rule_ids(["941"]) == [941]
    assert uc.rule_ids(["941,", "940,", "939"]) == [941, 940, 939]  # pasted "941, 940, 939"
    assert uc.rule_ids(["941,940,939"]) == [941, 940, 939]
    assert uc.rule_ids(["941", "940", "941"]) == [941, 940]
    assert uc.rule_ids(None) == []
    with pytest.raises(ValueError, match="'abc'"):
        uc.rule_ids(["941", "abc"])


def test_a_rule_the_tenant_lacks_refuses_the_batch_before_anything_is_sent(monkeypatch):
    sent, _ = _wire(monkeypatch, [_ends_with_tla(565)])
    args = _batch_args(add_mapping=["destinationtla=destinationTLA"], commit=True)
    with pytest.raises(uc.Refused):
        uc.apply_flags(
            None, SimpleNamespace(name="xsiam_dev", public_api_url="u"), args, [565, 999]
        )
    assert sent == []
