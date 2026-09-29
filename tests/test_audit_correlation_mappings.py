"""Offline tests for the alert-field mapping audit.

What this script ends in is a command that writes to detection content, so the
direction of its mistakes matters more than their number. Proposing too little
costs a second pass. Proposing a column the query dropped three stages ago
writes a mapping that resolves to nothing, on a rule that keeps firing and
reports no error — the very condition the audit exists to find.

So the tests are mostly about restraint: what is *not* proposed, and that a
mapping somebody already chose is never touched.
"""

from __future__ import annotations

import json
import shutil

import audit_correlation_mappings as acm
import pytest

from xsoar_dev.alert_fields import Catalog

# Rule 565's shape: enrichment columns computed from a join, the join's helper
# columns dropped afterwards, and no aggregation.
ENRICHED = """datamodel dataset = f5_ltm_raw
// | alter commentedOut = "never a column"
| join type = left (dataset = hw | fields name, tla, environment) as lu lu.name = host
| alter destinationHostname = name
| alter destinationTLA = tla, destinationENV = environment
| alter link = "https://example.com//path"
| fields - name, tla, environment
"""


def rule(rule_id, alert_fields, query=ENRICHED, **extra):
    return {
        "rule_id": rule_id,
        "name": f"rule {rule_id}",
        "action": "ALERTS",
        "is_enabled": True,
        "mapping_strategy": "CUSTOM",
        "xql_query": query,
        "alert_fields": alert_fields,
        **extra,
    }


def precedent(column, field, n, start=1000):
    """n rules that map ``column`` onto ``field``: the tenant's convention."""
    return [rule(start + i, {field: column}, query="dataset = x") for i in range(n)]


def audited(rules, rule_id, **kwargs):
    results, _, _ = acm.audit(rules, **kwargs)
    return next(r for r in results if r["rule_id"] == rule_id)


# --- reading XQL ----------------------------------------------------------


def test_alter_columns_are_found_including_several_in_one_stage():
    columns, replaced, _ = acm.output_columns(ENRICHED)
    assert {"destinationHostname", "destinationTLA", "destinationENV"} <= set(columns)
    assert not replaced


def test_a_commented_out_alter_is_not_a_column():
    columns, _, _ = acm.output_columns(ENRICHED)
    assert "commentedOut" not in columns


def test_a_url_in_a_string_does_not_start_a_comment():
    columns, _, _ = acm.output_columns(ENRICHED)
    assert "link" in columns


def test_columns_removed_with_fields_minus_are_gone():
    query = '| alter src_tla = tla, keep = "x"\n| fields - src_tla'
    columns, _, dropped = acm.output_columns(query)
    assert columns == ["keep"]
    assert "srctla" in dropped


def test_comp_replaces_everything_with_its_outputs():
    query = (
        "dataset = x | alter perEvent = a, sourceAccount = b\n"
        "| comp count(_id) as amount, values(h) as hosts by sourceAccount, _time span = 1m"
    )
    columns, replaced, _ = acm.output_columns(query)
    assert columns == ["amount", "hosts", "sourceAccount", "_time"]
    assert replaced


def test_a_pipe_inside_a_join_subquery_does_not_end_the_stage():
    query = "dataset = x | join (dataset = y | alter inner = 1) as j j.a = a | alter outer = 2"
    columns, _, _ = acm.output_columns(query)
    assert columns == ["outer"]


# --- the convention -------------------------------------------------------


def test_a_decisive_precedent_is_proposed():
    rules = [*precedent("destination_env", "destinationenvironment", 6), rule(1, {})]
    column, why = audited(rules, 1)["proposals"]["destinationenvironment"]
    assert column == "destinationENV"
    assert why == "6 of 6 rules map it this way"


def test_columns_are_compared_without_case_or_punctuation():
    rules = [*precedent("dst_TLA", "destinationtla", 6), rule(1, {}, query="| alter dsttla = 1")]
    assert audited(rules, 1)["proposals"]["destinationtla"][0] == "dsttla"


def test_a_column_named_like_a_field_needs_no_vote():
    # One rule anywhere using the field is enough for the field to exist.
    rules = [*precedent("whatever", "destinationtla", 1), rule(1, {})]
    assert audited(rules, 1)["proposals"]["destinationtla"][0] == "destinationTLA"


def test_a_split_vote_is_reported_not_guessed():
    rules = [
        *precedent("hostcol", "destinationhostname", 6, start=1000),
        *precedent("hostcol", "sourcehostname", 4, start=2000),
        rule(1, {}, query="| alter hostcol = 1"),
    ]
    result = audited(rules, 1)
    assert result["proposals"] == {}
    assert "hostcol" in result["needs_decision"]


def test_too_few_votes_is_silence_not_a_proposal():
    rules = [*precedent("rare", "sourceip", 2), rule(1, {}, query="| alter rare = 1")]
    result = audited(rules, 1)
    assert result["proposals"] == {} and result["needs_decision"] == {}


def test_the_convention_file_settles_a_split_vote_and_can_ban_a_column():
    rules = [
        *precedent("hostcol", "destinationhostname", 6, start=1000),
        *precedent("hostcol", "sourcehostname", 4, start=2000),
        *precedent("amount", "eventcount", 9, start=3000),
        rule(1, {}, query="| alter hostcol = 1, amount = 2"),
    ]
    result = audited(rules, 1, overrides={"hostcol": "sourcehostname", "amount": None})
    assert result["proposals"] == {"sourcehostname": ("hostcol", "convention file")}
    assert result["needs_decision"] == {}


# --- restraint ------------------------------------------------------------


def test_an_existing_mapping_is_never_proposed_over():
    rules = [
        *precedent("destinationTLA", "destinationtla", 6),
        rule(1, {"destinationtla": "some_other_column"}),
    ]
    assert "destinationtla" not in audited(rules, 1)["proposals"]


def test_a_column_already_feeding_a_field_is_left_alone():
    rules = [
        *precedent("destinationHostname", "destinationhostname", 6),
        rule(1, {"agent_hostname": "destinationHostname"}),
    ]
    assert "destinationhostname" not in audited(rules, 1)["proposals"]


def test_a_dropped_helper_column_is_not_proposed():
    # `name` is mapped to originalalertname all over the tenant; here it is a
    # join helper removed by `fields -`, and mapping it would resolve to nothing.
    rules = [*precedent("name", "originalalertname", 9), rule(1, {})]
    assert "originalalertname" not in audited(rules, 1)["proposals"]


def test_dataset_action_rules_are_out_of_scope():
    rules = [rule(1, {}, action="DATASET")]
    results, _, _ = acm.audit(rules)
    assert results == []


def test_duplicate_rows_from_get_are_audited_once():
    results, _, _ = acm.audit([rule(1, {}), rule(1, {})])
    assert len(results) == 1


def test_native_columns_are_not_proposed_on_auto_rules():
    query = 'dataset = xdr_data | filter actor_process_image_name = "mmc.exe"'
    rules = [
        *precedent("actor_process_image_name", "actor_process_image_name", 1),
        rule(1, {}, query=query, mapping_strategy="AUTO"),
        rule(2, {}, query=query, mapping_strategy="CUSTOM"),
    ]
    assert audited(rules, 1)["proposals"] == {}
    assert "actor_process_image_name" in audited(rules, 2)["proposals"]


def test_native_columns_are_not_proposed_once_a_comp_has_replaced_them():
    query = "dataset = xdr_data | filter agent_hostname != null | comp count() as n by agent_id"
    rules = [*precedent("agent_hostname", "agent_hostname", 1), rule(1, {}, query=query)]
    assert "agent_hostname" not in audited(rules, 1)["proposals"]


def test_a_field_mapped_to_nothing_is_reported_and_is_not_a_vote():
    rules = [rule(1, {"sourceip": None, "sourceaccount": "user"})]
    result = audited(rules, 1)
    assert result["null_sources"] == ["sourceip"]
    votes, _ = acm.tally(rules)
    assert "sourceip" not in {f for c in votes.values() for f in c}


# --- the hand-off ---------------------------------------------------------


def test_the_printed_command_adds_and_names_the_profile():
    result = {"rule_id": 565, "proposals": {"destinationtla": ("destinationTLA", "why")}}
    command = acm.apply_command(result, "dev")
    assert "--profile dev --rule 565" in command
    assert "--add-mapping destinationtla=destinationTLA" in command
    assert "--commit" not in command


# --- the CSV --------------------------------------------------------------
#
# The file comes back edited by hand, against rules that may have changed since
# it was written. Nothing in it is trusted because the audit once wrote it.


def exported(rules, **kwargs):
    results, _, _ = acm.audit(rules, **kwargs)
    return acm.csv_rows(results, rules)


def approved(rule_id, field, column, status="proposed"):
    return {"rule_id": str(rule_id), "alert_field": field, "xql_column": column, "status": status}


def test_the_export_carries_every_kind_of_row_and_approves_none():
    rules = [
        *precedent("destinationTLA", "destinationtla", 6),
        *precedent("destinationENV", "destinationenvironment", 6, start=2000),
        *precedent("destinationENV", "sourceenvironment", 4, start=3000),
        rule(1, {"sourceaccount": "user", "sourceip": None}),
    ]
    rows = [r for r in exported(rules) if r["rule_id"] == 1]
    assert {(r["status"], r["alert_field"], r["xql_column"]) for r in rows} >= {
        ("mapped", "sourceaccount", "user"),
        ("broken", "sourceip", ""),
        ("proposed", "destinationtla", "destinationTLA"),
        ("undecided", "", "destinationENV"),
    }
    assert {r["apply"] for r in rows} == {""}
    assert set(rows[0]) == set(acm.CSV_COLUMNS)


def test_the_csv_is_refused_inside_the_repository(tmp_path):
    import pytest

    with pytest.raises(SystemExit, match="inside the repository"):
        acm.safe_csv_path(acm.Path(acm.__file__).parent.parent / "docs" / "mappings.csv")
    assert acm.safe_csv_path(tmp_path / "out" / "mappings.csv").parent.is_dir()


def test_a_sound_approval_passes():
    errors, warnings = acm.check_rows(
        [approved(1, "destinationtla", "destinationTLA")],
        [*precedent("x", "destinationtla", 1), rule(1, {})],
    )
    assert errors == [] and warnings == []


def test_a_field_mapped_since_the_export_is_an_error():
    errors, _ = acm.check_rows(
        [approved(1, "destinationtla", "destinationTLA")], [rule(1, {"destinationtla": "dst_tla"})]
    )
    assert "already mapped to 'dst_tla'" in errors[0]


def test_a_column_the_query_does_not_end_with_is_an_error():
    rules = [rule(1, {})]
    for column in ("name", "noSuchColumn", "commentedOut"):
        errors, _ = acm.check_rows([approved(1, "sourceip", column)], rules)
        assert "does not end with a column named" in errors[0], column


def test_a_native_column_the_query_reads_is_accepted_until_a_comp_replaces_it():
    reads = 'dataset = xdr_data | filter agent_hostname != "x"'
    row = [approved(1, "agent_hostname", "agent_hostname")]
    assert acm.check_rows(row, [rule(1, {}, query=reads)])[0] == []
    assert acm.check_rows(row, [rule(1, {}, query=reads + " | comp count() as n")])[0]


def test_an_unknown_rule_a_blank_and_a_duplicate_are_errors():
    errors, _ = acm.check_rows(
        [
            approved(404, "sourceip", "x"),
            approved(1, "", "destinationTLA"),
            approved(1, "destinationtla", "destinationTLA"),
            approved(1, "destinationtla", "destinationENV"),
        ],
        [rule(1, {})],
    )
    assert len(errors) == 3
    assert "no alert-generating rule" in errors[0]
    assert "blank" in errors[1]
    assert "approved twice" in errors[2]


def test_without_a_catalog_a_field_no_rule_uses_is_a_warning_not_an_error():
    errors, warnings = acm.check_rows(
        [approved(1, "brandnewfield", "destinationTLA")], [rule(1, {})]
    )
    assert errors == []
    assert "check the alert field exists" in warnings[0]


# --- with the alert-field catalog -----------------------------------------

CATALOG = Catalog.from_reply(
    [
        {"id": f"incident_{cli}", "cliName": cli, "type": "shortText", "associatedToAll": True}
        for cli in ("destinationtla", "destinationenvironment", "sourceenvironment", "username")
    ]
)

NAMED = ENRICHED + '| alter User_Name = "x", Base_user_name = "y"\n'


def test_a_column_named_after_an_unused_field_is_proposed_from_the_catalog():
    """No rule maps username, so no vote could ever propose it."""
    assert "username" not in audited([rule(1, {}, query=NAMED)], 1)["proposals"]
    column, why = audited([rule(1, {}, query=NAMED)], 1, catalog=CATALOG)["proposals"]["username"]
    assert column == "User_Name"
    assert "no rule maps it yet" in why


def test_a_near_miss_is_a_candidate_and_never_a_proposal():
    result = audited([rule(1, {}, query=NAMED)], 1, catalog=CATALOG)
    assert result["candidates"] == {"Base_user_name": ["username"]}
    assert "Base_user_name" not in {column for column, _ in result["proposals"].values()}


def test_a_column_the_tenant_disagrees_on_stays_a_decision_despite_the_catalog():
    rules = [
        *precedent("username", "sourceaccount", 3),
        *precedent("username", "destinationaccount", 3, start=2000),
        rule(1, {}, query='dataset = x | alter username = "u"'),
    ]
    result = audited(rules, 1, catalog=CATALOG)
    assert "username" in result["needs_decision"]
    assert "username" not in result["proposals"]


def test_an_existing_mapping_to_a_field_that_does_not_exist_is_reported_broken():
    rules = [rule(1, {"methodname": "destinationTLA", "agent_hostname": "destinationENV"})]
    assert audited(rules, 1, catalog=CATALOG)["unknown_fields"] == ["methodname"]
    rows = acm.csv_rows(acm.audit(rules, catalog=CATALOG)[0], rules)
    assert ("broken", "methodname", "no such alert field on the tenant") in {
        (r["status"], r["alert_field"], r["reason"]) for r in rows
    }


def test_with_a_catalog_an_unused_field_that_exists_is_clean():
    errors, warnings = acm.check_rows(
        [approved(1, "username", "destinationTLA")], [rule(1, {})], CATALOG
    )
    assert (errors, warnings) == ([], [])


def test_with_a_catalog_a_field_that_does_not_exist_is_an_error():
    errors, _ = acm.check_rows([approved(1, "usernme", "destinationTLA")], [rule(1, {})], CATALOG)
    assert "no alert field named usernme" in errors[0]
    assert "did you mean username?" in errors[0]


# --- corrections to the rule itself ---------------------------------------


def corrected(rule_id, status, correction, rule_name=""):
    return {
        **approved(rule_id, "", "", status=status),
        "rule_name": rule_name,
        "correction": correction,
    }


def test_every_rule_is_exported_with_rows_about_itself_and_what_they_hold_today():
    rules = [rule(1, {"sourceip": "ip"}, alert_name="alert one", alert_description="saw $x")]
    rows = exported(rules)
    assert [r["status"] for r in rows[:5]] == list(acm.RULE_STATUSES)
    assert {r["status"]: r["current"] for r in rows[:5]} == {
        "name": "rule 1",
        "alert_name": "alert one",
        "description": "",
        "alert_description": "saw $x",
        "enabled": "True",
    }
    assert {r["current"] for r in rows[5:]} == {""}
    assert {(r["correction"], r["apply"]) for r in rows} == {("", "")}


def test_the_alert_description_row_says_which_columns_it_may_use():
    reason = next(r for r in exported([rule(1, {})]) if r["status"] == "alert_description")[
        "reason"
    ]
    assert "$destinationTLA" in reason and "$_time" in reason
    assert "$name" not in reason  # dropped with fields -


def test_a_well_formed_rename_passes_and_renaming_alerts_is_called_out():
    rules = [rule(1, {}, alert_name="old alert")]
    errors, warnings = acm.check_rows(
        [corrected(1, "name", "new name"), corrected(1, "alert_name", "new alert")], rules
    )
    assert errors == []
    assert len(warnings) == 1 and "stops matching" in warnings[0]


def test_a_blank_correction_and_a_bad_enabled_are_errors():
    errors, _ = acm.check_rows(
        [corrected(1, "name", ""), corrected(1, "enabled", "perhaps")], [rule(1, {})]
    )
    assert "one non-empty line" in errors[0]
    assert "true or false" in errors[1]


def test_two_different_approved_names_are_an_error():
    errors, _ = acm.check_rows(
        [corrected(1, "name", "first"), corrected(1, "name", "second")], [rule(1, {})]
    )
    assert any("two different values for name" in e for e in errors)


def test_a_correction_the_tenant_already_has_is_only_a_warning():
    errors, warnings = acm.check_rows([corrected(1, "enabled", "true")], [rule(1, {})])
    assert errors == []
    assert "nothing to change" in warnings[0]


def test_a_rule_renamed_since_the_export_is_pointed_out():
    _, warnings = acm.check_rows(
        [corrected(1, "name", "new", rule_name="what it was called")], [rule(1, {})]
    )
    assert "when this was exported" in warnings[0]


def test_a_correction_for_a_rule_that_is_gone_is_an_error():
    errors, _ = acm.check_rows([corrected(9, "name", "new")], [rule(1, {})])
    assert "rule 9: name — no alert-generating rule" in errors[0]


# --- mandatory fields -----------------------------------------------------

MUST = ("destinationtla", "sourcetla", "agent_hostname")


def test_a_mandatory_field_the_rule_lacks_is_flagged_and_a_mapped_one_is_not():
    result = audited([rule(1, {"sourcetla": "x"})], 1, mandatory=MUST)
    assert result["missing_mandatory"] == ["destinationtla", "agent_hostname"]


def test_a_mandatory_field_mapped_to_nothing_still_counts_as_missing():
    result = audited([rule(1, {"sourcetla": None})], 1, mandatory=("sourcetla",))
    assert result["missing_mandatory"] == ["sourcetla"]
    rows = exported([rule(1, {"sourcetla": None})], mandatory=("sourcetla",))
    assert ("broken", "sourcetla", "mandatory; mapped to nothing") in {
        (r["status"], r["alert_field"], r["reason"]) for r in rows
    }


def test_the_tenant_fills_native_columns_under_auto_so_they_are_not_missing():
    auto = rule(1, {}, mapping_strategy="AUTO")
    assert audited([auto], 1, mandatory=MUST)["missing_mandatory"] == [
        "destinationtla",
        "sourcetla",
    ]


def test_a_missing_mandatory_field_is_a_proposal_where_there_is_one_and_a_blank_where_not():
    rules = [*precedent("destinationTLA", "destinationtla", 6), rule(1, {})]
    rows = [r for r in exported(rules, mandatory=MUST) if r["rule_id"] == 1]
    found = {(r["status"], r["alert_field"], r["xql_column"]) for r in rows}
    assert ("proposed", "destinationtla", "destinationTLA") in found
    assert ("missing", "sourcetla", "") in found
    proposed = next(r for r in rows if r["status"] == "proposed")
    assert proposed["reason"].startswith("mandatory; ")


NATIVE_BACKED = Catalog.from_reply(
    [
        {
            "id": "incident_hostname",
            "cliName": "hostname",
            "name": "Host Name",
            "type": "shortText",
            "associatedToAll": True,
            "x2_fields": "agent_hostname",
        }
    ]
)


def test_a_field_the_platform_fills_natively_is_keyed_by_its_column():
    """The console writes agent_hostname for Host Name, and shows a rule keyed
    hostname the bare key."""
    (need,) = acm.mandatory_fields(["Host Name"], NATIVE_BACKED)
    assert (need.field, need.also, need.label) == ("agent_hostname", ("hostname",), "Host Name")


def test_a_field_asked_for_by_label_keeps_the_conventions_spelling():
    assert acm.mandatory_fields(["Hostname"], NATIVE_BACKED)[0].label == "Hostname"
    assert acm.mandatory_fields(["hostname"], NATIVE_BACKED)[0].label == "Host Name"


def test_a_rule_mapped_under_either_key_has_the_field():
    (need,) = acm.mandatory_fields(["Host Name"], NATIVE_BACKED)
    assert acm.maps(rule(1, {"agent_hostname": "h"}), need)
    assert acm.maps(rule(1, {"hostname": "h"}), need)
    assert not acm.maps(rule(1, {"hostname": ""}), need)
    assert not acm.maps(rule(1, {"sourceaccount": "u"}), need)


def test_a_column_named_after_a_natively_filled_field_is_proposed_under_the_column():
    query = ENRICHED + '| alter Host_Name = "x"\n'
    proposals = audited([rule(1, {}, query=query)], 1, catalog=NATIVE_BACKED)["proposals"]
    assert proposals["agent_hostname"][0] == "Host_Name" and "hostname" not in proposals


def test_a_mandatory_field_the_tenant_does_not_have_is_kept_and_marked():
    needs = acm.mandatory_fields(["Vault Name", "username", " username "], CATALOG)
    assert [(n.field, n.exists, n.column) for n in needs] == [
        ("vaultname", False, "Vault_Name"),
        ("username", True, "Username"),
    ]


def test_a_mandatory_field_may_be_named_as_the_console_shows_it():
    catalog = Catalog.from_reply(
        [
            {
                "id": "incident_remoteip",
                "cliName": "remoteip",
                "name": "Remote IP",
                "type": "shortText",
            }
        ]
    )
    (need,) = acm.mandatory_fields(["Remote IP"], catalog)
    assert (need.field, need.label, need.column, need.exists) == (
        "remoteip",
        "Remote IP",
        "Remote_IP",
        True,
    )


def test_the_convention_file_carries_the_mandatory_list(tmp_path):
    path = tmp_path / "convention.yaml"
    path.write_text("mandatory: [sourcetla]\ncolumns:\n  srcapp: sourceapplication\n")
    assert acm.load_convention(path) == ({"srcapp": "sourceapplication"}, ["sourcetla"], [], [])


def test_the_convention_file_carries_the_excluded_prefixes(tmp_path):
    path = tmp_path / "convention.yaml"
    path.write_text("exclude_rules: [RQ]\n")
    assert acm.load_convention(path) == ({}, [], ["RQ"], [])


# --- descriptions the tenant fills in -------------------------------------


def test_variables_are_read_with_or_without_braces_and_a_full_stop_ends_one():
    text = "On $_time. ${destinationTLA} by $xdm.source.user.username, cost $5"
    assert acm.VARIABLE.findall(text) == ["_time", "destinationTLA", "xdm.source.user.username"]


def test_a_variable_the_query_ends_with_resolves_and_a_dropped_one_does_not():
    assert acm.unresolved_variables(rule(1, {}), "$destinationTLA on $_time from $tla") == ["tla"]


def test_a_system_column_is_gone_once_a_comp_has_replaced_the_columns():
    counted = rule(1, {}, query="dataset = x | comp count() as n by user")
    assert acm.unresolved_variables(counted, "$n by $user at $_time") == ["_time"]


def test_a_description_with_a_variable_that_does_not_resolve_is_a_warning_with_a_hint():
    errors, warnings = acm.check_rows(
        [corrected(1, "alert_description", "$destinationTLAA was reached on $_time")],
        [rule(1, {})],
    )
    assert errors == []
    assert "$destinationTLAA is not a column" in warnings[0]
    assert "did you mean $destinationTLA" in warnings[0]


def test_the_rules_own_description_is_not_a_template():
    _, warnings = acm.check_rows([corrected(1, "description", "costs $nothing")], [rule(1, {})])
    assert warnings == []


def test_a_variable_that_does_not_resolve_today_is_reported_by_the_audit():
    broken = rule(1, {}, alert_description="$srcIP did it")
    assert audited([broken], 1)["unresolved_variables"] == {"alert_description": ["srcIP"]}


# --- what to map a missing mandatory field to -----------------------------

HOST = acm.Requirement(
    "hostname", "Host Name", "Host_Name", ("agent_hostname", "destinationHostname")
)


def test_a_column_the_query_already_ends_with_is_recommended_to_be_confirmed():
    column, why = acm.recommend(rule(1, {}), HOST)
    assert column == "destinationHostname"
    assert "already ends with" in why and "confirm it is the Host Name" in why


def test_the_requirements_own_column_name_wins_over_anything_it_looks_for():
    named = rule(1, {}, query=ENRICHED + '| alter Host_Name = "h"\n')
    assert acm.recommend(named, HOST)[0] == "Host_Name"


def test_look_for_is_tried_in_the_order_it_is_written():
    reads = rule(1, {}, query="dataset = x | filter agent_hostname != null" + ENRICHED[30:])
    assert acm.recommend(reads, HOST)[0] == "agent_hostname"


def test_a_native_column_is_not_recommended_once_a_comp_has_replaced_it():
    counted = rule(1, {}, query="dataset = x | filter agent_hostname != null | comp count() as n")
    column, why = acm.recommend(counted, HOST)
    assert column == ""
    assert acm.NOT_PROVIDED in why and "ends with n" in why
    assert "not changed by this review" in why


def test_a_column_the_query_dropped_is_not_recommended():
    need = acm.Requirement("hostname", "Host Name", "Host_Name", ("name",))
    column, why = acm.recommend(rule(1, {}), need)
    assert column == "" and acm.NOT_PROVIDED in why


def test_the_columns_a_fields_star_stage_names_are_ones_the_query_ends_with():
    """Rule 1766's shape: `fields _time, user_name, email, source_ip, *` keeps the
    named columns and the rest. user_name is the User name, and needs no query
    change to be mapped."""
    query = "dataset = management_auditing\n| fields _time, user_name, email, source_ip, *\n"
    need = acm.Requirement("username", "User name", "User_Name", ("sourceAccount",), also=())
    need = acm.Requirement("actor_effective_username", "User name", "User_Name", also=("username",))
    column, why = acm.recommend(rule(1, {}, query=query), need)
    assert column == "user_name" and "already ends with user_name" in why
    local = acm.Requirement("localip", "Local IP", "Local_IP", ("source_ip",))
    assert acm.recommend(rule(1, {}, query=query), local)[0] == "source_ip"


def test_a_field_that_does_not_exist_is_told_to_be_created_and_given_no_column():
    need = acm.Requirement("vaultname", "Vault Name", "Vault_Name", exists=False)
    column, why = acm.recommend(rule(1, {}), need)
    assert (
        column == ""
        and why.startswith("no alert field named vaultname")
        and "create it first" in why
    )


def test_a_field_that_does_not_exist_still_gets_the_column_it_will_want():
    need = acm.Requirement("vaultname", "Vault Name", "Vault_Name", ("destinationTLA",), False)
    column, why = acm.recommend(rule(1, {}), need)
    assert column == "destinationTLA"
    assert why.startswith("no alert field named vaultname") and "already ends with" in why


def test_nothing_the_audit_writes_suggests_a_query_change():
    """Management's rule, held across every kind of row the audit can produce:
    a rule whose siblings compute the value, one the source table has an
    expression for, one behind a comp, and one with nothing at all."""
    rules = [
        *gcp_rules(3),
        rule(1, {}, query=GCP + "| limit 5\n"),
        rule(2, {}, query="preset = xdr_process | comp count() as n by action_file_name"),
        rule(3, {}, query="preset = xdr_process | limit 5"),
        rule(4, {}, query="dataset = okta_sso_raw | limit 5"),
    ]
    rows = exported(rules, mandatory=(USER, HOST), families=XDR)
    assert {r["suggested_xql"] for r in rows} == {""}
    for row in rows:
        assert "| alter" not in row["reason"] and "datamodel dataset" not in row["reason"]
        assert "add the XQL" not in row["reason"]
    unserved = [r for r in rows if r["status"] == "missing" and not r["recommended"]]
    assert {(r["rule_id"], r["alert_field"]) for r in unserved} >= {
        (1, "username"),
        (2, "hostname"),
        (4, "hostname"),
    }
    assert all(acm.NOT_PROVIDED in r["reason"] for r in unserved)
    results, _, _ = acm.audit(rules, mandatory=(USER, HOST), families=XDR)
    for result in results:
        for column, why in result["recommended"].values():
            assert "| alter" not in why and (column or acm.NOT_PROVIDED in why)


def test_approving_a_row_the_query_cannot_serve_is_an_error():
    rows = exported([rule(1, {}, query="dataset = x | comp count() as n")], mandatory=(HOST,))
    row = {**next(r for r in rows if r["status"] == "missing"), "rule_id": "1", "apply": "yes"}
    errors, _ = acm.check_rows([row], [rule(1, {}, query="dataset = x | comp count() as n")])
    assert "provides no suitable column for hostname" in errors[0]


def test_the_csv_carries_the_recommendation_on_the_missing_row_and_nowhere_else():
    rows = exported([rule(1, {"sourceip": "ip"})], mandatory=(HOST,))
    missing = next(r for r in rows if r["status"] == "missing")
    assert (missing["alert_field"], missing["xql_column"], missing["recommended"]) == (
        "hostname",
        "",
        "destinationHostname",
    )
    assert missing["reason"].startswith("mandatory; the query already ends with")
    assert {r["recommended"] for r in rows if r["status"] != "missing"} == {""}


def test_a_proposed_mandatory_field_recommends_the_column_it_proposes():
    rules = [*precedent("destinationHostname", "hostname", 6), rule(1, {})]
    row = next(
        r
        for r in exported(rules, mandatory=(HOST,))
        if r["rule_id"] == 1 and r["status"] == "proposed"
    )
    assert row["xql_column"] == row["recommended"] == "destinationHostname"


def test_approving_a_missing_row_without_copying_the_column_says_what_to_do():
    row = {**approved(1, "hostname", "", status="missing"), "recommended": "Host_Name"}
    errors, _ = acm.check_rows([row], [rule(1, {})])
    assert "copy it from recommended into xql_column" in errors[0]


def test_accepting_a_recommended_name_the_query_does_not_compute_is_still_refused():
    errors, _ = acm.check_rows(
        [approved(1, "hostname", "Host_Name", status="missing")], [rule(1, {})]
    )
    assert "does not end with a column named Host_Name" in errors[0]


# --- rules that are somebody else's ---------------------------------------


def test_rules_named_with_an_excluded_prefix_are_not_reported():
    rules = [rule(1, {}), {**rule(2, {}), "name": "RQ-SM-002078-06 - Something"}]
    results, _, _ = acm.audit(rules, exclude=("RQ",))
    assert [r["rule_id"] for r in results] == [1]
    assert {r["rule_id"] for r in acm.csv_rows(results, rules)} == {1}


def test_the_prefix_is_matched_at_the_start_of_the_name_and_case_is_ignored():
    assert acm.is_excluded({"name": "rq-sh-1 - x"}, ("RQ",))
    assert not acm.is_excluded({"name": "KB SIEM - RQ handoff"}, ("RQ",))
    assert not acm.is_excluded({"name": "RQ-1"}, ())
    assert not acm.is_excluded({"name": "RQ-1"}, (" ",))


def test_an_excluded_rules_mappings_still_vote():
    vendor = [
        {**r, "name": f"RQ-{r['rule_id']}"}
        for r in precedent("destinationTLA", "destinationtla", 6)
    ]
    assert "destinationtla" in audited([*vendor, rule(1, {})], 1, exclude=("RQ",))["proposals"]


# --- the XQL that would populate a missing field --------------------------

GCP = "dataset = google_cloud_logging_raw\n"
ACCOUNT = "protoPayload -> authenticationInfo.principalEmail"
USER = acm.Requirement("username", "User name", "User_Name", ("sourceAccount",))


def gcp_rules(n):
    """n rules on the GCP dataset that compute the account the same way."""
    query = GCP + f"| alter sourceAccount = {ACCOUNT}\n"
    return [rule(1000 + i, {}, query=query) for i in range(n)]


def test_what_a_query_reads_is_found_past_a_config_stage():
    assert acm.source_of("config case_sensitive = false | preset = xdr_process | limit 1") == (
        "preset",
        "xdr_process",
    )
    assert acm.source_of("datamodel dataset = okta_sso_raw") == ("datamodel", "okta_sso_raw")


def test_the_shape_is_whichever_stage_last_replaced_the_columns():
    assert acm.shape_of("dataset = x | alter a = b") == "open"
    assert acm.shape_of("dataset = x | fields - a") == "open"
    assert acm.shape_of("dataset = x | fields a, b") == "fields"
    assert acm.shape_of("dataset = x | fields a | comp count() as n by a") == "comp"


def test_expressions_are_learned_per_source_and_counted():
    learned = acm.learn_expressions(gcp_rules(3))
    assert learned["google_cloud_logging_raw"]["sourceaccount"] == {ACCOUNT: 3}


def test_a_constant_and_an_expression_built_on_another_alter_are_not_learned():
    query = GCP + '| alter ip = "127.0.0.1", raw = src\n| alter sourceAccount = lowercase(raw)\n'
    learned = acm.learn_expressions([rule(1, {}, query=query)])["google_cloud_logging_raw"]
    assert "ip" not in learned and "sourceaccount" not in learned
    assert learned["raw"] == {"src": 1}


def test_how_siblings_compute_a_value_is_not_suggested_as_xql():
    """26 GCP rules compute the account from protoPayload; a GCP rule lacking it
    is not told to add that — it is told the query provides no column."""
    lacking = rule(1, {}, query=GCP + '| filter severity = "ERROR"\n')
    learned = acm.learn_expressions([*gcp_rules(3), lacking])
    column, why = acm.recommend(lacking, USER, learned, [])
    assert column == ""
    assert ACCOUNT not in why and "| alter" not in why and acm.NOT_PROVIDED in why
    assert "the source's own columns pass through" in why


def test_the_reason_lists_what_the_query_does_end_with():
    many = rule(1, {}, query="dataset = x | alter " + ", ".join(f"c{i} = {i}" for i in range(10)))
    _, why = acm.recommend(many, USER)
    assert "c0, c1, c2, c3, c4, c5, c6, c7 and 2 more" in why
    counted = rule(2, {}, query="dataset = x | comp count() as n by resource | fields n")
    assert "ends with n" in acm.recommend(counted, USER)[1]


XDR = [
    {
        "name": "XDR endpoint data",
        "match": ["preset:xdr_*"],
        "columns": {"Host Name": "agent_hostname", "User name": "lowercase(actor_username)"},
    }
]


def test_a_bare_field_of_the_source_is_mapped_directly_with_no_query_change():
    endpoint = rule(1, {}, query='preset = xdr_process | filter action_process_image_name = "x"')
    column, why = acm.recommend(endpoint, HOST, {}, XDR)
    assert column == "agent_hostname"
    assert "no query change" in why and "XDR endpoint data carries it" in why


def test_a_bare_field_is_not_mapped_once_a_comp_has_replaced_the_columns():
    counted = rule(1, {}, query="preset = xdr_process | comp count() as n by action_file_name")
    column, why = acm.recommend(counted, HOST, {}, XDR)
    assert column == "" and acm.NOT_PROVIDED in why and "agent_hostname" not in why


def test_an_expression_from_the_table_is_not_a_field_and_is_not_recommended():
    """lowercase(actor_username) is in the output of no query until somebody
    writes it in, and that is a query change."""
    endpoint = rule(1, {}, query="preset = xdr_process | limit 5")
    column, why = acm.recommend(endpoint, USER, {}, XDR)
    assert column == "" and "lowercase" not in why and acm.NOT_PROVIDED in why


def test_the_table_does_not_apply_to_a_source_it_does_not_match():
    other = rule(1, {}, query="dataset = okta_sso_raw | limit 5")
    assert acm.recommend(other, HOST, {}, XDR)[0] == ""


def siblings(n):
    query = "preset = xdr_process | alter Host_Name = lowercase(agent_hostname)"
    return [rule(2000 + i, {}, query=query) for i in range(n)]


def bare_siblings(n):
    query = "preset = xdr_process | alter Host_Name = agent_ip_addresses"
    return [rule(3000 + i, {}, query=query) for i in range(n)]


def test_siblings_that_copy_a_bare_field_are_asked_before_the_table():
    lacking = rule(1, {}, query="preset = xdr_process | limit 5")
    learned = acm.learn_expressions([*bare_siblings(2), lacking])
    column, why = acm.recommend(lacking, HOST, learned, XDR)
    assert column == "agent_ip_addresses" and "2 rule(s) on xdr_process take Host_Name" in why


def test_siblings_that_agree_on_an_expression_do_not_displace_the_tables_field():
    lacking = rule(1, {}, query="preset = xdr_process | limit 5")
    learned = acm.learn_expressions([*siblings(2), lacking])
    assert acm.recommend(lacking, HOST, learned, XDR)[0] == "agent_hostname"
    assert acm.recommend(lacking, HOST, learned, [])[0] == ""


def test_one_sibling_does_not_outrank_the_table_but_is_better_than_nothing():
    lacking = rule(1, {}, query="preset = xdr_process | limit 5")
    learned = acm.learn_expressions([*bare_siblings(1), lacking])
    assert acm.recommend(lacking, HOST, learned, XDR)[0] == "agent_hostname"
    assert acm.recommend(lacking, HOST, learned, [])[0] == "agent_ip_addresses"


def test_a_directly_mapped_source_field_passes_the_csv_check():
    endpoint = rule(1, {}, query="preset = xdr_process | limit 5")
    row = approved(1, "hostname", "agent_hostname", status="missing")
    assert acm.check_rows([row], [endpoint], families=XDR)[0] == []
    assert "does not end with" in acm.check_rows([row], [endpoint])[0][0]


def test_the_csv_never_carries_suggested_xql():
    lacking = rule(1, {}, query=GCP + "| limit 5\n")
    rows = exported([*gcp_rules(3), lacking], mandatory=(USER,))
    mine = next(r for r in rows if r["rule_id"] == 1 and r["status"] == "missing")
    assert mine["recommended"] == "" and mine["suggested_xql"] == ""
    assert acm.NOT_PROVIDED in mine["reason"]
    assert {r["suggested_xql"] for r in rows} == {""}


def test_the_convention_file_carries_the_known_sources(tmp_path):
    path = tmp_path / "convention.yaml"
    path.write_text(
        "sources:\n  - match: 'preset:xdr_*'\n    columns:\n      Host Name: agent_hostname\n"
    )
    (family,) = acm.load_convention(path).sources
    assert family["match"] == ["preset:xdr_*"] and family["name"] == "preset:xdr_*"


# --- required by ATT&CK tactic or technique -------------------------------

LATERAL = {"TA0008 - Lateral Movement": ["T1021.001 - Remote Services: Remote Desktop Protocol"]}
BRUTE = {"TA0006 - Credential Access": ["T1110.001 - Brute Force: Password Guessing"]}
REMOTE = acm.Requirement("remoteip", "Remote IP", "Remote_IP", tactics=("TA0008",))
TARGET = acm.Requirement("targeteduser", "Targeted User", "Targeted_User", techniques=("T1110",))


def test_a_rules_attack_tags_are_read_as_ids():
    assert acm.attack_of(rule(1, {}, mitre_defs=LATERAL)) == (["TA0008"], ["T1021.001"])
    assert acm.attack_of(rule(1, {})) == ([], [])


def test_a_requirement_without_a_condition_applies_to_every_rule():
    assert acm.applies(HOST, rule(1, {}))


def test_a_tactic_condition_applies_only_to_rules_tagged_with_it():
    assert acm.applies(REMOTE, rule(1, {}, mitre_defs=LATERAL))
    assert not acm.applies(REMOTE, rule(1, {}, mitre_defs=BRUTE))


def test_a_parent_technique_covers_its_sub_techniques_and_not_its_neighbours():
    assert acm.applies(TARGET, rule(1, {}, mitre_defs=BRUTE))
    neighbour = {"TA0006 - Credential Access": ["T1111 - Multi-Factor Authentication Interception"]}
    assert not acm.applies(TARGET, rule(1, {}, mitre_defs=neighbour))


def test_a_rule_with_no_tags_meets_no_condition_and_is_reported_not_assessed():
    result = audited([rule(1, {})], 1, mandatory=(HOST, REMOTE, TARGET))
    assert result["missing_mandatory"] == ["hostname"]
    assert result["unassessed"] == ["remoteip", "targeteduser"]


def test_a_conditional_field_is_flagged_only_where_it_applies():
    rules = [rule(1, {}, mitre_defs=LATERAL), rule(2, {}, mitre_defs=BRUTE)]
    assert audited(rules, 1, mandatory=(REMOTE,))["missing_mandatory"] == ["remoteip"]
    assert audited(rules, 2, mandatory=(REMOTE,))["missing_mandatory"] == []


def test_conditions_are_read_from_the_convention_by_id_whatever_follows_it():
    (need,) = acm.mandatory_fields(
        [
            {
                "field": "remoteip",
                "when": {"tactics": ["ta0008 - Lateral Movement"], "techniques": "T1021"},
            }
        ],
        None,
    )
    assert (need.tactics, need.techniques, need.conditional) == (("TA0008",), ("T1021",), True)


def test_a_condition_that_is_not_an_attack_id_is_refused():
    import pytest

    with pytest.raises(SystemExit, match="not an ATT&CK id"):
        acm.mandatory_fields(
            [{"field": "remoteip", "when": {"tactics": ["Lateral Movement"]}}], None
        )


def test_the_matrix_counts_rules_that_carry_a_field_per_tactic_ignoring_conditions():
    carries = rule(1, {"remoteip": "destinationTLA"}, mitre_defs=LATERAL)
    lacks = rule(2, {}, mitre_defs=LATERAL)
    untagged = rule(3, {})
    _, matrix = acm.attack_matrix([carries, lacks, untagged], (REMOTE,))
    assert matrix["TA0008 - Lateral Movement"]["rules"] == 2
    assert matrix["TA0008 - Lateral Movement"]["carry"]["remoteip"] == 1
    assert matrix["(no ATT&CK tags)"]["rules"] == 1


# --- the universal answer: XDM, where it has been measured to hold --------

XDM = [
    {
        "name": "the XDM datamodel",
        "match": ["datamodel:*"],
        "columns": {"Host Name": "xdm.source.host.hostname"},
    }
]
PATH = "xdm.source.host.hostname"
OKTA = "dataset = okta_sso_raw | limit 5"


def measured(state, share=0.0):
    return {"datasets": {"okta_sso_raw": {"state": state, "populated": {PATH: share}}}}


def test_a_raw_dataset_is_not_told_to_switch_to_the_datamodel():
    """That is a rewrite of the query. The measurement is noted for whoever
    addresses the query later, and nothing is recommended."""
    column, why = acm.recommend(rule(1, {}, query=OKTA), HOST, {}, XDM, measured("modelled", 0.9))
    assert column == "" and acm.NOT_PROVIDED in why
    assert "datamodel dataset" not in why and "holds a value in 90%" in why


def test_a_rule_already_on_the_datamodel_is_recommended_the_path_as_a_field_of_its_source():
    modelled = rule(1, {}, query="datamodel dataset = okta_sso_raw | limit 5")
    column, why = acm.recommend(modelled, HOST, {}, XDM)
    assert column == PATH and "no query change" in why


def test_a_modelled_dataset_that_leaves_the_path_empty_is_told_to_extend_its_modeling_rule():
    _, why = acm.recommend(rule(1, {}, query=OKTA), HOST, {}, XDM, measured("modelled", 0.0))
    assert "modelled but leaves xdm.source.host.hostname empty" in why


def test_an_unmodelled_dataset_is_told_a_modeling_rule_would_make_it_universal():
    column, why = acm.recommend(rule(1, {}, query=OKTA), HOST, {}, XDM, measured("not modelled"))
    assert column == ""
    assert "has no modeling rule" in why


def test_without_a_measurement_xdm_is_not_mentioned():
    assert "XDM" not in acm.recommend(rule(1, {}, query=OKTA), HOST, {}, XDM)[1]


def test_a_column_the_query_already_ends_with_still_wins_over_the_universal_path():
    has = rule(1, {}, query=OKTA + ' | alter Host_Name = "h"')
    assert acm.recommend(has, HOST, {}, XDM, measured("modelled", 0.9))[0] == "Host_Name"


# --- what it would take, printed on the page ------------------------------


def test_the_needed_change_spells_out_the_alter_the_siblings_use():
    lacking = rule(1, {}, query=GCP + '| filter severity = "ERROR"\n')
    learned = acm.learn_expressions([*gcp_rules(3), lacking])
    need = acm.needed_change(lacking, USER, learned, [])
    assert need["xql"] == f"| alter User_Name = {ACCOUNT}"
    assert "3 rule(s) on google_cloud_logging_raw compute sourceAccount" in need["text"]
    assert "then map username <- User_Name" in need["text"]


def test_a_source_field_behind_a_comp_is_carried_through_not_altered():
    counted = rule(1, {}, query="preset = xdr_process | comp count() as n by action_file_name")
    need = acm.needed_change(counted, HOST, {}, XDR)
    assert need["xql"] == ""
    assert "carry agent_hostname through" in need["text"]
    assert "map hostname <- agent_hostname" in need["text"]


def test_the_conventions_expression_is_spelled_out_where_no_sibling_shows_one():
    endpoint = rule(1, {}, query="preset = xdr_process | limit 5")
    need = acm.needed_change(endpoint, USER, {}, XDR)
    assert need["xql"] == "| alter User_Name = lowercase(actor_username)"
    assert "XDR endpoint data" in need["text"]


def test_the_needed_change_phrases_what_xdm_coverage_measured_as_the_work():
    unmodelled = acm.needed_change(rule(1, {}, query=OKTA), HOST, {}, XDM, measured("not modelled"))
    assert unmodelled["xql"] == "" and "has no modeling rule" in unmodelled["text"]
    filled = acm.needed_change(rule(1, {}, query=OKTA), HOST, {}, XDM, measured("modelled", 0.9))
    assert filled["xql"] == "datamodel dataset = okta_sso_raw"
    assert "read the dataset through the datamodel" in filled["text"]
    assert "then map hostname <- xdm.source.host.hostname" in filled["text"]
    empty = acm.needed_change(rule(1, {}, query=OKTA), HOST, {}, XDM, measured("modelled", 0.0))
    assert empty["xql"] == "" and "extend its modeling rule" in empty["text"]


def test_with_no_evidence_the_needed_change_says_the_owner_has_to_find_the_value():
    need = acm.needed_change(rule(1, {}, query=OKTA), USER)
    assert need["xql"] == "" and "no sibling rule or convention entry" in need["text"]
    assert "then map username <- User_Name" in need["text"]


def test_the_page_carries_the_needed_change_and_the_export_does_not():
    """The change is printed beside the rows, never in them: the rows are the
    CSV's rows exactly, and management's rule keeps query changes out of what
    a reviewer can approve or export."""
    lacking = rule(1, {}, query=GCP + "| limit 5\n")
    rules = [*gcp_rules(3), lacking]
    data = page_data(rules, mandatory=(USER,))
    card = next(c for c in data["rules"] if c["id"] == 1)
    assert card["needed"]["username"]["xql"] == f"| alter User_Name = {ACCOUNT}"
    for row in card["rows"]:
        assert "needed" not in row and row.get("suggested_xql", "") == ""
    assert all(c["needed"] == {} for c in data["rules"] if c["id"] != 1)
    rows = exported(rules, mandatory=(USER,))
    assert {r["suggested_xql"] for r in rows} == {""}
    assert all(ACCOUNT not in r["reason"] for r in rows)


def test_a_recommended_or_mapped_field_needs_no_change_and_gets_none():
    assert audited([rule(1, {})], 1, mandatory=(HOST,))["needed"] == {}


def test_the_template_prints_the_needed_change_and_never_exports_it():
    template = acm.REVIEW_TEMPLATE.read_text(encoding="utf-8")
    assert "rule.needed" in template and "data-copy" in template
    assert 'suggested_xql: ""' in template


# --- the review page ------------------------------------------------------


def page_data(rules, **kwargs):
    results, _, _ = acm.audit(rules, **kwargs)
    _, matrix = acm.attack_matrix(rules, kwargs.get("mandatory", ()))
    meta = {"generated": "2026-09-18T12:00:00-04:00", "tenant": "https://tenant.example"}
    return acm.review_data(results, rules, kwargs.get("mandatory", ()), matrix, meta)


def test_the_page_carries_the_csvs_rows_grouped_by_rule():
    rules = [rule(1, {"sourceip": "ip"}, mitre_defs=LATERAL), rule(2, {})]
    data = page_data(rules, mandatory=(HOST,))
    assert [card["id"] for card in data["rules"]] == [1, 2]
    first = data["rules"][0]
    assert first["tactics"] == ["TA0008 - Lateral Movement"] and first["shape"] == "open"
    assert "destinationTLA" in first["may_use"] and "_time" in first["may_use"]
    exported_rows = [r for r in exported(rules, mandatory=(HOST,)) if r["rule_id"] == 1]
    assert [r["status"] for r in first["rows"]] == [r["status"] for r in exported_rows]
    assert data["columns"] == list(acm.CSV_COLUMNS)
    assert data["fields"] == [{"field": "hostname", "label": "Host Name", "exists": True}]


def test_the_page_carries_the_name_the_console_shows_for_each_key():
    """The convention's spelling of a mandatory field first, the catalog next;
    the key itself is what the CSV keeps."""
    host = acm.Requirement("agent_hostname", "Host Name", "Host_Name", also=("hostname",))
    rules = [rule(1, {"sourceaccount": "u", "action_local_ip": "ip", "mystery": "m"})]
    catalog = Catalog.from_reply(
        [
            {"id": "incident_sourceaccount", "cliName": "sourceaccount", "name": "Source Account"},
            {
                "id": "incident_localip",
                "cliName": "localip",
                "name": "Local IP",
                "x2_fields": "action_local_ip",
            },
            {
                "id": "incident_hostname",
                "cliName": "hostname",
                "name": "Hostname",
                "x2_fields": "agent_hostname",
            },
        ]
    )
    results, _, _ = acm.audit(rules, mandatory=(host,), catalog=catalog)
    data = acm.review_data(results, rules, (host,), {}, {"generated": "", "tenant": "t"}, catalog)
    assert data["labels"] == {
        "agent_hostname": "Host Name",
        "hostname": "Host Name",
        "sourceaccount": "Source Account",
        "action_local_ip": "Local IP",
    }
    assert "mystery" not in data["labels"]
    rows = data["rules"][0]["rows"]
    assert {r["alert_field"] for r in rows} >= {
        "sourceaccount",
        "action_local_ip",
        "agent_hostname",
    }
    assert "labels" in page_data(rules) and page_data(rules)["labels"] == {}


def test_what_the_page_exports_is_what_the_csv_check_reads(tmp_path):
    """A row as the page writes it: the CSV's columns, the reviewer's column, apply=yes."""
    import csv as csvlib

    import update_correlation as uc

    data = page_data([rule(1, {})], mandatory=(HOST,))
    row = next(r for r in data["rules"][0]["rows"] if r["status"] == "missing")
    out = {**row, "rule_id": 1, "rule_name": "rule 1", "enabled": "True", "apply": "yes"}
    out["xql_column"] = row["recommended"]
    path = tmp_path / "rra-2026-09-23-090507.csv"
    with path.open("w", newline="", encoding="utf-8-sig") as handle:
        writer = csvlib.DictWriter(handle, fieldnames=data["columns"])
        writer.writeheader()
        writer.writerow(out)
    (read,) = uc.approved_rows(path)
    assert (read["alert_field"], read["xql_column"]) == ("hostname", "destinationHostname")
    assert acm.check_rows([read], [rule(1, {})])[0] == []


def test_a_rule_name_cannot_close_the_script_it_is_embedded_in(tmp_path):
    hostile = rule(1, {}, alert_description="</script><script>alert(1)</script><!-- x")
    hostile["name"] = "evil </script> name"
    path = tmp_path / "review.html"
    acm.write_review(path, page_data([hostile]))
    page = path.read_text(encoding="utf-8")
    assert acm.REVIEW_TOKEN not in page
    assert page.count("</script>") == acm.REVIEW_TEMPLATE.read_text().count("</script>")
    assert "evil <\\/script> name" in page
    assert oct(path.stat().st_mode)[-3:] == "600"


def test_the_template_has_one_token_and_loads_nothing_from_the_network():
    template = acm.REVIEW_TEMPLATE.read_text(encoding="utf-8")
    assert template.count(acm.REVIEW_TOKEN) == 1
    for loads in ("http://", "https://", "<link", "src=", "@import", "url("):
        assert loads not in template, loads


def test_a_reviewers_work_outlives_the_tab_and_the_next_generation():
    """Edits are stored under the tenant, not the generation, so a regenerated
    page finds them; and a draft can leave the browser as a file."""
    template = acm.REVIEW_TEMPLATE.read_text(encoding="utf-8")
    assert 'const STORE = "rule-review:" + REVIEW.meta.tenant;' in template
    for control in ('id="draft"', 'id="load"', 'id="draft-file"', 'id="saved"', '"beforeunload"'):
        assert control in template, control


def test_the_page_is_refused_inside_the_repository():
    import pytest

    with pytest.raises(SystemExit, match="inside the repository"):
        acm.safe_csv_path(acm.Path(acm.__file__).parent.parent / "docs" / "review.html")


# --- XQL approved alongside a mapping -------------------------------------

LISTED = "dataset = cloud_audit_logs\n| alter who = identity_name\n| fields who\n"


def with_xql(rule_id, field, column, xql):
    return {**approved(rule_id, field, column, status="missing"), "suggested_xql": xql}


def test_xql_a_reviewer_typed_is_refused_unless_a_query_change_is_asked_for():
    """The audit never writes suggested_xql; one typed in is a query change,
    and this review does not make those without being told to."""
    row = with_xql(1, "username", "User_Name", "| alter User_Name = identity_name")
    errors, _ = acm.check_rows([row], [rule(1, {}, query=LISTED)])
    assert "carries XQL" in errors[0] and "--allow-xql" in errors[0]
    assert acm.check_rows([row], [rule(1, {}, query=LISTED)], allow_xql=True)[0] == []


def test_a_mapping_is_judged_against_the_query_as_the_approved_xql_will_leave_it():
    row = with_xql(1, "username", "User_Name", "| alter User_Name = identity_name")
    errors, warnings = acm.check_rows([row], [rule(1, {}, query=LISTED)], allow_xql=True)
    assert errors == []
    assert "changes the query: adds | alter User_Name = identity_name" in warnings[0]


def test_without_the_xql_the_same_mapping_is_refused():
    row = approved(1, "username", "User_Name", status="missing")
    assert "does not end with" in acm.check_rows([row], [rule(1, {}, query=LISTED)])[0][0]


def test_two_columns_approved_for_one_rule_are_both_threaded_through():
    rows = [
        with_xql(1, "username", "User_Name", "| alter User_Name = identity_name"),
        with_xql(1, "localip", "Local_IP", "| alter Local_IP = caller_ip"),
    ]
    assert acm.check_rows(rows, [rule(1, {}, query=LISTED)], allow_xql=True)[0] == []


def test_xql_for_a_column_the_query_already_ends_with_is_left_alone():
    row = with_xql(1, "username", "who", "| alter who = something_else")
    errors, warnings = acm.check_rows([row], [rule(1, {}, query=LISTED)], allow_xql=True)
    assert errors == []
    assert not any("changes the query" in w for w in warnings)


@pytest.mark.parametrize(
    "xql, why",
    [
        ("| alter User_Name = <source field>", "placeholder"),
        ("| alter Other_Name = identity_name", "computes Other_Name, and the row maps User_Name"),
        ("| alter User_Name = a | filter a = 1", "second stage"),
        ("datamodel dataset = cloud_audit_logs", "not something a CSV applies"),
    ],
)
def test_xql_the_script_will_not_apply_is_an_error_that_says_why(xql, why):
    errors, _ = acm.check_rows(
        [with_xql(1, "username", "User_Name", xql)], [rule(1, {}, query=LISTED)], allow_xql=True
    )
    assert "the XQL cannot be applied" in errors[0] and why in errors[0]


def test_a_query_that_replaces_its_columns_twice_is_left_to_its_owner():
    twice = "dataset = x | comp count() as n by who | fields who, n"
    errors, _ = acm.check_rows(
        [with_xql(1, "username", "User_Name", "| alter User_Name = who")],
        [rule(1, {}, query=twice)],
        allow_xql=True,
    )
    assert "change it by hand" in errors[0]


# --- the workflow a clean CSV is sent through -------------------------------


def test_a_clean_csv_is_sent_through_dev_first():
    rules = [rule(1, {}), {**rule(2, {}), "is_enabled": False}]
    text = acm.workflow(acm.Path("/tmp/m.csv"), rules, ["1", "2"], None, allow_xql=False)
    assert "2 rule(s), 1 of them enabled" in text
    assert "sync_correlation.py --to xsiam_dev --csv /tmp/m.csv" in text
    assert "update_correlation.py --profile xsiam_dev --csv /tmp/m.csv" in text
    assert "1 disabled rule(s) are not copied" in text
    assert "--allow-xql" not in text
    assert "--allow-xql" in acm.workflow(acm.Path("/tmp/m.csv"), rules, ["1"], None, True)
    named = acm.workflow(acm.Path("/tmp/m.csv"), rules, ["1"], "prod", False)
    assert "--from prod --to xsiam_dev" in named and "--profile prod --csv" in named


# The page's script runs top to bottom when the browser loads it; one reference
# to a `const` declared further down throws, and the page stays blank with the
# only word of it in the console. A stand-in document is enough to run it.
STUB_DOM = """
const fs = require("fs");
const lines = fs.readFileSync(process.argv[2], "utf8").split("\\n");
const start = lines.findIndex(l => l.trim() === "<script>");
const end = lines.findIndex((l, i) => i > start && l.trim() === "</script>");
const els = {};
const el = () => ({
  value: "", checked: false, textContent: "", innerHTML: "", disabled: false, hidden: true,
  dataset: {}, style: {}, classList: { toggle() {}, add() {}, remove() {} },
  addEventListener() {}, querySelector() { return el(); }, querySelectorAll() { return []; },
  matches() { return false; },
});
const store = {};
global.localStorage = {
  getItem: k => store[k] ?? null, setItem: (k, v) => { store[k] = v; },
  removeItem: k => { delete store[k]; },
};
global.document = {
  getElementById: id => els[id] || (els[id] = el()), createElement: () => el(), body: el(),
};
global.window = { addEventListener() {} };
global.navigator = {};
global.confirm = () => false;
global.URL = { createObjectURL: () => "" };
new Function(lines.slice(start + 1, end).join("\\n"))();
const cards = (els.rules.innerHTML.match(/<details class="rule/g) || []).length;
process.stdout.write(JSON.stringify({ count: els.count.textContent, cards }));
"""


@pytest.mark.skipif(shutil.which("node") is None, reason="needs node to run the page's script")
def test_the_page_draws_every_rule_when_a_browser_loads_it(tmp_path):
    import subprocess

    page = tmp_path / "review.html"
    acm.write_review(
        page,
        page_data([rule(1, {}), rule(2, {"hostname": "destinationHostname"})], mandatory=(HOST,)),
    )
    stub = tmp_path / "stub.js"
    stub.write_text(STUB_DOM, encoding="utf-8")
    ran = subprocess.run(
        ["node", str(stub), str(page)], capture_output=True, text=True, check=False
    )
    assert ran.returncode == 0, ran.stderr
    assert json.loads(ran.stdout) == {"count": "2 of 2 rules", "cards": 2}
