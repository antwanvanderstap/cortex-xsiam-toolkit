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

import audit_correlation_mappings as acm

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


def exported(rules):
    results, _, _ = acm.audit(rules)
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


def test_a_field_no_rule_uses_is_a_warning_not_an_error():
    errors, warnings = acm.check_rows(
        [approved(1, "brandnewfield", "destinationTLA")], [rule(1, {})]
    )
    assert errors == []
    assert "check the alert field exists" in warnings[0]
