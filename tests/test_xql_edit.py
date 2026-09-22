"""Offline tests for the one edit a reviewed CSV may make to a query.

Two ways this goes wrong matter more than the rest. A column added where it
cannot reach the end of the query is mapped to nothing, on a rule that keeps
firing and reports no error. And a column carried through a ``comp`` as a
grouping key changes how many rows the rule produces — which is a change to
what fires, made by somebody who thought they were adding a field.
"""

from __future__ import annotations

import pytest

from xsoar_dev.xql_edit import XqlEditError, add_column, output_columns, parse_alter

OPEN = 'dataset = cloud_audit_logs\n| filter operation = "CreateKey"  // keys only\n'
FIELDS = (
    "dataset = cloud_audit_logs\n"
    "| alter who = identity_name\n"
    "| fields who, caller_ip  // what the alert shows\n"
)
COMP = (
    "dataset = okta_sso_raw\n"
    '| filter outcome = "FAILURE"\n'
    "    | comp count() as failures, values(ip) as ips by actor, app addrawdata = true\n"
    "| filter failures > 5\n"
)


# --- the alter a cell may carry -------------------------------------------


def test_an_alter_is_read_with_or_without_its_pipe():
    assert parse_alter("| alter User_Name = identity_name") == ("User_Name", "identity_name")
    assert parse_alter("alter  User_Name =  lowercase( identity_name )") == (
        "User_Name",
        "lowercase( identity_name )",
    )


def test_the_placement_note_earlier_exports_wrote_is_dropped():
    cell = "| alter User_Name = identity_name   -- before the final fields stage, and add User_Name"
    assert parse_alter(cell) == ("User_Name", "identity_name")


def test_a_comma_or_a_pipe_inside_a_call_or_a_string_is_one_expression():
    text = '| alter IP = json_extract_scalar(client, "$.a|b,c")'
    assert parse_alter(text) == ("IP", 'json_extract_scalar(client, "$.a|b,c")')


@pytest.mark.parametrize(
    "cell, why",
    [
        ("| alter Host_Name = <source field>", "placeholder"),
        ("| alter A = b | filter a = 1", "second stage"),
        ("| alter A = b, C = d", "second assignment"),
        ("| filter a = 1", "expected `| alter"),
        ("| alter A = b // trailing", "comment"),
        ("| alter xdm.source.ipv4 = b", "not a column name"),
        ("", "expected `| alter"),
    ],
)
def test_anything_but_one_alter_of_one_column_is_refused(cell, why):
    with pytest.raises(XqlEditError, match=why):
        parse_alter(cell)


# --- where the column goes ------------------------------------------------


def test_an_open_query_has_the_alter_appended_and_nothing_else_touched():
    changed = add_column(OPEN, "User_Name", "identity_name")
    assert changed == OPEN + "| alter User_Name = identity_name\n"
    assert "User_Name" in output_columns(changed)[0]


def test_a_final_fields_stage_gets_the_alter_before_it_and_the_column_in_it():
    changed = add_column(FIELDS, "User_Name", "identity_name")
    assert changed.splitlines() == [
        "dataset = cloud_audit_logs",
        "| alter who = identity_name",
        "| alter User_Name = identity_name",
        "| fields who, caller_ip, User_Name  // what the alert shows",
    ]
    assert output_columns(changed)[0] == ["who", "caller_ip", "User_Name"]


def test_a_comp_carries_the_column_as_an_aggregate_and_its_grouping_is_untouched():
    changed = add_column(COMP, "Local_IP", "client_ip")
    lines = changed.splitlines()
    assert lines[2] == "    | alter Local_IP = client_ip"
    assert lines[3] == (
        "    | comp count() as failures, values(ip) as ips, values(Local_IP) as Local_IP "
        "by actor, app addrawdata = true"
    )
    assert lines[4] == "| filter failures > 5"
    assert "Local_IP" in output_columns(changed)[0]


def test_a_comp_without_a_by_clause_still_carries_the_column():
    changed = add_column("dataset = x | comp count() as n", "Host_Name", "h")
    assert (
        changed
        == "dataset = x | alter Host_Name = h\n| comp count() as n, values(Host_Name) as Host_Name"
    )


def test_a_by_inside_a_string_a_call_or_a_name_is_not_the_by_clause():
    query = 'dataset = x | comp count(standby_host) as n, values(if(a = "by", b, c)) as v by who'
    changed = add_column(query, "Host_Name", "h")
    assert changed.endswith("as v, values(Host_Name) as Host_Name by who")


def test_a_join_subquery_does_not_count_as_a_stage_of_the_query():
    query = "dataset = x | join (dataset = y | fields a, b | comp count() as n by a) as j j.a = a\n"
    assert add_column(query, "Host_Name", "h") == query + "| alter Host_Name = h\n"


def test_commented_out_stages_are_not_stages():
    query = "dataset = x\n// | comp count() as n by a\n/* | fields a */\n| filter a = 1\n"
    assert add_column(query, "Host_Name", "h") == query + "| alter Host_Name = h\n"


@pytest.mark.parametrize(
    "query",
    [
        "dataset = x | comp count() as n by a | fields a, n",
        "dataset = x | comp count() as n by a | comp sum(n) as total",
        "dataset = x | fields a, b | comp count() as n by a",
    ],
)
def test_a_query_that_replaces_its_columns_twice_is_refused(query):
    with pytest.raises(XqlEditError, match="change it by hand"):
        add_column(query, "Host_Name", "h")


def test_a_column_the_query_already_ends_with_is_refused():
    with pytest.raises(XqlEditError, match="already ends with a column named WHO"):
        add_column(FIELDS, "WHO", "identity_name")


def test_fields_minus_and_fields_star_do_not_replace_the_columns():
    query = "dataset = x | fields - secret | fields *\n"
    assert add_column(query, "Host_Name", "h") == query + "| alter Host_Name = h\n"


def test_a_fields_star_stage_names_columns_the_query_ends_with():
    """`fields a, b, *` orders a and b first and keeps everything else: a and b
    are columns the query ends with, and the source's columns survive too."""
    query = "dataset = x | fields _time, user_name, email as mail, * | alter h = 1"
    columns, replaced, dropped = output_columns(query)
    assert columns == ["_time", "user_name", "mail", "h"] and not replaced
    assert output_columns("dataset = x | fields - a | fields a, *") == (["a"], False, set())
