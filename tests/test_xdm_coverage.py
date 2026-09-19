"""Offline tests for the XDM coverage survey.

What it writes is read by the audit as fact: "this dataset fills this path".
So the three states must not be confused — an unmodelled dataset, a quiet one
and a modelled one that leaves a field empty each call for different work — and
a path that never appears in a row must read as empty, not as missing data.
"""

from __future__ import annotations

import argparse
from types import SimpleNamespace

import xdm_coverage as xc

PATHS = ["xdm.source.ipv4", "xdm.source.user.username"]
ARGS = argparse.Namespace(sample=200, wait=1)
FAMILIES = [
    {"name": "endpoint", "match": ["preset:xdr_*"], "columns": {"Host Name": "agent_hostname"}},
    {
        "name": "xdm",
        "match": ["datamodel:*"],
        "columns": {"Local IP": "xdm.source.ipv4", "Odd": "not_an_xdm_path"},
    },
]


def rule(rule_id, query):
    return {"rule_id": rule_id, "action": "ALERTS", "xql_query": query}


def test_the_universal_fields_are_the_xdm_paths_of_the_datamodel_entry():
    assert xc.universal_fields(FAMILIES) == {"Local IP": "xdm.source.ipv4"}
    assert xc.universal_fields(FAMILIES[:1]) == {}


def test_the_datasets_surveyed_are_the_ones_rules_read_most_read_first():
    rules = [
        rule(1, "dataset = okta_sso_raw | limit 1"),
        rule(2, "config case_sensitive = false | dataset = okta_sso_raw"),
        rule(3, "datamodel dataset = zscaler_raw"),
        rule(4, "preset = xdr_process"),
        rule(5, "dataset = xdr_data"),
    ]
    assert xc.datasets_rules_read(rules).most_common() == [("okta_sso_raw", 2), ("zscaler_raw", 1)]


def test_the_query_reads_the_dataset_through_the_datamodel():
    assert xc.coverage_query("okta_sso_raw", PATHS, 50).splitlines() == [
        "datamodel dataset = okta_sso_raw",
        "| fields xdm.source.ipv4, xdm.source.user.username",
        "| limit 50",
    ]


def test_a_share_is_of_the_rows_sampled_and_an_empty_value_is_not_a_value():
    rows = [
        {"xdm.source.ipv4": "10.0.0.1", "xdm.source.user.username": ""},
        {"xdm.source.ipv4": None, "xdm.source.user.username": []},
    ]
    assert xc.populated(rows, PATHS) == {"xdm.source.ipv4": 0.5, "xdm.source.user.username": 0.0}
    assert xc.populated([], PATHS) == {"xdm.source.ipv4": 0.0, "xdm.source.user.username": 0.0}


def answers(monkeypatch, datamodel_rows, raw_rows):
    asked = []

    def fake(client, query, **kwargs):
        asked.append(query)
        rows = datamodel_rows if query.startswith("datamodel") else raw_rows
        return SimpleNamespace(rows=rows, cost=0.01)

    monkeypatch.setattr(xc, "run_query", fake)
    return asked


def test_rows_from_the_datamodel_mean_modelled_and_no_second_query(monkeypatch):
    asked = answers(monkeypatch, [{"xdm.source.ipv4": "10.0.0.1"}], [])
    found = xc.measure(None, "okta_sso_raw", PATHS, (0, 1), ARGS)
    assert (found["state"], found["sampled"], len(asked)) == (xc.MODELLED, 1, 1)
    assert found["populated"] == {"xdm.source.ipv4": 1.0, "xdm.source.user.username": 0.0}


def test_raw_rows_without_datamodel_rows_mean_not_modelled(monkeypatch):
    answers(monkeypatch, [], [{"anything": 1}])
    found = xc.measure(None, "okta_sso_raw", PATHS, (0, 1), ARGS)
    assert (found["state"], found["cost"]) == (xc.NOT_MODELLED, 0.02)


def test_nothing_either_way_means_no_data_not_not_modelled(monkeypatch):
    answers(monkeypatch, [], [])
    assert xc.measure(None, "okta_sso_raw", PATHS, (0, 1), ARGS)["state"] == xc.NO_DATA


def test_a_query_the_tenant_refuses_is_recorded_and_the_survey_goes_on(monkeypatch):
    def refuse(*args, **kwargs):
        raise xc.XqlError("dataset not found")

    monkeypatch.setattr(xc, "run_query", refuse)
    found = xc.measure(None, "gone_raw", PATHS, (0, 1), ARGS)
    assert found["state"] == xc.FAILED and "dataset not found" in found["error"]
