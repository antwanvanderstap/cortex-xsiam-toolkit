"""Offline tests for copy_issue.py.

The script creates issues on a tenant, so the tests are about what crosses,
what is named as left behind, and what it will not do: send without --commit,
copy a tenant onto itself, or call a 202 a success before the issue is found.
"""

from __future__ import annotations

import json

import copy_issue as ci
import pytest

from xsoar_dev.alert_fields import Catalog
from xsoar_dev.client import CortexApiError

SCHEMA = [
    {"field_name": f"xdm.issue.{k}", "field_pretty_name": k, "data_type": "TEXT"}
    for k in (
        "name",
        "description",
        "observation_time",
        "issue_domain",
        "category",
        "severity",
        "id",
        "assigned_to",
        "extended_description",
    )
] + [
    {"field_name": "xdm.source.host.hostname", "field_pretty_name": "Host", "data_type": "TEXT"},
    {"field_name": "Parse Benign", "field_pretty_name": "Parse Benign", "data_type": "boolean"},
    {"field_name": "Vault Name", "field_pretty_name": "Vault Name", "data_type": "shortText"},
]
FIELDS = [
    {
        "id": "incident_parsebenign",
        "cliName": "parsebenign",
        "name": "Parse Benign",
        "pretty_name": "Parse Benign",
        "type": "boolean",
    },
    {
        "id": "incident_vaultname",
        "cliName": "vaultname",
        "name": "Vault Name",
        "pretty_name": "Vault Name",
        "type": "shortText",
    },
    {
        "id": "incident_hiddenone",
        "cliName": "hiddenone",
        "name": "Hidden One",
        "pretty_name": "Hidden One",
        "type": "shortText",
    },
]
RECORD = {
    "id": "6056",
    "name": "Undeliverable mail",
    "description": "the body",
    "observation_time": "1790167307000",
    "domain": "Security",
    "category": "Other",
    "severity": "medium",
    "assigned_to": "someone@example.com",
    "extended_description": "",
    "status.progress": "NEW",
    "normalized_fields": {
        "xdm.source.host.hostname": "pc-1",
        "xdm.email.subject": "hi",
        "xdm.target.ipv4": None,
        "xdm.resolution_timer": {"runStatus": "ended"},
    },
    "custom_fields": {"parsebenign": True, "vaultname": "", "hiddenone": "x", "catchaphish": "y"},
}


class FakeTenant:
    """One tenant: its issues, its schema, its catalog, and what it was sent."""

    def __init__(self, issues=(), *, creates=True, fails_with=None):
        self.issues = {str(i["id"]): dict(i) for i in issues}
        self.creates = creates
        self.fails_with = fails_with
        self.posted = []
        self.next_id = 900

    def get(self, endpoint, params=None):
        return list(FIELDS)

    def post(self, endpoint, body):
        if endpoint == ci.SCHEMA_URI:
            return {"reply": {"DATA": SCHEMA}}
        if endpoint == ci.SEARCH_URI:
            flt = body["request_data"]["filters"][0]
            key = "external_id" if flt["field"] == "external_id" else "id"
            rows = [
                i for i in self.issues.values() if str(i.get(key)) in {str(v) for v in flt["value"]}
            ]
            return {"reply": {"DATA": rows, "TOTAL_COUNT": len(rows)}}
        if endpoint == ci.CREATE_URI:
            self.posted.append(body)
            if self.fails_with:
                raise CortexApiError(self.fails_with, "no", endpoint)
            issue = body["request_data"]["issue"]
            ext = f"ext-{self.next_id}"
            if self.creates:
                self.issues[str(self.next_id)] = {
                    **issue,
                    "id": str(self.next_id),
                    "external_id": ext,
                }
            self.next_id += 1
            return {"reply": {"external_id": ext, "detection_method": "API"}}
        raise AssertionError(endpoint)


@pytest.fixture
def run(monkeypatch, tmp_path):
    def _run(*argv, source=None, target=None, answer="6056"):
        tenants = {"xsiam_dev": source or FakeTenant([RECORD]), "default": target or FakeTenant()}
        urls = {"xsiam_dev": "https://dev.example", "default": "https://prod.example"}

        def profile(name):
            return type("P", (), {"name": name, "public_api_url": urls[name]})()

        monkeypatch.setattr(ci, "load_profile", profile)
        monkeypatch.setattr(ci, "CortexClient", lambda profile, timeout: tenants[profile.name])
        monkeypatch.setattr(ci, "OUTPUT_DIR", tmp_path / "out")
        monkeypatch.setattr(ci, "VERIFY_PAUSE", 0)
        monkeypatch.setattr("builtins.input", lambda prompt: answer)
        code = ci.main(["--from", "xsiam_dev", "--to", "default", *argv])
        return code, tenants["default"]

    return _run


def plan(**kwargs):
    return ci.build_plan(
        RECORD,
        {r["field_name"] for r in SCHEMA},
        Catalog.from_reply(FIELDS),
        source_name="xsiam_dev",
        **kwargs,
    )


def test_only_the_create_routes_fields_cross_and_the_rest_is_named():
    p = plan(provenance=False)
    assert p.issue == {
        "name": "Undeliverable mail",
        "description": "the body",
        "observation_time": 1790167307000,
        "issue_domain": "Security",
        "category": "Other",
        "severity": "MEDIUM",
    }
    assert "assigned_to" not in p.issue and "status.progress" not in p.issue


def test_normalized_fields_cross_by_name_where_the_target_schema_knows_them():
    p = plan()
    assert p.normalized == {"xdm.source.host.hostname": "pc-1"}
    assert ("xdm.resolution_timer", "the platform's own") in p.dropped
    assert ("xdm.email.subject", "not in the target's issue schema") in p.dropped


def test_custom_fields_are_translated_to_the_name_the_schema_uses():
    p = plan()
    assert p.custom == {"Parse Benign": True}
    assert p.translated == {"parsebenign": "Parse Benign"}
    reasons = dict(p.dropped)
    assert "create it first" in reasons["catchaphish"]
    assert "not in the target's issue schema" in reasons["hiddenone"]
    assert "vaultname" not in reasons  # empty: nothing to carry, nothing to report


def test_machine_keys_can_be_sent_instead():
    assert plan(custom_keys="machine").custom == {"parsebenign": True}


def test_provenance_prefix_overrides_and_drops():
    p = plan(
        prefix="[replay] ",
        overrides={"severity": "low"},
        drop={"xdm.source.host.hostname", "Parse Benign"},
    )
    assert p.issue["name"] == "[replay] Undeliverable mail"
    assert p.issue["description"].startswith("Recreated from xsiam_dev issue 6056 on ")
    assert p.issue["description"].endswith("\n\nthe body")
    assert p.issue["severity"] == "LOW"
    assert p.normalized == {} and p.custom == {}
    assert ("parsebenign", "dropped by --drop") in p.dropped


def test_a_missing_required_field_or_bad_severity_is_refused():
    with pytest.raises(ci.Refused, match="severity"):
        plan(overrides={"severity": "urgent"})
    bare = {**RECORD, "category": ""}
    with pytest.raises(ci.Refused, match="category"):
        ci.build_plan(
            bare, {r["field_name"] for r in SCHEMA}, Catalog.from_reply(FIELDS), source_name="dev"
        )


def test_a_dry_run_sends_nothing_and_prints_the_payload(run, capsys):
    code, target = run("--issue", "6056")
    assert code == 0 and target.posted == []
    out = capsys.readouterr().out
    assert (
        "dry run" in out
        and '"custom_fields"' in out
        and "parsebenign is written as 'Parse Benign'" in out
    )


def test_the_same_tenant_is_refused(run, monkeypatch, capsys):
    monkeypatch.setattr(
        ci,
        "load_profile",
        lambda name: type("P", (), {"name": name, "public_api_url": "https://one.example"})(),
    )
    assert ci.main(["--from", "xsiam_dev", "--to", "default", "--issue", "6056", "--commit"]) == 1
    assert "duplicate" in capsys.readouterr().err


def test_a_commit_creates_on_the_target_records_and_verifies(run, tmp_path, capsys):
    code, target = run("--issue", "6056", "--commit")
    assert code == 0
    ((body),) = target.posted
    assert body["request_data"]["issue"]["custom_fields"] == {"Parse Benign": True}
    assert "900" in target.issues
    out = capsys.readouterr().out
    assert "every field sent landed" in out
    (record,) = (tmp_path / "out").glob("issue_copy_default_*.json")
    assert json.loads(record.read_text())["replies"][0]["reply"]["external_id"] == "ext-900"
    assert oct(record.stat().st_mode)[-3:] == "600"


def test_a_production_looking_target_is_confirmed_by_the_issue_id(run):
    code, target = run("--issue", "6056", "--commit", answer="yes")
    assert code == 1 and target.posted == []


def test_a_202_that_never_becomes_an_issue_is_not_a_success(run, capsys):
    code, target = run("--issue", "6056", "--commit", target=FakeTenant(creates=False))
    assert code == 1 and len(target.posted) == 1
    assert "no issue with external id" in capsys.readouterr().out


def test_a_refused_create_stops_the_run_and_is_recorded(run, tmp_path, capsys):
    code, target = run(
        "--issue",
        "6056",
        "--issue",
        "6056",
        "--commit",
        target=FakeTenant(fails_with=400),
        answer="2",
    )
    assert code == 1 and len(target.posted) == 1
    assert "HTTP 400" in capsys.readouterr().out
    assert list((tmp_path / "out").glob("issue_copy_default_*.json"))
