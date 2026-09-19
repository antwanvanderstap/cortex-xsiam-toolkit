"""Offline tests for create_alert_fields.py.

The script changes tenant-wide content whose machine name is permanent, so the
tests are about what it will not do: send without --commit, touch a name that
is taken, or call a 200 a success when the catalog disagrees.
"""

from __future__ import annotations

import create_alert_fields as caf
import pytest

from xsoar_dev.client import CortexApiError


def existing(cli, name, **extra):
    return {"id": f"incident_{cli}", "cliName": cli, "name": name, "type": "shortText", **extra}


class FakeClient:
    """The catalog, and a write route that stores what it is sent — or does not."""

    def __init__(self, fields, *, stores=True, fails_with=None):
        self.fields = list(fields)
        self.stores = stores
        self.fails_with = fails_with
        self.posted = []

    def get(self, endpoint, params=None):
        return list(self.fields)

    def post_json(self, endpoint, body):
        if self.fails_with:
            raise CortexApiError(self.fails_with, "no", endpoint)
        self.posted.append((endpoint, body))
        if self.stores:
            self.fields.append(body)
        return body


@pytest.fixture
def run(monkeypatch, tmp_path):
    def _run(client, *argv, profile="dev"):
        profile_obj = type("P", (), {"name": profile, "public_api_url": "https://t.example"})()
        monkeypatch.setattr(caf, "load_profile", lambda name: profile_obj)
        monkeypatch.setattr(caf, "CortexClient", lambda profile, timeout: client)
        monkeypatch.setattr(caf, "OUTPUT_DIR", tmp_path / "out")
        return caf.main(list(argv))

    return _run


@pytest.fixture
def convention(tmp_path):
    path = tmp_path / "convention.yaml"
    path.write_text(
        "mandatory:\n"
        "  - User name\n"
        "  - agent_hostname\n"
        "  - field: Vault Name\n"
        "    description: the safe\n"
        "  - field: Local Host\n"
        "    type: multiSelect\n"
    )
    return path


TENANT = [existing("username", "User name"), existing("secret", "Hidden One", hidden=True)]


def test_a_dry_run_sends_nothing(run, convention, capsys):
    client = FakeClient(TENANT)
    assert run(client, "--convention", str(convention)) == 0
    assert client.posted == []
    assert "dry run" in capsys.readouterr().out


def test_only_what_the_tenant_lacks_is_created(run, convention):
    client = FakeClient(TENANT)
    assert run(client, "--convention", str(convention), "--commit") == 0
    sent = {body["cliName"]: body for _endpoint, body in client.posted}
    assert set(sent) == {"vaultname", "localhost"}
    assert sent["vaultname"]["description"] == "the safe"
    assert sent["localhost"]["type"] == "multiSelect"
    assert all(endpoint == "/xsoar/public/v1/incidentfield" for endpoint, _ in client.posted)


def test_a_hidden_field_still_holds_its_name(run):
    client = FakeClient(TENANT)
    assert run(client, "--field", "hidden one", "--commit") == 0
    assert client.posted == []


def test_an_accepted_request_that_did_not_take_is_a_failure(run, capsys):
    client = FakeClient(TENANT, stores=False)
    assert run(client, "--field", "Vault Name", "--commit") == 1
    assert "not in the catalog" in capsys.readouterr().out


def test_a_refusal_is_named_and_stops_the_run(run, capsys):
    client = FakeClient(TENANT, fails_with=403)
    assert run(client, "--field", "Vault Name", "--field", "Local Host", "--commit") == 1
    assert "role" in capsys.readouterr().err


def test_a_production_looking_profile_is_confirmed_by_count(run, monkeypatch):
    client = FakeClient(TENANT)
    monkeypatch.setattr("builtins.input", lambda prompt: "yes")
    assert run(client, "--field", "Vault Name", "--commit", profile="default") == 1
    assert client.posted == []
    monkeypatch.setattr("builtins.input", lambda prompt: "1")
    assert run(client, "--field", "Vault Name", "--commit", profile="default") == 0
    assert len(client.posted) == 1
