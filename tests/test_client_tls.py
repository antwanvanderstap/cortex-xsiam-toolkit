"""Offline tests for how a profile's connection settings reach the client.

There are no CLI flags for proxy or TLS, so these tests are the whole story:
what `credentials.yaml` says is what the session does.
"""

from __future__ import annotations

import pytest

from xsoar_dev.cli import build_parser
from xsoar_dev.client import CortexApiError, CortexClient, InsecureConnection
from xsoar_dev.config import Profile

BASE = {"name": "x", "base_url": "https://h", "api_key": "k", "api_key_id": "1"}


def profile(**overrides) -> Profile:
    return Profile(**{**BASE, **overrides})


class TestTls:
    def test_verification_on_by_default(self):
        c = CortexClient(profile())
        assert c._session.verify is True
        assert not c._session.proxies

    def test_insecure_warns_and_disables_verification(self):
        with pytest.warns(InsecureConnection):
            c = CortexClient(profile(insecure=True))
        assert c._session.verify is False

    def test_ca_bundle_path_is_used_verbatim(self):
        c = CortexClient(profile(ca_bundle="/ca.pem"))
        assert c._session.verify == "/ca.pem"

    def test_ca_bundle_outranks_insecure(self):
        # Setting both is a contradiction; resolving it towards checking is
        # the only safe reading.
        p = profile(ca_bundle="/ca.pem", insecure=True)
        assert p.verify == "/ca.pem"
        c = CortexClient(p)
        assert c._session.verify == "/ca.pem"

    def test_insecure_must_be_a_boolean(self):
        # `insecure: "false"` in YAML is a non-empty string, i.e. truthy —
        # silently disabling TLS because of a stray pair of quotes.
        with pytest.raises(ValueError, match="must be true or false"):
            profile(insecure="false")


class TestProxy:
    def test_proxy_applies_to_both_schemes(self):
        c = CortexClient(profile(proxy="http://127.0.0.1:8080"))
        assert c._session.proxies == {
            "http": "http://127.0.0.1:8080",
            "https": "http://127.0.0.1:8080",
        }
        assert c._session.verify is True  # a proxy alone never weakens TLS

    def test_proxy_without_a_scheme_is_rejected(self):
        # requests silently ignores a schemeless proxy, so the connection goes
        # direct and the failure looks like anything but a config error.
        with pytest.raises(ValueError, match="needs a scheme"):
            profile(proxy="zproxy.example.com:80")

    def test_empty_proxy_is_treated_as_unset(self):
        assert profile(proxy=None).proxy is None
        assert not CortexClient(profile())._session.proxies


class TestCliSurface:
    """The flags are gone on purpose; this pins that down."""

    def test_only_two_subcommands(self):
        args = build_parser().parse_args(["test"])
        assert args.command == "test"
        assert not hasattr(args, "insecure")
        assert not hasattr(args, "proxy")
        assert not hasattr(args, "ca_bundle")

    @pytest.mark.parametrize("flag", ["--insecure", "--proxy", "--ca-bundle", "--auto-proxy"])
    def test_removed_flags_are_rejected(self, flag):
        with pytest.raises(SystemExit):
            build_parser().parse_args(["test", flag])

    def test_profile_is_global_and_precedes_the_subcommand(self):
        assert build_parser().parse_args(["-p", "prod", "test"]).profile == "prod"
        with pytest.raises(SystemExit):
            build_parser().parse_args(["test", "-p", "prod"])


class TestHealthCheck:
    """The probe must not be an expensive query.

    Found live: `alerts/get_alerts` with `limit: 1` did not answer within 90s
    on a production tenant, because the limit bounds the result rather than the
    search. The client reported "could not reach tenant" for a tenant that was
    reachable and healthy — which sends you to debug the network.
    """

    def test_probe_is_not_an_alerts_query(self):
        from xsoar_dev.client import HEALTH_ENDPOINT

        assert "alerts" not in HEALTH_ENDPOINT
        assert HEALTH_ENDPOINT == "/public_api/v1/distributions/get_versions"

    def test_calls_the_probe_endpoint(self, monkeypatch):
        called = {}
        client = CortexClient(profile())
        monkeypatch.setattr(
            client, "post", lambda endpoint, payload=None: called.setdefault("ep", endpoint) or {}
        )
        assert client.health_check() is True
        assert called["ep"] == "/public_api/v1/distributions/get_versions"

    def test_403_counts_as_reachable_and_authenticated(self, monkeypatch):
        # Being refused an endpoint proves you were identified in order to be
        # refused, which is exactly what the probe asks.
        client = CortexClient(profile())

        def refuse(endpoint, payload=None):
            raise CortexApiError(403, '{"reply":{"err_code":403}}', endpoint)

        monkeypatch.setattr(client, "post", refuse)
        assert client.health_check() is True

    @pytest.mark.parametrize("status", [401, 404, 500])
    def test_other_errors_still_raise(self, monkeypatch, status):
        client = CortexClient(profile())

        def fail(endpoint, payload=None):
            raise CortexApiError(status, "boom", endpoint)

        monkeypatch.setattr(client, "post", fail)
        with pytest.raises(CortexApiError):
            client.health_check()


class TestXsoarClientAuth:
    """The demisto-py client has to be handed the key under the right name.

    `api_key=` sends the key verbatim; `advanced_api_key=` makes demisto-py hash
    (key + nonce + timestamp) per request, which is what auth.py does for
    CortexClient. Handing an advanced key over as `api_key` is answered by the
    tenant with 401 "Public API request unauthorized" on every endpoint — found
    live, and it reads as missing permissions or as the XSOAR API not being
    available on the tenant. It is neither, and nothing about the error says so.
    """

    def configure_args(self, monkeypatch, **overrides) -> dict:
        import sys
        import types

        captured: dict = {}
        fake = types.ModuleType("demisto_client")
        fake.configure = lambda **kwargs: captured.update(kwargs)
        monkeypatch.setitem(sys.modules, "demisto_client", fake)
        monkeypatch.setattr("xsoar_dev.client.load_profile", lambda name: profile(**overrides))
        from xsoar_dev.client import xsoar_client

        xsoar_client()
        return captured

    def test_advanced_auth_uses_the_signing_key_argument(self, monkeypatch):
        args = self.configure_args(monkeypatch, auth_type="advanced")
        assert args["advanced_api_key"] == "k"
        assert "api_key" not in args

    def test_standard_auth_sends_the_key_verbatim(self, monkeypatch):
        args = self.configure_args(monkeypatch, auth_type="standard")
        assert args["api_key"] == "k"
        assert "advanced_api_key" not in args

    def test_the_auth_id_is_passed_either_way(self, monkeypatch):
        assert self.configure_args(monkeypatch)["auth_id"] == "1"
