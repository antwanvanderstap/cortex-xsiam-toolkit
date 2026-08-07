"""Offline tests for how a profile's connection settings reach the client.

There are no CLI flags for proxy or TLS, so these tests are the whole story:
what `credentials.yaml` says is what the session does.
"""

from __future__ import annotations

import pytest

from xsoar_dev.cli import build_parser
from xsoar_dev.client import CortexClient, InsecureConnection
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
