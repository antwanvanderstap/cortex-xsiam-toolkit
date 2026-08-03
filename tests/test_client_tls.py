"""Offline tests for the TLS/proxy options on CortexClient and the CLI."""

from __future__ import annotations

import pytest

from xsoar_dev.cli import build_parser
from xsoar_dev.client import CortexClient, InsecureConnection
from xsoar_dev.config import Profile

PROFILE = Profile(name="x", base_url="https://h", api_key="k", api_key_id="1")


def test_verification_on_by_default():
    c = CortexClient(PROFILE)
    assert c._session.verify is True
    assert not c._session.proxies


def test_insecure_warns_and_disables_verification():
    with pytest.warns(InsecureConnection):
        c = CortexClient(PROFILE, verify=False)
    assert c._session.verify is False


def test_ca_bundle_path_is_used_verbatim(tmp_path):
    bundle = tmp_path / "ca.pem"
    bundle.write_text("")
    c = CortexClient(PROFILE, verify=str(bundle))
    assert c._session.verify == str(bundle)


def test_proxy_applies_to_both_schemes():
    c = CortexClient(PROFILE, proxy="http://127.0.0.1:8080")
    assert c._session.proxies == {
        "http": "http://127.0.0.1:8080",
        "https": "http://127.0.0.1:8080",
    }
    assert c._session.verify is True  # a proxy alone never weakens TLS


@pytest.mark.parametrize(
    ("argv", "insecure", "ca_bundle", "proxy"),
    [
        (["test"], False, None, None),
        (["test", "--insecure"], True, None, None),
        (["test", "-k"], True, None, None),
        (["test", "--ca-bundle", "/ca.pem"], False, "/ca.pem", None),
        (["test", "--proxy", "http://p:8080"], False, None, "http://p:8080"),
    ],
)
def test_cli_flags_parse(argv, insecure, ca_bundle, proxy):
    args = build_parser().parse_args(argv)
    assert (args.insecure, args.ca_bundle, args.proxy) == (insecure, ca_bundle, proxy)
