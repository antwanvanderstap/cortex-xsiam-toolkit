"""Unit tests that need no live tenant — they exercise config + auth logic."""

from __future__ import annotations

import textwrap

import pytest

from xsoar_dev.auth import auth_headers
from xsoar_dev.config import Profile, load_profile, tenant_url_warning


def _write_creds(tmp_path, monkeypatch):
    creds = tmp_path / "credentials.yaml"
    creds.write_text(
        textwrap.dedent(
            """
            default:
              base_url: "https://api-acme.xdr.us.paloaltonetworks.com/"
              api_key: "abc123def456"
              api_key_id: 42
              auth_type: "advanced"
            standardprofile:
              base_url: "https://api-acme.xdr.us.paloaltonetworks.com"
              api_key: "plainkey"
              api_key_id: 7
              auth_type: "standard"
            """
        )
    )
    monkeypatch.setenv("XSOAR_CONFIG_DIR", str(tmp_path))
    return creds


def test_load_default_profile(tmp_path, monkeypatch):
    _write_creds(tmp_path, monkeypatch)
    p = load_profile()
    assert p.name == "default"
    assert p.api_key_id == "42"  # coerced to str
    assert p.public_api_url.endswith("paloaltonetworks.com")  # trailing slash stripped
    assert not p.public_api_url.endswith("/")


def test_missing_profile_raises(tmp_path, monkeypatch):
    _write_creds(tmp_path, monkeypatch)
    with pytest.raises(KeyError):
        load_profile("nope")


def test_placeholder_values_rejected():
    with pytest.raises(ValueError):
        Profile(name="x", base_url="REPLACE_ME", api_key="k", api_key_id="1")


def test_bad_auth_type_rejected():
    with pytest.raises(ValueError):
        Profile(name="x", base_url="https://h", api_key="k", api_key_id="1", auth_type="oops")


def test_advanced_auth_headers_are_hashed():
    p = Profile(name="x", base_url="https://h", api_key="secret", api_key_id="9")
    h = auth_headers(p)
    assert h["x-xdr-auth-id"] == "9"
    assert h["Authorization"] != "secret"  # raw key never sent
    assert len(h["Authorization"]) == 64  # sha256 hexdigest
    assert "x-xdr-nonce" in h and "x-xdr-timestamp" in h
    # nonce is per-call, so two calls differ
    assert auth_headers(p)["x-xdr-nonce"] != h["x-xdr-nonce"]


def test_standard_auth_sends_key_verbatim(tmp_path, monkeypatch):
    _write_creds(tmp_path, monkeypatch)
    p = load_profile("standardprofile")
    h = auth_headers(p)
    assert h["Authorization"] == "plainkey"
    assert "x-xdr-nonce" not in h


class TestTenantUrlWarning:
    """The base_url typo that presents as a proxy fault.

    Dropping the tenant name gives a host that does not exist, so it fails as
    broken DNS direct, or as `502 Bad Gateway` on CONNECT through a proxy —
    neither of which points at the URL.
    """

    def test_missing_tenant_segment_is_flagged(self):
        warning = tenant_url_warning("https://api.xdr.us.paloaltonetworks.com")
        assert warning is not None
        assert "tenant name is missing" in warning

    @pytest.mark.parametrize(
        "url",
        [
            "https://api-acme.xdr.us.paloaltonetworks.com",
            "https://api-acme.crtx.eu.paloaltonetworks.com",  # XSOAR 8
            "https://api-acme.xdr.us.paloaltonetworks.com/public_api/v1",
        ],
    )
    def test_valid_tenant_hosts_pass(self, url):
        assert tenant_url_warning(url) is None

    def test_non_cortex_hosts_are_not_second_guessed(self):
        # Self-hosted XSOAR 6 and lab instances are legitimately any hostname.
        assert tenant_url_warning("https://xsoar.internal.example") is None

    def test_bare_api_prefix_is_still_wrong(self):
        assert tenant_url_warning("https://api-.xdr.us.paloaltonetworks.com") is not None


class TestConnectionFields:
    """proxy / insecure / ca_bundle come from the profile and nowhere else."""

    def test_defaults_are_direct_and_verified(self):
        p = Profile(name="x", base_url="https://h", api_key="k", api_key_id="1")
        assert p.proxy is None
        assert p.insecure is False
        assert p.verify is True

    def test_loaded_from_yaml(self, tmp_path, monkeypatch):
        creds = tmp_path / "credentials.yaml"
        creds.write_text(
            textwrap.dedent(
                """
                default:
                  base_url: "https://api-acme.xdr.us.paloaltonetworks.com"
                  api_key: "abc123def456"
                  api_key_id: "42"
                  proxy: "http://zproxy.example.com:80"
                  insecure: true
                """
            )
        )
        monkeypatch.setenv("XSOAR_CONFIG_DIR", str(tmp_path))
        p = load_profile("default")
        assert p.proxy == "http://zproxy.example.com:80"
        assert p.insecure is True
        assert p.verify is False

    def test_absent_fields_stay_absent(self, tmp_path, monkeypatch):
        creds = tmp_path / "credentials.yaml"
        creds.write_text(
            textwrap.dedent(
                """
                default:
                  base_url: "https://api-acme.xdr.us.paloaltonetworks.com"
                  api_key: "abc123def456"
                  api_key_id: "42"
                """
            )
        )
        monkeypatch.setenv("XSOAR_CONFIG_DIR", str(tmp_path))
        p = load_profile("default")
        assert (p.proxy, p.insecure, p.ca_bundle) == (None, False, None)
