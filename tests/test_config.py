"""Unit tests that need no live tenant — they exercise config + auth logic."""

from __future__ import annotations

import textwrap

import pytest

from xsoar_dev.auth import auth_headers
from xsoar_dev.config import Profile, load_profile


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
