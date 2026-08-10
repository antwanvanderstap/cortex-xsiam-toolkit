"""Round-trip tests: does the lab tenant accept what the real client sends?

These are the tests that make the lab worth having. `mock_xsiam` implements
the advanced-auth check from the published scheme rather than by calling
:func:`xsoar_dev.auth.auth_headers`, so agreement between the two here is
evidence that the client builds correct headers — not a function agreeing with
itself. A change that breaks either side fails this file.
"""

from __future__ import annotations

import time

import pytest
from mock_xsiam import LabTenant, alerts_reply, error_body

from xsoar_dev.auth import auth_headers
from xsoar_dev.config import Profile

KEY = "labkey_example_" + "a1b2c3d4e5f6" * 4
KEY_ID = "42"


def profile(**overrides) -> Profile:
    base = {
        "name": "lab",
        "base_url": "https://127.0.0.1:8443",
        "api_key": KEY,
        "api_key_id": KEY_ID,
    }
    return Profile(**{**base, **overrides})


def tenant(**overrides) -> LabTenant:
    return LabTenant(api_key=KEY, api_key_id=KEY_ID, **overrides)


class TestAdvancedAuthRoundTrip:
    def test_client_headers_are_accepted(self):
        ok, reason = tenant().authenticate(auth_headers(profile()))
        assert ok, reason

    def test_wrong_key_is_rejected(self):
        headers = auth_headers(profile(api_key="labkey_" + "0" * 60))
        ok, reason = tenant().authenticate(headers)
        assert not ok
        assert "hash mismatch" in reason

    def test_wrong_key_id_is_rejected(self):
        ok, reason = tenant().authenticate(auth_headers(profile(api_key_id="99")))
        assert not ok
        assert "auth id" in reason

    def test_standard_headers_rejected_by_an_advanced_tenant(self):
        # The 401 people actually hit: key created as one type, profile says
        # the other. A bare "401" never explains it, so the reason must.
        headers = auth_headers(profile(auth_type="standard"))
        ok, reason = tenant().authenticate(headers)
        assert not ok
        assert "auth_type mismatch" in reason
        assert "expects advanced" in reason

    def test_tampering_with_the_nonce_is_rejected(self):
        headers = auth_headers(profile())
        headers["x-xdr-nonce"] = "x" + headers["x-xdr-nonce"][1:]
        ok, _ = tenant().authenticate(headers)
        assert not ok

    def test_replayed_timestamp_outside_the_window_is_rejected(self):
        headers = auth_headers(profile())
        stale = int(time.time() * 1000) + 3_600_000  # an hour of clock skew
        ok, reason = tenant(max_skew_seconds=300).authenticate(headers, now_ms=stale)
        assert not ok
        assert "out (limit 300s)" in reason

    def test_a_clock_within_tolerance_still_authenticates(self):
        headers = auth_headers(profile())
        nearly = int(time.time() * 1000) + 60_000  # a minute out
        ok, reason = tenant(max_skew_seconds=300).authenticate(headers, now_ms=nearly)
        assert ok, reason

    def test_non_numeric_timestamp_is_rejected_not_crashed(self):
        headers = auth_headers(profile())
        headers["x-xdr-timestamp"] = "not-a-number"
        ok, reason = tenant().authenticate(headers)
        assert not ok
        assert "not an integer" in reason


class TestStandardAuthRoundTrip:
    def test_client_headers_are_accepted(self):
        headers = auth_headers(profile(auth_type="standard"))
        ok, reason = tenant(auth_type="standard").authenticate(headers)
        assert ok, reason

    def test_wrong_key_is_rejected(self):
        headers = auth_headers(profile(auth_type="standard", api_key="nope-nope-nope"))
        ok, reason = tenant(auth_type="standard").authenticate(headers)
        assert not ok
        assert "key mismatch" in reason

    def test_advanced_headers_rejected_by_a_standard_tenant(self):
        # The same mismatch from the other side; it must be named here too.
        headers = auth_headers(profile(auth_type="advanced"))
        ok, reason = tenant(auth_type="standard").authenticate(headers)
        assert not ok
        assert "auth_type mismatch" in reason
        assert "expects standard" in reason


class TestMissingHeaders:
    @pytest.mark.parametrize("drop", ["Authorization", "x-xdr-auth-id"])
    def test_absent_credentials_are_rejected(self, drop):
        headers = auth_headers(profile())
        del headers[drop]
        ok, reason = tenant().authenticate(headers)
        assert not ok
        assert "missing" in reason

    @pytest.mark.parametrize("drop", ["x-xdr-nonce", "x-xdr-timestamp"])
    def test_advanced_auth_needs_its_extra_headers(self, drop):
        headers = auth_headers(profile())
        del headers[drop]
        ok, reason = tenant().authenticate(headers)
        assert not ok
        assert "auth_type mismatch" in reason


class TestResponseShapes:
    def test_error_matches_the_cortex_envelope(self):
        # CortexApiError surfaces the body verbatim, so the text a lab failure
        # produces should read like the text a real one produces.
        body = error_body(401, "Unauthorized access.")
        assert set(body["reply"]) == {"err_code", "err_msg", "err_extra"}

    def test_alerts_reply_counts_match_its_contents(self):
        reply = alerts_reply(3)["reply"]
        assert reply["total_count"] == reply["result_count"] == len(reply["alerts"]) == 3

    def test_zero_limit_is_not_an_error(self):
        assert alerts_reply(0)["reply"]["alerts"] == []


class TestModes:
    def test_unknown_mode_is_rejected(self):
        with pytest.raises(ValueError, match="unknown mode"):
            tenant().set_mode("catastrophe")

    def test_known_mode_sticks(self):
        t = tenant()
        t.set_mode("403")
        assert t.mode == "403"
