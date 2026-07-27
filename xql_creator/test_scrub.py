"""Redaction tests. Every literal here is synthetic.

The tests that matter are the fail-closed ones: substitution missing something
is expected and survivable, but `verify()` letting it through is not.
"""

from __future__ import annotations

import pytest

from xql_creator.scrub import RedactionFailure, Scrubber
from xql_creator.vault import Vault

POLICY_DENY = {
    "ORG": ["Acme Financial", "Acme"],
    "PERSON": ["Jane Doe"],
    "APP": ["Acme Intranet", "TimeTrack"],
    "PROJECT": ["Detection Content", "DCP"],
}

SAMPLE = """
DCP-4127  Correlation rule not firing for Acme Intranet logons
Reporter: Jane Doe (jdoe@acmefinancial.com)
Affected host: prdwks0147.corp.acme.local
Acme Financial SOC escalated this at 02:14.
Source IP 10.4.19.203, MAC 00:1B:44:11:3A:B7
"""


@pytest.fixture
def scrubber(tmp_path):
    """A counter-mode scrubber, so tokens are deterministic across runs.

    counter mode also avoids touching the macOS Keychain, which hmac mode does.
    """
    vault = Vault(mode="counter", state_dir=tmp_path)
    return Scrubber(vault, denylist=POLICY_DENY, use_ner=False)


def test_scrub_removes_every_denylisted_literal(scrubber):
    clean, _ = scrubber.scrub(SAMPLE)
    for literals in POLICY_DENY.values():
        for lit in literals:
            assert lit.lower() not in clean.lower(), f"{lit!r} survived scrubbing"


def test_scrub_removes_structured_identifiers(scrubber):
    clean, _ = scrubber.scrub(SAMPLE)
    for identifier in (
        "prdwks0147",
        "jdoe@acmefinancial.com",
        "10.4.19.203",
        "00:1B:44:11:3A:B7",
        "DCP-4127",
    ):
        assert identifier not in clean, f"{identifier!r} survived scrubbing"


def test_scrub_report_counts_redactions(scrubber):
    _, report = scrubber.scrub(SAMPLE)
    assert report.render()  # renders without raising
    assert report.chars_out > 0


def test_rehydrate_round_trips_a_token(scrubber):
    """Claude's reply comes back with tokens; they must map to real values."""
    host = "prdwks0147.corp.acme.local"
    token = scrubber.vault.tokenize("HOST", host)
    reply = f"The issue on <{token}> should be closed."
    assert scrubber.vault.rehydrate(reply) == f"The issue on {host} should be closed."


def test_tokens_are_stable_within_a_session(scrubber):
    host = "prdwks0147.corp.acme.local"
    assert scrubber.vault.tokenize("HOST", host) == scrubber.vault.tokenize("HOST", host)


def test_verify_passes_on_clean_text(scrubber):
    scrubber.verify("Nothing identifying here, just <HOST_001> and <ORG_002>.")


@pytest.mark.parametrize(
    "evasion",
    [
        "Acme",  # plain
        "A c m e",  # OCR-style letter spacing
        "a-c-m-e",  # punctuation separated
        "A.C.M.E.",  # dotted
        "ACME",  # case
        "acme",
    ],
)
def test_verify_fails_closed_on_normalization_evasion(scrubber, evasion):
    """The whole point of layer 4: folded matching, not literal matching."""
    with pytest.raises(RedactionFailure):
        scrubber.verify(f"Nothing to see here except {evasion} in disguise")


@pytest.mark.parametrize(
    "secret",
    [
        "AKIAIOSFODNN7EXAMPLE",
        "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dBjftJeZ4CVPmB92K27uhbUJU1p1r_wW1gFWFOEjXk",
        "Authorization: Bearer abcdefghijklmnopqrstuvwxyz0123456789",
        "123-45-6789",
    ],
)
def test_verify_fails_closed_on_credentials_and_pii(scrubber, secret):
    with pytest.raises(RedactionFailure):
        scrubber.verify(f"leftover: {secret}")


def test_scrubbed_output_always_passes_its_own_verify(scrubber):
    """scrub() calls verify() internally — this asserts it stays that way."""
    clean, _ = scrubber.scrub(SAMPLE)
    scrubber.verify(clean)


def test_residual_risk_is_advisory_not_blocking(scrubber):
    clean, _ = scrubber.scrub(SAMPLE)
    assert isinstance(scrubber.residual_risk(clean), list)
