"""Offline tests for the correlation-rule harness.

The harness exists to catch a guessed field name before anyone spends a tenant
round trip on it, so most of what is asserted here is that the field check
fires when it should and stays quiet when it should not. A checker that reports
a missing field on a correct query gets switched off, and then it catches
nothing at all.

The live push path is not covered: it has no tenant to run against. What is
covered is the payload it would send, which is the part that can be wrong
without a tenant telling you.
"""

from __future__ import annotations

import gzip
import json
from pathlib import Path

import pytest
import test_correlation as tc
import yaml

MINIMAL = {
    "name": "probe",
    "vendor": "fixture",
    "product": "gcp_audit",
    "query": 'dataset = $dataset | filter protoPayload.methodName = "x"',
    "scenarios": [
        {
            "name": "fires",
            "should_fire": True,
            "events": [{"protoPayload": {"methodName": "x"}}],
        },
        {
            "name": "does not fire",
            "should_fire": False,
            "events": [{"protoPayload": {"methodName": "y"}}],
        },
    ],
}


def write(tmp_path: Path, fixture: dict, name: str = "f.yaml") -> Path:
    path = tmp_path / name
    path.write_text(yaml.safe_dump(fixture), encoding="utf-8")
    return path


def levels(problems: list[tc.Problem], level: str) -> list[str]:
    return [p.message for p in problems if p.level == level]


# --------------------------------------------------------------------------
# Loading
# --------------------------------------------------------------------------


def test_loads_a_wellformed_fixture(tmp_path: Path) -> None:
    fixture = tc.load_fixture(write(tmp_path, MINIMAL))
    assert fixture.name == "probe"
    assert [s.should_fire for s in fixture.scenarios] == [True, False]


def test_unknown_keys_are_rejected(tmp_path: Path) -> None:
    """A misspelled key must not be silently ignored.

    `should_fire` typo'd into `shouldfire` would default the scenario to "must
    not fire", and a test that passes by not testing is worse than no test.
    """
    broken = {**MINIMAL, "targets": "raw"}
    with pytest.raises(tc.FixtureError, match="unknown key"):
        tc.load_fixture(write(tmp_path, broken))


def test_a_scenario_must_say_what_it_expects(tmp_path: Path) -> None:
    broken = {**MINIMAL, "scenarios": [{"name": "x", "events": [{"a": 1}]}]}
    with pytest.raises(tc.FixtureError, match="should_fire"):
        tc.load_fixture(write(tmp_path, broken))


def test_contradictory_expectations_are_rejected(tmp_path: Path) -> None:
    broken = {
        **MINIMAL,
        "scenarios": [{"name": "x", "should_fire": False, "expect_rows": 2, "events": [{"a": 1}]}],
    }
    with pytest.raises(tc.FixtureError, match="contradict"):
        tc.load_fixture(write(tmp_path, broken))


def test_events_can_come_from_an_ndjson_file(tmp_path: Path) -> None:
    (tmp_path / "events.ndjson").write_text(
        '{"protoPayload": {"methodName": "x"}}\n\n{"protoPayload": {"methodName": "y"}}\n',
        encoding="utf-8",
    )
    fixture = {
        **MINIMAL,
        "scenarios": [{"name": "x", "should_fire": True, "events_file": "events.ndjson"}],
    }
    loaded = tc.load_fixture(write(tmp_path, fixture))
    assert len(loaded.scenarios[0].events) == 2  # the blank line is skipped


def test_a_bad_ndjson_line_names_its_line_number(tmp_path: Path) -> None:
    (tmp_path / "events.ndjson").write_text('{"a": 1}\nnot json\n', encoding="utf-8")
    fixture = {
        **MINIMAL,
        "scenarios": [{"name": "x", "should_fire": True, "events_file": "events.ndjson"}],
    }
    with pytest.raises(tc.FixtureError, match=r"events\.ndjson:2"):
        tc.load_fixture(write(tmp_path, fixture))


# --------------------------------------------------------------------------
# The field check — the reason the harness exists
# --------------------------------------------------------------------------


def test_a_correct_query_reports_no_field_errors(tmp_path: Path) -> None:
    """The important half. False positives here make the tool useless."""
    fixture = tc.load_fixture(write(tmp_path, MINIMAL))
    assert levels(tc.check(fixture), "error") == []


def test_a_field_no_event_carries_is_an_error(tmp_path: Path) -> None:
    broken = {**MINIMAL, "query": 'dataset = $dataset | filter protoPayload.nope = "x"'}
    problems = levels(tc.check(tc.load_fixture(write(tmp_path, broken))), "error")
    assert any("protoPayload.nope" in m for m in problems)


def test_camel_and_snake_confusion_gets_a_hint(tmp_path: Path) -> None:
    broken = {**MINIMAL, "query": 'dataset = $dataset | filter protoPayload.method_name = "x"'}
    problems = levels(tc.check(tc.load_fixture(write(tmp_path, broken))), "error")
    assert any("did you mean protoPayload.methodName" in m for m in problems)


def test_dotted_values_inside_string_literals_are_not_fields(tmp_path: Path) -> None:
    """The check that makes the rest usable.

    GCP method names are dotted and always quoted. Without literal stripping,
    every real finding drowns in reports about `google.iam.admin.v1`.
    """
    fixture = {
        **MINIMAL,
        "query": (
            "dataset = $dataset | filter protoPayload.methodName = "
            '"google.iam.admin.v1.CreateServiceAccountKey"'
        ),
    }
    assert levels(tc.check(tc.load_fixture(write(tmp_path, fixture))), "error") == []


def test_list_elements_contribute_their_paths(tmp_path: Path) -> None:
    """`authorizationInfo` is a list of objects, and rules read into it."""
    fixture = {
        **MINIMAL,
        "query": "dataset = $dataset | filter protoPayload.authorizationInfo.granted = true",
        "scenarios": [
            {
                "name": "fires",
                "should_fire": True,
                "events": [
                    {"protoPayload": {"authorizationInfo": [{"granted": True, "permission": "p"}]}}
                ],
            }
        ],
    }
    assert levels(tc.check(tc.load_fixture(write(tmp_path, fixture))), "error") == []


def test_xdm_fields_in_a_raw_rule_are_an_error(tmp_path: Path) -> None:
    """Raw datasets carry no xdm fields, so the rule would never return a row."""
    broken = {
        **MINIMAL,
        "target": "raw",
        "query": 'dataset = $dataset | filter xdm.source.user.username = "x"',
    }
    problems = levels(tc.check(tc.load_fixture(write(tmp_path, broken))), "error")
    assert any("xdm" in m for m in problems)


def test_datamodel_target_says_it_cannot_check_offline(tmp_path: Path) -> None:
    fixture = {
        **MINIMAL,
        "target": "datamodel",
        "query": 'dataset = $dataset | filter xdm.source.user.username = "x"',
    }
    warnings = levels(tc.check(tc.load_fixture(write(tmp_path, fixture))), "warn")
    assert any("cannot be checked offline" in m for m in warnings)


# --------------------------------------------------------------------------
# Shape and isolation
# --------------------------------------------------------------------------


def test_a_query_without_the_dataset_token_is_rejected(tmp_path: Path) -> None:
    """Without $dataset the harness cannot redirect the rule off production."""
    broken = {**MINIMAL, "query": "dataset = google_cloud_logging_raw | limit 5"}
    problems = levels(tc.check(tc.load_fixture(write(tmp_path, broken))), "error")
    assert any("$dataset" in m for m in problems)


def test_each_scenario_gets_its_own_dataset(tmp_path: Path) -> None:
    """Shared datasets would let a benign scenario match the positive events."""
    fixture = tc.load_fixture(write(tmp_path, MINIMAL))
    names = {fixture.dataset_for(s) for s in fixture.scenarios}
    assert len(names) == len(fixture.scenarios)
    assert all(name.endswith("_raw") for name in names)


def test_scenarios_that_truncate_alike_are_rejected(tmp_path: Path) -> None:
    """Truncation is what makes this possible, so the harness checks for it."""
    prefix = "a" * tc.SLUG_MAX
    broken = {
        **MINIMAL,
        "scenarios": [
            {"name": f"{prefix} one", "should_fire": True, "events": [{"a": 1}]},
            {"name": f"{prefix} two", "should_fire": False, "events": [{"a": 1}]},
        ],
    }
    problems = levels(tc.check(tc.load_fixture(write(tmp_path, broken))), "error")
    assert any("share a dataset" in m for m in problems)


def test_a_fixture_with_no_benign_scenario_warns(tmp_path: Path) -> None:
    fixture = {**MINIMAL, "scenarios": [MINIMAL["scenarios"][0]]}
    warnings = levels(tc.check(tc.load_fixture(write(tmp_path, fixture))), "warn")
    assert any("false positive" in m for m in warnings)


def test_vendor_must_be_lower_snake_case(tmp_path: Path) -> None:
    broken = {**MINIMAL, "vendor": "Fixture-1"}
    problems = levels(tc.check(tc.load_fixture(write(tmp_path, broken))), "error")
    assert any("snake case" in m for m in problems)


# --------------------------------------------------------------------------
# Time, and the payload
# --------------------------------------------------------------------------


def test_spread_timestamps_warn_on_a_time_dependent_query(tmp_path: Path) -> None:
    """_time is assigned at ingest, so the spread the fixture describes is lost."""
    fixture = {
        **MINIMAL,
        "query": "dataset = $dataset | bin _time span=10m | comp count() by _time",
        "scenarios": [
            {
                "name": "burst",
                "should_fire": True,
                "events": [
                    {"timestamp": "2026-08-13T09:00:00Z"},
                    {"timestamp": "2026-08-13T10:00:00Z"},
                ],
            }
        ],
    }
    warnings = levels(tc.check(tc.load_fixture(write(tmp_path, fixture))), "warn")
    assert any("assigned at ingest" in m for m in warnings)


def test_no_time_warning_when_the_query_does_not_use_time(tmp_path: Path) -> None:
    fixture = tc.load_fixture(write(tmp_path, MINIMAL))
    assert not any("ingest" in m for m in levels(tc.check(fixture), "warn"))


def test_the_payload_is_gzipped_ndjson(tmp_path: Path) -> None:
    """One JSON object per line, gzipped — what logs/v1/xsiam accepts."""
    events = [{"a": 1}, {"b": 2}]
    lines = gzip.decompress(tc.payload(events)).decode("utf-8").splitlines()
    assert [json.loads(line) for line in lines] == events


def test_the_query_resolves_the_dataset_token(tmp_path: Path) -> None:
    fixture = tc.load_fixture(write(tmp_path, MINIMAL))
    rendered = fixture.render("fixture_gcp_audit_fires_raw")
    assert tc.DATASET_TOKEN not in rendered
    assert "dataset = fixture_gcp_audit_fires_raw" in rendered


# --------------------------------------------------------------------------
# The shipped example, and the CLI
# --------------------------------------------------------------------------


def test_the_shipped_gcp_fixture_is_clean() -> None:
    """The worked example is the format's documentation; it has to pass."""
    path = Path(__file__).resolve().parent.parent / "rule_creator" / "fixtures"
    fixtures = list(path.glob("*.yaml"))
    assert fixtures, f"no fixtures in {path}"
    for fixture_path in fixtures:
        fixture = tc.load_fixture(fixture_path)
        assert levels(tc.check(fixture), "error") == [], fixture_path


def test_a_dry_run_sends_nothing_and_succeeds(tmp_path: Path, capsys) -> None:
    path = write(tmp_path, MINIMAL)
    assert tc.main([str(path)]) == 0
    assert "nothing was sent" in capsys.readouterr().out


def test_a_dry_run_fails_on_an_error(tmp_path: Path) -> None:
    broken = {**MINIMAL, "query": 'dataset = $dataset | filter protoPayload.nope = "x"'}
    assert tc.main([str(write(tmp_path, broken))]) == 1


def test_strict_promotes_warnings_to_failure(tmp_path: Path) -> None:
    fixture = {**MINIMAL, "scenarios": [MINIMAL["scenarios"][0]]}
    path = write(tmp_path, fixture)
    assert tc.main([str(path)]) == 0
    assert tc.main([str(path), "--strict"]) == 1


def test_a_directory_runs_every_fixture(tmp_path: Path, capsys) -> None:
    write(tmp_path, MINIMAL, "one.yaml")
    write(tmp_path, {**MINIMAL, "name": "second"}, "two.yaml")
    assert tc.main([str(tmp_path)]) == 0
    assert capsys.readouterr().out.count("ready for --live") == 2
