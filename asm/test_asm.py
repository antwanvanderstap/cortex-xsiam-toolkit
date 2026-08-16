"""Offline tests for the ASM package.

Every case here is one where a wrong answer is *quiet* — the run succeeds, the
output looks like a result, and the number is wrong:

* a filter written as a string instead of an enum, which returns zero ASM
  alerts on a tenant that has thousands;
* a paged rule pull that reaches ``total_count`` records while covering only
  half the rules, because the endpoint's ordering is unstable;
* an ASM export written somewhere inside the working tree.

None of them need a tenant, so none of them are skipped when you have no key.
"""

from __future__ import annotations

import json

import pytest

from asm.alerts import (
    asm_filter,
    join_rules,
    list_query,
    severity_filter,
    summary_query,
    trend_query,
)
from asm.cli import cmd_alerts, parse_args
from asm.output import DEFAULT_OUT, safe_output_dir, write_csv, write_json
from asm.rules import SORT, RulePagingError, diff_rules, fetch_rules, summarise_rules

# --------------------------------------------------------------------------
# The ENUM trap
# --------------------------------------------------------------------------


def test_asm_filter_uses_enum_not_a_string():
    """`alert_source = "ASM"` is accepted by the tenant and matches nothing."""
    where = asm_filter()
    assert "alert_source = ENUM.ASM" in where
    assert '"ASM"' not in where


def test_severity_filter_uses_enum():
    assert severity_filter("high") == "severity = ENUM.HIGH"
    assert severity_filter(" Medium ") == "severity = ENUM.MEDIUM"


def test_severity_filter_rejects_unknown_value():
    """A typo must fail loudly rather than build a query that matches nothing."""
    with pytest.raises(ValueError, match="unknown severity"):
        severity_filter("SEVERE")


def test_filters_compose_as_separate_filter_stages():
    where = asm_filter(severity="HIGH", rule_id="ExpiringCertificate", unresolved_only=True)
    assert where.count("filter ") == 4
    assert 'rule_id = "ExpiringCertificate"' in where
    assert 'resolution_status not contains "RESOLVED"' in where


def test_name_contains_cannot_break_out_of_the_string_literal():
    where = asm_filter(name_contains='" | drop_everything "')
    assert '\\"' in where
    # The injected pipe must remain inside the quoted value, not become a stage.
    assert where.count("filter ") == 2


# --------------------------------------------------------------------------
# Query shapes (each of these was validated against a live tenant)
# --------------------------------------------------------------------------


def test_list_query_selects_the_alerts_dataset_and_orders_newest_first():
    query = list_query(asm_filter(), limit=25)
    assert query.startswith("dataset = alerts | filter alert_source = ENUM.ASM")
    assert "sort desc _time" in query
    assert query.endswith("limit 25")


def test_summary_query_groups_and_orders_by_count():
    query = summary_query(asm_filter(), ["rule_id", "severity"])
    assert "comp count() as alerts by rule_id, severity" in query
    assert "sort desc alerts" in query


def test_trend_query_buckets_by_month_ascending():
    query = trend_query(asm_filter())
    assert 'format_timestamp("%Y-%m", _time)' in query
    assert "sort asc bucket" in query


# --------------------------------------------------------------------------
# Rule paging
# --------------------------------------------------------------------------


class FakeRulesClient:
    """Serves attack surface rules a page at a time, honouring (or ignoring) sort."""

    def __init__(self, rules: list[dict], *, stable: bool = True) -> None:
        self.rules = rules
        self.stable = stable
        self.requests: list[dict] = []

    def post(self, endpoint: str, payload: dict) -> dict:
        self.requests.append(payload)
        start, end = payload["search_from"], payload["search_to"]
        # The unstable branch is what the real endpoint does without a sort:
        # every page is drawn from the front of a re-shuffled ordering, so
        # consecutive pages overlap instead of advancing.
        page = self.rules[start:end] if self.stable else self.rules[: end - start]
        return {
            "reply": {
                "total_count": len(self.rules),
                "result_count": len(page),
                "attack_surface_rules": page,
            }
        }


def _rule(rule_id: str, **kwargs) -> dict:
    return {
        "attack_surface_rule_id": rule_id,
        "attack_surface_rule_name": kwargs.get("name", rule_id),
        "enabled_status": kwargs.get("enabled_status", "On"),
        "priority": kwargs.get("priority", "Medium"),
        "category": kwargs.get("category", "Attack Surface Reduction"),
        "modified_by": kwargs.get("modified_by"),
    }


CATALOGUE = [_rule(f"Rule{i:03d}") for i in range(250)]


def test_fetch_rules_pages_through_everything():
    client = FakeRulesClient(CATALOGUE)
    rules = fetch_rules(client, page_size=100)
    assert len(rules) == 250
    assert len({r["attack_surface_rule_id"] for r in rules}) == 250


def test_fetch_rules_always_sends_an_explicit_sort():
    """Without it the endpoint pages unstably; this is not a caller's choice."""
    client = FakeRulesClient(CATALOGUE)
    fetch_rules(client, page_size=100)
    assert all(request["sort"] == SORT for request in client.requests)


def test_fetch_rules_refuses_a_pull_with_overlapping_pages():
    """The failure this guards is silent: 250 records covering 100 rules."""
    client = FakeRulesClient(CATALOGUE, stable=False)
    with pytest.raises(RulePagingError, match="overlapping pages"):
        fetch_rules(client, page_size=100)


def test_summarise_rules_counts_posture_and_finds_disabled_high_rules():
    rules = [
        _rule("A", priority="High", enabled_status="Off", name="Exposed Thing"),
        _rule("B", priority="High", enabled_status="On"),
        _rule("C", priority="Low", enabled_status="Off"),
        _rule("D", modified_by="someone@example.com"),
    ]
    summary = summarise_rules(rules)
    assert summary["total"] == 4
    assert summary["enabled_status"] == {"Off": 2, "On": 2}
    assert summary["customised"] == 1
    assert summary["high_disabled"] == ["Exposed Thing"]


# --------------------------------------------------------------------------
# Snapshot diff
# --------------------------------------------------------------------------


def test_diff_reports_added_removed_and_toggled_rules():
    before = [
        _rule("Keep", enabled_status="On"),
        _rule("TurnedOff", enabled_status="On", name="Turned Off"),
        _rule("Gone"),
    ]
    after = [
        _rule("Keep", enabled_status="On"),
        _rule("TurnedOff", enabled_status="Off", name="Turned Off"),
        _rule("New"),
    ]
    result = diff_rules(before, after)

    assert [r["rule_id"] for r in result["added"]] == ["New"]
    assert [r["rule_id"] for r in result["removed"]] == ["Gone"]
    assert result["changed"] == [
        {
            "rule_id": "TurnedOff",
            "name": "Turned Off",
            "changes": {"enabled_status": ("On", "Off")},
        }
    ]


def test_diff_of_identical_snapshots_is_empty():
    result = diff_rules(CATALOGUE, CATALOGUE)
    assert result == {"added": [], "removed": [], "changed": []}


# --------------------------------------------------------------------------
# The alert → rule join
# --------------------------------------------------------------------------


def test_join_rules_matches_alert_rule_id_to_attack_surface_rule_id():
    counts = [{"rule_id": "A", "alerts": 12}, {"rule_id": "Unknown", "alerts": 3}]
    rules = [_rule("A", name="Rule A", priority="High", enabled_status="Off")]
    joined = join_rules(counts, rules)

    assert joined[0] == {
        "rule_id": "A",
        "alerts": 12,
        "rule_name": "Rule A",
        "priority": "High",
        "enabled_status": "Off",
    }
    # A rule that fired but is no longer in the catalogue must survive the join.
    assert joined[1]["alerts"] == 3
    assert joined[1]["rule_name"] is None


# --------------------------------------------------------------------------
# Output safety
# --------------------------------------------------------------------------


def test_output_dir_refuses_paths_inside_the_repository():
    repo = __import__("asm.output", fromlist=["_REPO_ROOT"])._REPO_ROOT
    with pytest.raises(SystemExit, match="refusing to write ASM data"):
        safe_output_dir(str(repo / "asm_export"))


def test_output_dir_refuses_the_repository_itself():
    repo = __import__("asm.output", fromlist=["_REPO_ROOT"])._REPO_ROOT
    with pytest.raises(SystemExit, match="refusing to write ASM data"):
        safe_output_dir(str(repo))


def test_written_files_are_owner_only(tmp_path):
    out = safe_output_dir(str(tmp_path / "export"))
    path = write_json(out, "asm_rules", [{"a": 1}])
    assert path.stat().st_mode & 0o777 == 0o600
    assert out.stat().st_mode & 0o777 == 0o700
    assert json.loads(path.read_text()) == [{"a": 1}]


def test_csv_keeps_fields_that_only_some_rows_carry(tmp_path):
    out = safe_output_dir(str(tmp_path / "export"))
    rows = [{"a": 1}, {"a": 2, "b": "x"}]
    text = write_csv(out, "alerts", rows).read_text()
    assert text.splitlines()[0] == "a,b"


def test_csv_flattens_the_list_valued_fields_xsiam_returns(tmp_path):
    out = safe_output_dir(str(tmp_path / "export"))
    rows = [{"original_tags": ["DOM:Posture", "DS:PANW/ASM"]}]
    text = write_csv(out, "alerts", rows).read_text()
    assert "DOM:Posture; DS:PANW/ASM" in text


# --------------------------------------------------------------------------
# CLI wiring
# --------------------------------------------------------------------------


@pytest.mark.parametrize(
    "argv",
    [
        ["rules", "--out", "/tmp/x"],
        ["--out", "/tmp/x", "rules"],
        ["alerts", "--out", "/tmp/x"],
        ["--out", "/tmp/x", "alerts"],
    ],
)
def test_shared_options_are_accepted_on_either_side_of_the_subcommand(argv):
    """argparse puts top-level options *before* the subcommand; the docs use both."""
    args = parse_args(argv)
    assert args.out == "/tmp/x"


def test_bare_out_falls_back_to_the_default_directory():
    assert parse_args(["rules", "--out"]).out == DEFAULT_OUT


def test_dry_run_builds_the_query_without_touching_the_tenant(capsys):
    """No client is constructed, so this passes with no credentials present."""
    args = parse_args(["alerts", "--dry-run", "--severity", "HIGH"])
    assert cmd_alerts(args) == 0
    assert "severity = ENUM.HIGH" in capsys.readouterr().out


def test_unknown_severity_fails_before_any_network_call(capsys):
    args = parse_args(["alerts", "--severity", "SEVERE"])
    assert cmd_alerts(args) == 1
    assert "unknown severity" in capsys.readouterr().err
