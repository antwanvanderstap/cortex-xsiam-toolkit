"""Offline tests for the ASM package.

Every case here is one where a wrong answer is *quiet* — the run succeeds, the
output looks like a result, and the number is wrong:

* a filter written as a string instead of an enum, which returns zero ASM
  alerts on a tenant that has thousands;
* a paged rule pull that reaches ``total_count`` records while covering only
  half the rules, because the endpoint's ordering is unstable;
* an ASM export written somewhere inside the working tree;
* a rule join that drops the half of the alerts carrying no ``rule_id``, and
  reports the remainder as though it were the whole.

None of them need a tenant, so none of them are skipped when you have no key.
"""

from __future__ import annotations

import json

import pytest

from asm.alerts import (
    alert_count,
    asm_filter,
    grouping_truncated,
    index_rules_by_name,
    join_rules,
    list_query,
    match_coverage,
    normalise_name,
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
        "matched_by": "rule_id",
    }
    # A rule that fired but is no longer in the catalogue must survive the join.
    assert joined[1]["alerts"] == 3
    assert joined[1]["rule_name"] is None
    assert joined[1]["matched_by"] is None


# --------------------------------------------------------------------------
# The name fallback, for the alerts that predate rule_id
# --------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("issue_type", "rule_name"),
    [
        # A trailing "Header" the alert name omits.
        ("Missing X-Frame-Options", "Missing X-Frame-Options Header"),
        ("Missing Content-Security-Policy", "Missing Content-Security-Policy Header"),
        ("Deprecated - Missing Public-Key-Pins", "Deprecated - Missing Public-Key-Pins Header"),
        # A parenthesised version the alert name carries and the rule does not.
        ("Insecure OpenSSH (10.0p2) (10.0p2-7)", "Insecure OpenSSH"),
        ("VPN Device (Palo Alto Networks GlobalProtect)", "VPN Device"),
        ("Microsoft IIS Web Server (10.0)", "Microsoft IIS Web Server"),
        # Punctuation and case only.
        ("SSL/TLS CBC Ciphers Enabled", "SSL/TLS CBC ciphers enabled"),
    ],
)
def test_normalise_name_absorbs_the_mechanical_differences(issue_type, rule_name):
    assert normalise_name(issue_type) == normalise_name(rule_name)


@pytest.mark.parametrize(
    ("issue_type", "rule_name"),
    [
        # Genuinely different wording. Both name the same exposure, and joining
        # them would still be a guess — so it is left for a human to make.
        ("Certificate with Wildcard Domain", "Wildcard Certificate"),
        ("Software Development Environment", "Development Environment"),
        # Not an issue type at all: a certificate alert names its subject.
        ("Certificate Expired on 2025-12-18", "Expiring/Expired Certificate"),
    ],
)
def test_normalise_name_does_not_invent_a_match(issue_type, rule_name):
    assert normalise_name(issue_type) != normalise_name(rule_name)


def test_names_that_two_rules_share_are_dropped_rather_than_guessed():
    rules = [
        _rule("A", name="Exposed Thing"),
        _rule("B", name="Exposed Thing Header"),  # normalises onto the same key
        _rule("C", name="Something Else"),
    ]
    index = index_rules_by_name(rules)

    assert normalise_name("Exposed Thing") not in index
    assert index[normalise_name("Something Else")]["attack_surface_rule_id"] == "C"


def test_join_falls_back_to_the_name_when_there_is_no_rule_id():
    counts = [
        {"rule_id": "A", "issue_type": "irrelevant", "alerts": 10},
        {"rule_id": None, "issue_type": "Missing X-Frame-Options", "alerts": 40},
        {"rule_id": None, "issue_type": "Certificate with Wildcard Domain", "alerts": 7},
    ]
    rules = [
        _rule("A", name="Rule A"),
        _rule("B", name="Missing X-Frame-Options Header", priority="Medium"),
    ]
    joined = join_rules(counts, rules, by_name=True)

    assert (joined[0]["rule_name"], joined[0]["matched_by"]) == ("Rule A", "rule_id")
    assert (joined[1]["rule_name"], joined[1]["matched_by"]) == (
        "Missing X-Frame-Options Header",
        "name",
    )
    # Unmatched rows survive the join and say so, rather than vanishing.
    assert (joined[2]["rule_name"], joined[2]["matched_by"]) == (None, None)
    assert joined[2]["alerts"] == 7


def test_the_name_fallback_is_off_unless_it_is_asked_for():
    counts = [{"rule_id": None, "issue_type": "Missing X-Frame-Options", "alerts": 40}]
    rules = [_rule("B", name="Missing X-Frame-Options Header")]

    joined = join_rules(counts, rules)

    assert joined[0]["rule_name"] is None
    assert joined[0]["matched_by"] is None


def test_an_id_match_is_never_overridden_by_a_name_match():
    """The tenant's own link wins; the inference is only ever a fallback."""
    counts = [{"rule_id": "A", "issue_type": "Missing X-Frame-Options", "alerts": 5}]
    rules = [_rule("A", name="Rule A"), _rule("B", name="Missing X-Frame-Options Header")]

    joined = join_rules(counts, rules, by_name=True)

    assert joined[0]["rule_name"] == "Rule A"
    assert joined[0]["matched_by"] == "rule_id"


def test_a_streamed_count_is_a_string_and_still_counts():
    """Large results stream, and the stream renders every scalar as a string."""
    assert alert_count({"alerts": "12"}) == 12
    assert alert_count({"alerts": 12}) == 12
    assert alert_count({"alerts": None}) == 0
    assert alert_count({}) == 0


def test_coverage_survives_the_streamed_string_counts():
    rows = [
        {"alerts": "10", "matched_by": "rule_id"},
        {"alerts": "40", "matched_by": "name"},
        {"alerts": "7", "matched_by": None},
    ]
    assert match_coverage(rows) == {"rule_id": 10, "name": 40, "unmatched": 7}


def test_coverage_counts_alerts_per_join_path_not_rows():
    rows = [
        {"alerts": 10, "matched_by": "rule_id"},
        {"alerts": 40, "matched_by": "name"},
        {"alerts": 7, "matched_by": None},
        {"alerts": 3, "matched_by": "rule_id"},
    ]
    assert match_coverage(rows) == {"rule_id": 13, "name": 40, "unmatched": 7}


def test_summary_query_derives_issue_type_only_when_it_is_grouped_on():
    """issue_type is computed from alert_name, not a column the dataset has."""
    grouped = summary_query(asm_filter(), ["rule_id", "issue_type"])
    assert 'alter issue_type = arrayindex(split(alert_name, " at "), 0)' in grouped
    assert grouped.index("alter issue_type") < grouped.index("comp count()")

    plain = summary_query(asm_filter(), ["rule_id", "severity"])
    assert "alter issue_type" not in plain


def test_a_summary_landing_exactly_on_its_limit_is_treated_as_truncated():
    """QueryResult.truncated cannot see this: the limit caps `matched` too."""
    assert grouping_truncated([{"alerts": 1}] * 500, 500) is True
    assert grouping_truncated([{"alerts": 1}] * 499, 500) is False
    assert grouping_truncated([], 500) is False


def test_the_summary_is_limited_by_the_same_limit_as_the_fetch(capsys):
    """A query capped below --limit truncates the grouping and says nothing."""
    args = parse_args(["alerts", "--limit", "4000", "--dry-run"])
    cmd_alerts(args)

    assert "limit 4000" in capsys.readouterr().out


def test_summary_rows_are_ordered_largest_first_even_when_streamed(monkeypatch, capsys):
    """A streamed result set arrives without the query's own `sort desc alerts`."""
    from asm import cli as asm_cli
    from xsoar_dev.xql import QueryResult

    # Counts as strings, unordered: exactly what the stream endpoint returns.
    streamed = [
        {"alerts": "1", "rule_id": "A"},
        {"alerts": "40", "rule_id": "B"},
        {"alerts": "7", "rule_id": "C"},
    ]
    monkeypatch.setattr(asm_cli, "_client", lambda *a, **k: object())
    monkeypatch.setattr(
        asm_cli,
        "search_alerts",
        lambda *a, **k: QueryResult(rows=streamed, matched=len(streamed), cost=0.0),
    )

    assert asm_cli.cmd_alerts(parse_args(["alerts", "--days", "1", "--json"])) == 0

    rows = json.loads(capsys.readouterr().out.split("\n", 1)[1])["rows"]
    assert [r["rule_id"] for r in rows] == ["B", "C", "A"]


def test_by_name_implies_the_join_it_exists_to_widen():
    """Grouping by issue type without joining on it would be half the job."""
    args = parse_args(["alerts", "--by-name", "--dry-run"])
    cmd_alerts(args)
    assert args.with_rules is True


def test_by_name_is_refused_where_it_cannot_apply(capsys):
    """--list and --trend do not produce per-rule counts to join."""
    args = parse_args(["alerts", "--by-name", "--trend", "--dry-run"])
    cmd_alerts(args)

    assert args.by_name is False
    assert "only applies to the summary" in capsys.readouterr().err


def test_by_name_adds_issue_type_to_the_grouping(capsys):
    args = parse_args(["alerts", "--by-name", "--with-rules", "--dry-run"])
    cmd_alerts(args)

    query = capsys.readouterr().out
    assert "alter issue_type" in query
    assert "by rule_id, severity, issue_type" in query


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
