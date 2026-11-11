"""Offline tests for the regression report.

The script lives in scripts/ and is imported the way a user runs it; the tenant
is replaced by a function that answers a query from a table, so what is tested
is which questions are asked and what is concluded from the answers.

The conclusion is the part that has to be trusted. A rule that returns nothing
is either quiet or broken, and the report exists to tell the two apart: these
tests pin the cases where it says FAIL (a column that never holds a value),
where it only says REVIEW (a condition nothing matched), and where a silent
rule passes because every condition is live on its own.
"""

from __future__ import annotations

from types import SimpleNamespace

import pytest
import regression_report as rr

QUERY = """/* RITM1 */
dataset = cloud_audit_logs
| filter log_name contains "google" // only google
| alter subject = json_extract_scalar(raw_log, "$.a.b"), service = raw_log -> service
| filter subject = "principal://x and y" and service != "secretmanager"
"""

RULE = {
    "rule_id": 7,
    "name": "KB SIEM - Example",
    "alert_name": "KB SIEM - Example",
    "is_enabled": True,
    "severity": "SEV_030_MEDIUM",
    "execution_mode": "REAL_TIME",
    "xql_query": QUERY,
    "alert_description": "Seen $subject",
    "alert_fields": {"actor_effective_username": "subject", "gcpmethodname": None},
    "suppression_enabled": False,
}


def fake_tenant(monkeypatch, answers: dict[str, object]):
    """Answer each query by the first key it contains; a count is a number, rows a list."""
    asked: list[str] = []

    def run_query(client, query, *, minutes, limit, wait, window):
        asked.append(query)
        for key, value in answers.items():
            if key in query:
                if isinstance(value, Exception):
                    raise value
                rows = [{"n": value}] if isinstance(value, int) else value
                return SimpleNamespace(rows=rows, matched=len(rows), cost=0.5)
        raise AssertionError(f"unexpected query: {query}")

    monkeypatch.setattr(rr, "run_query", run_query)
    return asked


def evidence(rule=RULE, query=QUERY, baseline=None, days=(30,)):
    return rr.Evidence(
        name="KB SIEM - Example",
        rule=rule,
        query=query,
        baseline=baseline,
        days=list(days),
        alert_days=90,
        tenant="test",
    )


def run(ev, **kwargs):
    runner = rr.Runner(None, kwargs.pop("max_queries", 40))
    kwargs.setdefault("expect", None)
    kwargs.setdefault("max_per_day", 25)
    rr.collect(ev, runner, None, **kwargs)
    return runner


def levels(ev, level):
    return [f.text for f in ev.findings if f.level == level]


# ----------------------------------------------------------------- reading the query


def test_stages_drop_comments_and_keep_pipes_inside_brackets():
    stages = rr.stages_of(
        'dataset = a // c\n| join (dataset = b | fields x) as j j.x = x\n| filter x = "a|b"'
    )
    assert [rr.keyword(s) for s in stages] == ["dataset", "join", "filter"]


@pytest.mark.parametrize(
    ("expression", "expected"),
    [
        ('a = 1 and b != "x"', ["a = 1", 'b != "x"']),
        ('a = "x and y" AND b = 2', ['a = "x and y"', "b = 2"]),
        ("a = 1 and not (b = 2 and c = 3)", ["a = 1", "not (b = 2 and c = 3)"]),
        ("a = 1 or b = 2 and c = 3", ["a = 1 or b = 2 and c = 3"]),
        ("brand = 1 and android = 2", ["brand = 1", "android = 2"]),
    ],
)
def test_conditions_split_only_on_a_top_level_and(expression, expected):
    assert rr.split_conjuncts(expression) == expected


def test_trailing_stages_that_cannot_change_a_count_are_not_paid_for():
    stages = rr.stages_of(QUERY)
    assert [rr.keyword(s) for s in rr.trimmed(stages[:3], 0)] == ["dataset", "filter"]
    assert rr.trimmed(stages[:1], 0) == stages[:1]


# ----------------------------------------------------------------- the verdict

BASE = {
    "dataset = alerts": [],
    'filter log_name contains "google"\n| comp': 1000,
    "dataset = cloud_audit_logs\n| comp": 5000,
}


def test_a_silent_condition_on_a_filled_column_is_review_not_fail(monkeypatch):
    asked = fake_tenant(
        monkeypatch,
        {
            "limit 100": [{"subject": "serviceAccount:a", "service": "s"}],
            "filter subject != null": 400,
            'filter subject = "principal://x and y"\n| comp': 0,
            'filter service != "secretmanager"\n| comp': 900,
            'and service != "secretmanager"\n| comp': 0,
            **BASE,
            "raw_log -> service": [],
        },
    )
    ev = evidence()
    run(ev)
    assert ev.verdict == "REVIEW"
    assert any(
        "not proven able to fire" in t and "filled on 400" in t for t in levels(ev, "REVIEW")
    )
    assert not levels(ev, "FAIL")
    assert ev.hits == {30: 0}
    # the source and each count are asked once, whatever needs them
    assert len(asked) == len(set(asked))


def test_a_silent_condition_on_a_column_that_is_never_filled_fails(monkeypatch):
    fake_tenant(
        monkeypatch,
        {
            "limit 100": [],
            "filter subject != null": 0,
            'filter subject = "principal://x and y"\n| comp': 0,
            'filter service != "secretmanager"\n| comp': 900,
            'and service != "secretmanager"\n| comp': 0,
            **BASE,
            "raw_log -> service": [],
        },
    )
    ev = evidence()
    run(ev)
    assert ev.verdict == "FAIL"
    assert "wrong field name or path" in levels(ev, "FAIL")[0]


def test_a_quiet_rule_whose_conditions_are_all_live_passes(monkeypatch):
    rule = {**RULE, "alert_fields": {"actor_effective_username": "subject"}}
    fake_tenant(
        monkeypatch,
        {
            "limit 100": [{"subject": "principal://other", "service": "s"}],
            'filter subject = "principal://x and y"\n| comp': 12,
            'filter service != "secretmanager"\n| comp': 900,
            'and service != "secretmanager"\n| comp': 0,
            **BASE,
            "raw_log -> service": [],
        },
    )
    ev = evidence(rule=rule)
    run(ev)
    assert ev.verdict == "PASS"
    assert any("combination did not occur" in t for t in levels(ev, "INFO"))


def test_an_empty_source_fails_and_stops_the_funnel(monkeypatch):
    asked = fake_tenant(
        monkeypatch,
        {
            "dataset = alerts": [],
            "limit 100": [],
            "dataset = cloud_audit_logs\n| comp": 0,
            "raw_log -> service": [],
        },
    )
    ev = evidence()
    run(ev)
    assert ev.verdict == "FAIL"
    assert not ev.clauses
    assert not any("filter subject" in q and "comp count" in q for q in asked)


def test_a_query_the_tenant_rejects_fails_and_runs_no_funnel(monkeypatch):
    fake_tenant(
        monkeypatch,
        {"dataset = alerts": [], "raw_log -> service": rr.XqlError("400: unknown field x")},
    )
    ev = evidence()
    runner = run(ev)
    assert ev.verdict == "FAIL" and "unknown field x" in levels(ev, "FAIL")[0]
    assert not ev.funnel
    assert "error: 400: unknown field x" in rr.render(ev, runner, "cmd")


def test_expectation_not_met_fails(monkeypatch):
    fake_tenant(monkeypatch, {"dataset = alerts": [], "raw_log -> service": []})
    ev = evidence()
    run(ev, expect="fires", run_funnel=False)
    assert ev.verdict == "FAIL" and ev.tests[0].result == "FAIL"


def test_volume_over_the_threshold_is_flagged_for_triage(monkeypatch):
    rows = [{"subject": "p", "service": "s"}] * 150
    fake_tenant(monkeypatch, {"dataset = alerts": [], "raw_log -> service": rows})
    ev = evidence(days=(3,))
    run(ev, run_funnel=False, max_per_day=25)
    assert any(f.reader == "triage" and "Volume" in f.text for f in ev.findings)


# ----------------------------------------------------------------- what the alert carries


def test_mappings_are_checked_against_the_rows_the_rule_returns(monkeypatch):
    rule = {
        **RULE,
        "alert_fields": {"actor_effective_username": "subject", "action_local_ip": "caller_ip"},
    }
    fake_tenant(
        monkeypatch,
        {
            "dataset = alerts": [],
            "raw_log -> service": [
                {"subject": "p", "caller_ip": None},
                {"SUBJECT": "q", "caller_ip": ""},
            ],
        },
    )
    ev = evidence(rule=rule)
    run(ev, run_funnel=False)
    by_column = {c[1]: c for c in ev.columns}
    assert by_column["subject"][3] == "2 of 2"
    assert by_column["caller_ip"][3] == "0 of 2"
    assert any("`caller_ip`" in t for t in levels(ev, "REVIEW"))


def test_a_column_a_fields_stage_dropped_cannot_be_mapped(monkeypatch):
    query = "dataset = d | alter a = x, b = y | fields a"
    rule = {**RULE, "xql_query": query, "alert_description": "", "alert_fields": {"user_name": "b"}}
    fake_tenant(monkeypatch, {"dataset = alerts": [], "dataset = d": [{"a": 1}]})
    ev = evidence(rule=rule, query=query)
    run(ev, run_funnel=False)
    assert any("does not reach the end of the query" in t for t in levels(ev, "REVIEW"))


def test_empty_mappings_are_named(monkeypatch):
    fake_tenant(monkeypatch, {"dataset = alerts": [], "raw_log -> service": [{"subject": "p"}]})
    ev = evidence()
    run(ev, run_funnel=False)
    assert any("mapped to nothing: `gcpmethodname`" in t for t in levels(ev, "REVIEW"))


# ----------------------------------------------------------------- alerts and playbooks


def test_alerts_are_dated_against_the_last_edit_and_checked_for_playbooks(monkeypatch):
    now = 1_800_000_000_000
    old, recent = now - 40 * rr.DAY_MS, now - rr.DAY_MS
    alerts = [
        {
            "_time": str(recent),
            "alert_id": 2,
            "alert_name": "KB SIEM - Example",
            "incident_id": 9,
            "resolution_status": "STATUS_010_NEW",
        },
        {
            "_time": old,
            "alert_id": 1,
            "alert_name": "DRAFT",
            "incident_id": 8,
            "resolution_status": "STATUS_010_NEW",
        },
    ]
    fake_tenant(
        monkeypatch,
        {
            "dataset = playbook_runs": [
                {
                    "entity_id": "2",
                    "playbook_name": "Handling",
                    "playbook_status": "completed",
                    "is_sub_playbook": "false",
                    "runs": "1",
                }
            ],
            "dataset = alerts": alerts,
            "raw_log -> service": [{"subject": "p"}],
        },
    )
    ev = evidence()
    ev.history = [{"millis": now - 10 * rr.DAY_MS, "action": "edited", "who": "console user A"}]
    runner = rr.Runner(None, 40)
    runner.end = now
    rr.collect(ev, runner, None, expect=None, max_per_day=25, run_funnel=False)
    assert any("1 of 2 alerts predate the rule's last edit" in t for t in levels(ev, "INFO"))
    assert any("earlier alert name (DRAFT)" in t for t in levels(ev, "INFO"))
    assert any("1 alerts older than 7 days are not resolved" in t for t in levels(ev, "REVIEW"))
    assert any(
        "1 of the 2 most recent alerts have no playbook run" in t for t in levels(ev, "REVIEW")
    )
    assert ev.playbooks == [("Handling", "playbook", "completed", 1)]
    page = rr.render(ev, runner, "python scripts/regression_report.py --rule 7")
    assert (
        "## 4. Alerts the rule raised (90 days)" in page
        and "| Handling | playbook | completed | 1 |" in page
    )
    assert "| Verdict | **REVIEW** |" in page


# ----------------------------------------------------------------- candidates and limits


def test_a_candidate_is_run_beside_the_deployed_query(monkeypatch):
    candidate = QUERY.replace('"secretmanager"', '"other"')
    fake_tenant(
        monkeypatch,
        {
            "dataset = alerts": [],
            '!= "other"': [{"subject": "p"}] * 3,
            "raw_log -> service": [],
        },
    )
    ev = evidence(query=candidate, baseline=QUERY)
    runner = run(ev, run_funnel=False)
    assert ev.hits == {30: 3} and ev.baseline_hits == {30: 0}
    assert any("3 rows against 0 (+3)" in t for t in levels(ev, "INFO"))
    assert "### Change against the deployed query" in rr.render(ev, runner, "cmd")


def test_a_draft_runs_only_the_query_tests(monkeypatch):
    asked = fake_tenant(monkeypatch, {"raw_log -> service": [{"subject": "p"}]})
    ev = evidence(rule=None)
    runner = run(ev, run_funnel=False)
    assert len(asked) == 1 and ev.verdict == "PASS"
    page = rr.render(ev, runner, "cmd")
    assert "draft rule" in page and "## 4." not in page


def test_the_query_cap_is_kept_and_reported(monkeypatch):
    asked = fake_tenant(
        monkeypatch,
        {"dataset = alerts": [], "limit 100": [], "comp count()": 10, "raw_log -> service": []},
    )
    ev = evidence()
    run(ev, max_queries=3)
    assert len(asked) == 3
    assert any("were not run" in t for t in levels(ev, "REVIEW"))


def test_plan_asks_the_tenant_nothing(monkeypatch):
    asked = fake_tenant(monkeypatch, {})
    ev = evidence()
    runner = rr.Runner(None, 40, plan=True)
    rr.collect(ev, runner, None, expect=None, max_per_day=25)
    assert not asked and len(runner.shots) >= 5


def test_the_report_is_refused_inside_the_repository(monkeypatch, tmp_path):
    with pytest.raises(SystemExit, match="inside the repository"):
        rr.outside_repo(rr.Path(rr.__file__).parent / "report.md", "--out")
