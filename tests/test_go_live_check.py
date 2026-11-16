"""Offline tests for the go-live check.

The script lives in scripts/ and is imported the way a user runs it. What is
tested is the part that has to be trusted: what a playbook's tasks are read as
routing to, which playbook counts as the one the tenant starts on a rule (and
which was run by hand), how a retro-run becomes an expected number of alerts,
and which gaps keep a rule from being called ready.
"""

from __future__ import annotations

import go_live_check as glc

HOUR = 3_600_000
T0 = 1_790_000_000_000

RULE = {
    "rule_id": 7,
    "name": "KB SIEM - Example",
    "alert_name": "KB SIEM TEST - Example",
    "is_enabled": True,
    "severity": "SEV_030_MEDIUM",
    "execution_mode": "SCHEDULED",
    "xql_query": 'dataset = logs\n| filter user = "x"\n| fields _time, user, host',
    "suppression_enabled": True,
    "suppression_duration": "1 hours",
    "suppression_fields": ["user", "host"],
}

DEDICATED = {
    "name": "Key - Example Handling ",
    "version": 4,
    "tasks": {
        "0": {"type": "start", "task": {"name": ""}},
        "1": {
            "type": "playbook",
            "task": {"name": "Processing", "playbookName": "Key - CDA - Generic Processing"},
            "scriptarguments": {"queue": {"simple": "CTR-SIEM"}},
        },
        "2": {
            "type": "playbook",
            "task": {"name": "Admin", "playbookName": "Key - CDA - Administrative Tasks"},
            "scriptarguments": {
                "Team Name (TLA)": {"simple": "CAE"},
                "Use Case": {"simple": "KB - CTR - Example"},
            },
        },
        "3": {
            "type": "regular",
            "task": {"name": "Create ticket", "script": "ServiceNow v2|||servicenow-create-ticket"},
            "scriptarguments": {
                "assignment_group": {"simple": "abc123"},
                "ticket_type": {"simple": "incident"},
                "using": {"simple": "ServiceNow v2_PROD"},
            },
        },
        "4": {
            "type": "regular",
            "task": {"name": "Close", "script": "Builtin|||closeInvestigation"},
            "scriptarguments": {"closeReason": {"simple": "Resolved - Other"}},
        },
    },
}

GENERIC = {
    "name": "Key - Generic",
    "tasks": {
        "1": {
            "type": "regular",
            "task": {"name": "Star", "script": "Builtin|||setParentIncidentFields"},
            "scriptarguments": {"starred": {"simple": "true"}},
        },
        "2": {
            "type": "regular",
            "task": {"name": "Page on crash", "script": "|||send-mail"},
            "scriptarguments": {"to": {"simple": "authors@example.com"}},
        },
        "3": {
            "type": "regular",
            "task": {"name": "Page on crash", "script": "|||send-mail"},
            "scriptarguments": {"to": {"simple": "authors@example.com"}},
        },
    },
}


def run(alert: int, name: str, lag: int, sub: object = False, status: str = "completed") -> dict:
    return {
        "alert_id": alert,
        "alert_time": T0,
        "playbook_name": name,
        "playbook_id": name.lower().replace(" ", "-"),
        "playbook_status": status,
        "is_sub_playbook": sub,
        "start_date": T0 + lag,
    }


def alert(alert_id: int, at: int = T0, status: str = "RESOLVED_OTHER") -> dict:
    return {
        "_time": at,
        "alert_id": alert_id,
        "alert_name": RULE["alert_name"],
        "alert_type": "Unclassified",
        "incident_id": 100 + alert_id,
        "resolution_status": status,
    }


def ready_check(**changes) -> glc.Check:
    """A rule with nothing left to do, so each test can break one thing."""
    rule = {**RULE, "alert_name": "KB SIEM - Example", **changes.pop("rule", {})}
    check = glc.Check(rule=rule, days=90, now=T0 + HOUR)
    check.alerts = [alert(1), alert(2)]
    check.alerts_matched = 2
    check.runs = [run(1, "Key - Example Handling", HOUR), run(2, "Key - Example Handling", HOUR)]
    check.routings = {"Key - Example Handling": glc.routing_of(DEDICATED)}
    check.tags = {"KB SIEM - Example": "HPAM"}
    check.retro = glc.Retro(days=90, rows=12, alerts=9)
    for key, value in changes.items():
        setattr(check, key, value)
    return check


# --------------------------------------------------------------------------- routing


def test_routing_reads_queue_team_type_ticket_and_close():
    routing = glc.routing_of(DEDICATED, "pb-1")
    assert routing.playbook == "Key - Example Handling"
    assert routing.queues == ["CTR-SIEM"]
    assert routing.teams == ["CAE"]
    assert routing.use_cases == ["KB - CTR - Example"]
    assert routing.tickets == [
        {
            "task": "Create ticket",
            "type": "incident",
            "group": "abc123",
            "using": "ServiceNow v2_PROD",
        }
    ]
    assert routing.closes == ["Resolved - Other"]
    assert routing.subs == ["Key - CDA - Generic Processing", "Key - CDA - Administrative Tasks"]
    assert routing.routes and not routing.stars


def test_a_star_routes_and_a_crash_mail_does_not():
    routing = glc.routing_of(GENERIC)
    assert routing.stars and routing.routes
    assert routing.mails == [("Page on crash", "authors@example.com")]  # named once
    mail_only = {"name": "x", "tasks": {"2": GENERIC["tasks"]["2"]}}
    assert not glc.routing_of(mail_only).routes


# --------------------------------------------------------------------------- wiring


def test_a_run_days_after_the_alert_is_by_hand():
    runs = [
        run(1, "Key - Generic", 2 * HOUR),
        run(2, "Key - Generic", 90 * 60_000, status="waiting"),
        run(1, "Key - Example Handling", 20 * 24 * HOUR),
        run(1, "Key - Enrich", HOUR, sub=True),
    ]
    found = glc.wirings(runs)
    assert [w.name for w in found] == ["Key - Generic", "Key - Example Handling"]
    assert (found[0].alerts, found[0].prompt, found[0].by_hand) == (2, 2, False)
    assert found[0].statuses == {"completed": 1, "waiting": 1}
    assert (found[1].alerts, found[1].prompt, found[1].by_hand) == (1, 0, True)


def test_timestamps_arrive_as_numbers_or_text():
    assert glc.millis(1790000000000) == 1790000000000
    assert glc.millis("1790000000000") == 1790000000000
    assert glc.millis("2026-10-08 16:13:17.333393 UTC") == glc.millis("2026-10-08 16:13:17") + 333
    assert glc.millis(None) == 0 and glc.millis("soon") == 0
    runs = [{**run(1, "Key - Generic", 0), "start_date": "2026-09-08 17:09:42.303779 UTC"}]
    runs[0]["alert_time"] = "2026-09-08 16:30:05 UTC"
    assert glc.wirings(runs)[0].prompt == 1


# --------------------------------------------------------------------------- expected events


def test_a_suppressing_rule_is_counted_per_period_and_key():
    query, span, keys = glc.retro_query(RULE)
    assert (span, keys) == ("1h", ["user", "host"])
    assert query.endswith("| bin _time span = 1h\n| comp count() as rows by _time, user, host")


def test_no_suppression_or_an_aggregate_is_counted_per_day():
    assert glc.retro_query({**RULE, "suppression_enabled": False})[1:] == ("1d", [])
    grouped = {**RULE, "xql_query": "dataset = logs | comp count() as n by user"}
    assert glc.retro_query(grouped)[1:] == ("1d", [])


def test_fold_counts_rows_alerts_weeks_and_keys():
    retro = glc.Retro(days=90, span="1h", keys=["user", "host"])
    rows = [
        {"_time": T0, "user": "a", "host": "h1", "rows": 6},
        {"_time": T0 + HOUR, "user": "a", "host": "h1", "rows": 2},
        {"_time": T0 + 8 * glc.DAY_MS, "user": "b", "host": None, "rows": 1},
    ]
    glc.fold(retro, glc.Shot("retro", "q", 90, rows=rows, matched=3), suppressed=True)
    assert (retro.rows, retro.alerts, retro.partial) == (9, 3, False)
    assert sorted(retro.weekly.values()) == [[1, 1], [8, 2]]
    assert retro.top[0] == ("a · h1", 8, 2)
    assert retro.top[1] == ("b · (empty)", 1, 1)


def test_quiet_weeks_are_listed_and_the_last_thirty_days_counted():
    retro = glc.Retro(days=90, span="1h", keys=["user"])
    end = T0 + 60 * glc.DAY_MS
    rows = [
        {"_time": T0, "user": "a", "rows": 4},  # 60 days before the end
        {"_time": end - glc.DAY_MS, "user": "a", "rows": 1},
    ]
    glc.fold(retro, glc.Shot("retro", "q", 90, rows=rows, matched=2), suppressed=True, end=end)
    assert (retro.alerts, retro.recent) == (2, 1)
    assert len(retro.weekly) in (13, 14)  # every week of the 90 days
    assert sum(1 for v in retro.weekly.values() if v == [0, 0]) == len(retro.weekly) - 2
    check = ready_check(retro=retro)
    assert glc.expected_text(check) == "2 alerts / 90 d (0.7 a month; 1 in the last 30 d)"


def test_an_unsuppressed_rule_alerts_on_every_row():
    retro = glc.Retro(days=90, span="1d")
    glc.fold(
        retro,
        glc.Shot("retro", "q", 90, rows=[{"_time": T0, "rows": 5}], matched=1),
        suppressed=False,
    )
    assert (retro.rows, retro.alerts) == (5, 5)


def test_coverage_is_what_the_source_holds():
    retro = glc.Retro(days=90, source_first=T0 - 30 * glc.DAY_MS, source_events=10)
    assert glc.covered_days(retro, T0) == 30
    assert glc.covered_days(glc.Retro(days=90, source_events=0), T0) == 0
    assert glc.covered_days(glc.Retro(days=90), T0) is None


# --------------------------------------------------------------------------- the verdict


def test_a_wired_routed_typed_tagged_rule_is_ready():
    check = ready_check()
    assert glc.open_items(check, 25) == []
    row = glc.summary_row(check, 25)
    assert row[1] == "CTR-SIEM, CAE, ServiceNow ticket"
    assert row[2] == "KB - CTR - Example"
    assert row[3] == "Key - Example Handling"
    assert row[4] == "9 alerts / 90 d (3.0 a month)"
    assert row[5] == "READY"


def test_the_test_mark_and_the_missing_tag_are_open_items():
    check = ready_check(rule={"alert_name": "KB SIEM TEST - Example"}, tags={})
    assert check.is_test and check.live_name == "KB SIEM - Example"
    items = " ".join(glc.open_items(check, 25))
    assert "still carries TEST" in items
    assert "`KB SIEM - Example` is not in Key-CSDA-AlertTagging" in items


def test_a_rule_that_never_fired_is_unproven_not_guessed():
    check = ready_check(alerts=[], runs=[], routings={})
    items = glc.open_items(check, 25)
    assert len(items) == 1 and "unproven" in items[0]
    assert glc.summary_row(check, 25)[1:4] == [
        "**not defined**",
        "**not set**",
        "**none observed**",
    ]


def test_only_a_hand_run_of_the_dedicated_playbook_is_not_a_wiring():
    check = ready_check(
        runs=[run(1, "Key - Generic", HOUR), run(1, "Key - Example Handling", 9 * 24 * HOUR)],
        routings={
            "Key - Generic": glc.routing_of(GENERIC),
            "Key - Example Handling": glc.routing_of(DEDICATED),
        },
    )
    items = " ".join(glc.open_items(check, 25))
    assert "a run by hand" in items
    assert "No use case type is set" in items  # the generic playbook sets none
    row = glc.summary_row(check, 25)
    assert row[1] == "XSOAR (starred)" and row[3] == "Key - Generic"


def test_volume_stale_alerts_short_coverage_and_failed_retro_are_flagged():
    old = T0 - 30 * glc.DAY_MS
    check = ready_check(
        alerts=[alert(1), alert(2, at=old, status="NEW")],
        retro=glc.Retro(days=90, rows=9000, alerts=9000, source="dataset = logs", covered=30),
    )
    items = " ".join(glc.open_items(check, 25))
    assert "100.0 a day" in items
    assert "1 of its alerts are not resolved" in items
    assert "holds 30 days of events, not 90" in items
    failed = ready_check(retro=glc.Retro(days=90, error="bad query syntax"))
    assert "retro-run failed" in " ".join(glc.open_items(failed, 25))


def test_the_report_answers_the_four_questions():
    check = ready_check(rule={"alert_name": "KB SIEM TEST - Example"})
    check.issues = [
        {"type": "Unclassified", "custom_fields": {"usecasetype": "KB - CTR - Example"}}
    ]
    check.cases = [{"incident_id": "101", "assigned_user_pretty_name": "A. Analyst"}]
    check.xsoar = []
    runner = glc.Runner(None, 5, plan=True)
    page = glc.render([check], runner, "default (tenant)", "python scripts/go_live_check.py", 25)
    for heading in (
        "### 1. Who responds",
        "### 2. Incident type",
        "### 3. Playbook",
        "### 4. Expected events",
        "### Open items",
    ):
        assert heading in page
    assert "Case queue **CTR-SIEM**" in page
    assert "assignment group `abc123`" in page
    assert "A. Analyst ×1" in page
    assert "No XSOAR incident was made from any of its cases." in page
    assert "**9 alerts**" in page
    assert "NOT READY (1)" in page
