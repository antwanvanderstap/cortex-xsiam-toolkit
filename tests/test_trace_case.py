"""Offline tests for the case trace.

The tenant answers are built by hand in the shapes XSIAM and XSOAR return; the
verdict — which instance could have fetched a case, and why none did — is what
this script adds, and is held to the cases that motivated it: a case starred
after the fetch window, a case dropped by a pre-process rule, a case resolved
before a fetch, and a playbook that closed its own investigation.
"""

from __future__ import annotations

import csv
import json

import pytest
import trace_case as tc

HOUR = 3_600_000
T0 = 1790142371000  # 2026-09-23 05:46 UTC
NOW = T0 + 30 * 24 * HOUR  # long after, so nothing reads as pending

WIDE = "XDR_Wide"
CORR = "XDR_Correlation"


def cond(field, op, value):
    return {
        "operator": op,
        "left": {"value": {"simple": field}, "isContext": True},
        "right": {"value": {"simple": value}, "isContext": False},
    }


def ledger(case_id, issue, at_iso):
    return json.dumps({"Star": {f"INCIDENT-{case_id}": {"issue_id": issue, "claimed_at": at_iso}}})


def raw_case(case_id="475718", star_iso="2026-09-23T17:41:18Z", **over):
    base = {
        "incident_id": case_id,
        "incident_name": "Large Upload (Generic)",
        "creation_time": T0,
        "status": "new",
        "starred": True,
        "incident_sources": ["XDR Analytics"],
        "custom_fields": {
            "actionledger": ledger(case_id, "200299092", star_iso) if star_iso else None
        },
    }
    base.update(over)
    return base


def instances():
    return [
        tc.FetchInstance(WIDE, 8 * HOUR, ["new", "under_investigation"], True, 1),
        tc.FetchInstance(CORR, 20 * HOUR, ["new", "under_investigation"], True, 75),
    ]


def rules():
    return [
        tc.DropRule(
            "keep non-correlation out of the correlation instance",
            "drop",
            [
                [cond("sourceInstance", "isEqualString", CORR)],
                [cond("alertsource", "isNotEqualString", "Correlation")],
            ],
        ),
        tc.DropRule("test alerts", "drop", [[cond("name", "containsGeneral", "SIEM TEST")]]),
    ]


# ---------------------------------------------------------------- pure pieces


@pytest.mark.parametrize(
    "text,expected",
    [
        ("8 hours", 8 * HOUR),
        ("20 hours", 20 * HOUR),
        ("1 hour", HOUR),
        ("3 days", 72 * HOUR),
        ("", None),
        ("soon", None),
    ],
)
def test_window_ms(text, expected):
    assert tc.window_ms(text) == expected


def test_span():
    assert tc.span(11 * HOUR + 55 * 60_000) == "11h55m"
    assert tc.span(2 * 60_000) == "2m"
    assert tc.span(76 * HOUR) == "3d4h"


def test_star_claim_reads_the_ledger_for_this_case_only():
    fields = {"actionledger": ledger("475718", "200299092", "2026-09-23T17:41:18Z")}
    at, issue = tc.star_claim("475718", fields)
    assert issue == "200299092"
    assert at == T0 + 11 * HOUR + 55 * 60_000 + 7_000
    assert tc.star_claim("999", fields) == (None, "")
    assert tc.star_claim("475718", {"actionledger": "not json"}) == (None, "")


def test_case_from_takes_xsoarid_from_custom_fields():
    case = tc.case_from(raw_case(custom_fields={"xsoarid": "1350164"}))
    assert case.xsoar_id == "1350164"
    assert case.star_at is None


def test_instances_from_keeps_fetching_xdr_instances_for_this_tenant():
    def inst(name, url, fetch="true", brand=tc.XDR_BRAND, enabled="true"):
        return {
            "name": name,
            "brand": brand,
            "enabled": enabled,
            "data": [
                {"name": "url", "value": url},
                {"name": "isFetch", "value": fetch},
                {"name": "starred", "value": True},
                {"name": "starred_incidents_fetch_window", "value": "8 hours"},
                {"name": "status", "value": ["new"]},
                {"name": "max_fetch", "value": "1"},
                {"name": "incidentType", "value": "XDR Incident"},
            ],
        }

    reply = {
        "instances": [
            inst("ours", "https://api-t.example"),
            inst("other tenant", "https://api-other.example"),
            inst("not fetching", "https://api-t.example", fetch="false"),
            inst("disabled", "https://api-t.example", enabled="false"),
            inst("ioc feed", "https://api-t.example", brand="Cortex XDR - IOC"),
        ]
    }
    found = tc.instances_from(reply, "https://api-t.example")
    assert [i.name for i in found] == ["ours"]
    assert found[0].window_ms == 8 * HOUR
    assert found[0].max_fetch == 1
    assert found[0].starred_only


def test_rules_from_keeps_enabled_drops():
    reply = [
        {"name": "a", "enabled": True, "action": "drop", "newEventFilters": []},
        {"name": "b", "enabled": False, "action": "drop"},
        {"name": "c", "enabled": True, "action": "script"},
    ]
    assert [r.name for r in tc.rules_from(reply)] == ["a"]


def test_matches_is_an_and_of_or_groups():
    view = {"name": "XDR Incident 1 - KB SIEM TEST x", "alertsource": "Correlation"}
    assert tc.matches([[cond("name", "containsGeneral", "siem test")]], view) is True
    assert tc.matches(
        [[cond("alertsource", "isEqualString", "ASM"), cond("name", "containsGeneral", "TEST")]],
        view,
    )
    assert (
        tc.matches(
            [
                [cond("name", "containsGeneral", "TEST")],
                [cond("alertsource", "isEqualString", "ASM")],
            ],
            view,
        )
        is False
    )


def test_a_field_the_fetch_does_not_set_reads_empty():
    rule = [[cond("emailsubject", "containsGeneral", "Undeliverable")]]
    assert tc.matches(rule, {"name": "x"}) is False


def test_a_condition_against_a_list_cannot_be_told():
    listed = cond("emailfrom", "inList", "SomeList")
    assert tc.matches([[listed]], {"name": "x"}) is None


# ---------------------------------------------------------------- verdicts


def test_starred_after_the_window_and_dropped_elsewhere_is_outside_window():
    case = tc.case_from(raw_case())
    v = tc.verdict(case, instances(), rules(), [], now_ms=NOW)
    assert v.code == "outside_window"
    wide, corr = v.checks
    assert wide.ok is False and "11h55m" in wide.reason and "outside" in wide.reason
    assert corr.ok is False and "keep non-correlation out" in corr.reason


def test_delivered_when_xsoar_has_it():
    case = tc.case_from(raw_case())
    assert tc.verdict(case, instances(), rules(), ["1350164"], now_ms=NOW).code == "delivered"


def test_test_alerts_are_dropped():
    case = tc.case_from(raw_case(incident_name="KB SIEM TEST - x", star_iso="2026-09-23T05:47:00Z"))
    case.sources = ["Correlation"]
    v = tc.verdict(case, instances(), rules(), [], now_ms=NOW)
    assert v.code == "dropped"
    assert all("test alerts" in c.reason for c in v.checks)


def test_resolved_before_the_fetch_is_status():
    case = tc.case_from(
        raw_case(
            star_iso="2026-09-23T05:48:00Z",
            status="resolved_auto_resolve",
            resolved_timestamp=T0 + 2 * 60_000,
        )
    )
    v = tc.verdict(case, instances(), rules(), [], now_ms=NOW)
    assert v.code == "status"
    assert "resolved" in v.text


def test_in_window_and_open_is_should_have_with_the_backlog():
    case = tc.case_from(raw_case(star_iso="2026-09-23T06:00:00Z"))
    v = tc.verdict(case, instances(), rules(), [], now_ms=NOW)
    assert v.code == "should_have"
    assert WIDE in v.text and "max_fetch 1" in v.text


def test_a_fresh_star_is_pending():
    case = tc.case_from(raw_case(star_iso="2026-09-23T06:00:00Z"))
    v = tc.verdict(case, instances(), rules(), [], now_ms=case.star_at + 60_000)
    assert v.code == "pending"


def test_no_ledger_claim_is_unclear():
    case = tc.case_from(raw_case(star_iso=None))
    v = tc.verdict(case, instances(), [], [], now_ms=NOW)
    assert v.code == "unclear"


def test_unstarred_with_a_failed_run_is_playbook_failed():
    case = tc.case_from(raw_case(starred=False, star_iso=None))
    stuck = [{"entity_id": "1", "playbook_name": "Case Analysis", "playbook_status": "failed"}]
    v = tc.verdict(case, instances(), rules(), [], stuck, now_ms=NOW)
    assert v.code == "playbook_failed"
    assert "Case Analysis (failed)" in v.text


def test_a_waiting_run_after_close_investigation_is_closed_by_playbook():
    case = tc.case_from(raw_case(starred=False, star_iso=None))
    stuck = [{"entity_id": "7", "playbook_name": "BIOC Handling", "playbook_status": "waiting"}]
    v = tc.verdict(
        case, instances(), rules(), [], stuck, now_ms=NOW, closed_by={"7": "Close for scanner"}
    )
    assert v.code == "closed_by_playbook"
    assert "Close for scanner" in v.text


def test_unstarred_with_clean_runs_is_not_starred():
    case = tc.case_from(raw_case(starred=False, star_iso=None))
    assert tc.verdict(case, instances(), rules(), [], [], now_ms=NOW).code == "not_starred"


# ---------------------------------------------------------------- outputs


def test_csv_is_refused_inside_the_repository(tmp_path):
    with pytest.raises(SystemExit):
        tc.safe_path(tc.Path(tc.__file__).resolve().parent / "out.csv")
    assert tc.safe_path(tmp_path / "x" / "out.csv").parent.is_dir()


def test_csv_rows(tmp_path):
    case = tc.case_from(raw_case())
    result = {"rows": [(case, tc.verdict(case, instances(), rules(), [], now_ms=NOW))]}
    path = tmp_path / "undelivered.csv"
    tc.write_csv(path, result)
    rows = list(csv.DictReader(path.open()))
    assert rows[0]["case_id"] == "475718"
    assert rows[0]["verdict"] == "outside_window"
    assert rows[0]["star_after"] == "11h55m"
    assert oct(path.stat().st_mode & 0o777) == "0o600"


def test_as_json_flattens_dataclasses():
    case = tc.case_from(raw_case())
    data = json.loads(
        tc.as_json(
            {"case": case, "verdict": tc.verdict(case, instances(), rules(), [], now_ms=NOW)}
        )
    )
    assert data["case"]["id"] == "475718"
    assert data["verdict"]["code"] == "outside_window"


def test_parser_needs_a_mode():
    with pytest.raises(SystemExit):
        tc.build_parser().parse_args([])
    assert tc.build_parser().parse_args(["--case", "1"]).case == "1"
