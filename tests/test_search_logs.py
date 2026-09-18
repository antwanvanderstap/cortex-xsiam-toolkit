"""Offline tests for the log search.

Two things here can be quietly wrong and look fine. The window: a time read in
the wrong zone returns a plausible page of the wrong afternoon. And the cost:
an audit API is free and a dataset is not, so which one a source is, and what a
run says it did, has to be right before anything is sent.
"""

from __future__ import annotations

import argparse
from datetime import UTC, datetime, timedelta, timezone

import pytest
import search_logs as sl

NOW = datetime(2026, 9, 18, 12, 0, tzinfo=timezone(timedelta(hours=-4)))


# --- the time frame -------------------------------------------------------


@pytest.mark.parametrize(
    "text, back",
    [("90m", timedelta(minutes=90)), ("24h", timedelta(hours=24)), ("7d", timedelta(days=7))],
)
def test_a_span_is_measured_back_from_now(text, back):
    assert sl.parse_when(text, NOW) == NOW - back


def test_two_weeks_and_now():
    assert sl.parse_when("2w", NOW) == NOW - timedelta(weeks=2)
    assert sl.parse_when("now", NOW) == NOW


def test_a_time_with_no_offset_is_local_time():
    when = sl.parse_when("2026-09-17T14:30", NOW)
    assert when.tzinfo is not None
    assert when.replace(tzinfo=None) == datetime(2026, 9, 17, 14, 30)


def test_a_time_with_an_offset_keeps_it():
    assert sl.parse_when("2026-09-17T14:30Z", NOW) == datetime(2026, 9, 17, 14, 30, tzinfo=UTC)


def test_a_bare_date_is_its_midnight():
    assert sl.parse_when("2026-09-17", NOW).replace(tzinfo=None) == datetime(2026, 9, 17)


@pytest.mark.parametrize("text", ["yesterday", "24", "h24", ""])
def test_anything_else_is_refused_with_the_forms_that_work(text):
    with pytest.raises(sl.RefusedError, match="90m, 24h, 7d, 2w"):
        sl.parse_when(text, NOW)


def test_until_defaults_to_now():
    assert sl.window("1h", None, NOW) == (NOW - timedelta(hours=1), NOW)


def test_an_empty_or_backwards_window_is_refused():
    with pytest.raises(sl.RefusedError, match="window is empty"):
        sl.window("1h", "2h", NOW)


def test_a_window_ending_in_the_future_is_refused():
    with pytest.raises(sl.RefusedError, match="in the future"):
        sl.window("1h", "2026-09-19T00:00-04:00", NOW)


def test_the_window_is_shown_in_local_time_and_in_utc():
    text = sl.describe_window(NOW - timedelta(hours=2), NOW)
    assert "2026-09-18 10:00" in text and "(2026-09-18 14:00 UTC)" in text
    assert "[2:00:00]" in text


# --- which sources cost quota ---------------------------------------------


def test_the_audit_apis_are_free_and_every_dataset_is_not():
    free = {name for name, source in sl.SOURCES.items() if not source.spends_quota}
    assert free == {"management", "agents"}
    assert all(source.dataset for source in sl.SOURCES.values() if source.spends_quota)


# --- the audit APIs -------------------------------------------------------


def options(**given):
    base = {
        "user": [],
        "result": [],
        "type": [],
        "sub_type": [],
        "contains": None,
        "limit": 200,
        "max_scan": 20000,
    }
    return argparse.Namespace(**{**base, **given})


def test_the_window_goes_to_the_server_in_epoch_milliseconds():
    start, end = NOW - timedelta(hours=1), NOW
    filters = sl.api_filters(sl.SOURCES["management"], start, end, options())
    assert filters == [
        {"field": "timestamp", "operator": "gte", "value": int(start.timestamp() * 1000)},
        {"field": "timestamp", "operator": "lte", "value": int(end.timestamp() * 1000)},
    ]


def test_who_what_and_result_are_filtered_on_the_server():
    given = options(user=["a@x.com"], result=["fail"], type=["XSOAR"], sub_type=["Edit - List"])
    filters = sl.api_filters(sl.SOURCES["management"], NOW - timedelta(hours=1), NOW, given)
    assert {f["field"]: f["value"] for f in filters[2:]} == {
        "email": ["a@x.com"],
        "result": ["FAIL"],
        "type": ["XSOAR"],
        "sub_type": ["Edit - List"],
    }


def test_a_filter_the_source_does_not_have_is_refused():
    with pytest.raises(sl.RefusedError, match="agents cannot be filtered with --user"):
        sl.api_filters(sl.SOURCES["agents"], NOW - timedelta(hours=1), NOW, options(user=["a@x"]))


class Audit:
    """An audit API holding ``total`` rows, newest first, a page at a time."""

    def __init__(self, total):
        self.rows = [{"AUDIT_ID": i, "AUDIT_DESCRIPTION": f"row {i}"} for i in range(total)]
        self.requests = []

    def post(self, endpoint, request):
        self.requests.append(request)
        page = self.rows[request["search_from"] : request["search_to"]]
        return {"reply": {"data": page, "total_count": len(self.rows)}}


def search(client, **given):
    start, end = NOW - timedelta(hours=1), NOW
    return sl.search_api(client, sl.SOURCES["management"], start, end, options(**given))


def test_paging_stops_once_the_limit_is_met_and_never_asks_for_more_than_a_page():
    client = Audit(1000)
    rows, total, read = search(client, limit=150)
    assert (len(rows), total, read) == (150, 1000, 200)
    assert all(r["search_to"] - r["search_from"] == sl.PAGE for r in client.requests)
    assert client.requests[0]["sort"] == {"field": "timestamp", "keyword": "desc"}


def test_paging_stops_at_the_end_of_the_window():
    rows, total, read = search(Audit(130))
    assert (len(rows), total, read) == (130, 130, 130)


def test_contains_keeps_reading_until_it_has_enough_matches():
    rows, _, read = search(Audit(1000), contains="ROW 25", limit=5)
    assert [r["AUDIT_ID"] for r in rows] == [25, 250, 251, 252, 253]
    assert read == 300


def test_contains_gives_up_at_max_scan():
    rows, total, read = search(Audit(1000), contains="nothing like it", max_scan=400)
    assert (rows, total, read) == ([], 1000, 400)


# --- datasets -------------------------------------------------------------


def test_the_query_filters_then_sorts_newest_first_then_limits():
    query = sl.build_query("collection_auditing", ['classification != "INFORMATION"'], 50)
    assert query.splitlines() == [
        "dataset = collection_auditing",
        '| filter classification != "INFORMATION"',
        "| sort desc _time",
        "| limit 50",
    ]


@pytest.mark.parametrize("name", ["x | limit 1", "a;b", "", "9lives"])
def test_a_dataset_name_that_is_not_one_is_refused(name):
    with pytest.raises(sl.RefusedError, match="not a dataset name"):
        sl.build_query(name, [], 10)


def test_print_query_shows_the_query_and_the_window_and_sends_nothing(capsys, monkeypatch):
    monkeypatch.setattr(sl, "load_profile", lambda *_: pytest.fail("a profile was loaded"))
    assert sl.main(["integrations", "--since", "8h", "--print-query"]) == 0
    out = capsys.readouterr().out
    assert "dataset = collection_auditing" in out and "UTC" in out


def test_since_is_required(capsys):
    with pytest.raises(SystemExit):
        sl.main(["management"])
    assert "--since is required" in capsys.readouterr().err


def test_audit_filters_on_a_dataset_and_xql_on_an_audit_api_are_both_refused(capsys):
    for argv in (
        ["integrations", "--since", "1h", "--user", "a@x"],
        ["management", "--since", "1h", "--where", "x = 1"],
    ):
        with pytest.raises(SystemExit):
            sl.main(argv)
    err = capsys.readouterr().err
    assert "are for the audit APIs" in err and "--where is XQL" in err


# --- output ---------------------------------------------------------------


def test_the_csv_is_refused_inside_the_repository(tmp_path):
    with pytest.raises(sl.RefusedError, match="inside the repository"):
        sl.safe_csv_path(sl.Path(sl.__file__).parent.parent / "docs" / "audit.csv")


def test_the_csv_carries_every_field_and_a_readable_time(tmp_path):
    rows = [{"_time": 1789750121000, "description": "parse failed", "extra": {"a": 1}}]
    path = tmp_path / "out.csv"
    sl.write_csv(path, rows, sl.SOURCES["integrations"])
    header, line = path.read_text().splitlines()
    assert header == "when,_time,description,extra"
    assert "parse failed" in line and line.startswith("2026-09-")
    assert oct(path.stat().st_mode)[-3:] == "600"


def test_a_row_is_shown_with_its_text_in_full(capsys):
    text = "x" * 400
    sl.print_rows(
        [{"_time": 1789750121000, "classification": "WARNING", "description": text}],
        sl.SOURCES["integrations"],
    )
    out = capsys.readouterr().out
    assert "WARNING" in out and text in out
