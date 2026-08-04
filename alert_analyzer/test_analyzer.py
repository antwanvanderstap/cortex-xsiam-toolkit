"""Offline tests. Every fixture is written in-test, so nothing here needs a tenant.

The cases that matter are the parsing ones: an export that decodes wrong or
splits on the wrong delimiter produces a confident, wrong report, which is worse
than an error.
"""

from __future__ import annotations

import json

import pandas as pd
import pytest

from alert_analyzer.analyze import analyse, candidate_dimensions, group_by
from alert_analyzer.cli import main
from alert_analyzer.loader import load_table, normalise_columns, to_csv
from alert_analyzer.report import render_json, render_text
from alert_analyzer.schema import resolve_roles

HEADERS = [
    "Alert ID",
    "Detection Timestamp",
    "Alert Name",
    "Severity",
    "Category",
    "Host Name",
    "User Name",
    "MITRE Tactic ID & Name",
    "Number of Events",
]
# Row 2 carries two tactics in one cell and row 3 has no user — both are shapes
# the real exports produce, and both are asserted on below.
ROWS = [
    [
        "1",
        "2026-07-20 08:15:00",
        "Failed logon burst",
        "Low",
        "Credential Access",
        "KB-LT-01",
        "j.mercer",
        "TA0006 - Credential Access",
        "12",
    ],
    [
        "2",
        "2026-07-20 09:00:00",
        "Behavioral threat",
        "High",
        "Malware",
        "KB-LT-01",
        "s.okafor",
        "TA0005 - Defense Evasion, TA0002 - Execution",
        "3",
    ],
    [
        "3",
        "2026-07-21 22:30:00",
        "Failed logon burst",
        "Low",
        "Credential Access",
        "KB-LT-02",
        "",
        "TA0006 - Credential Access",
        "7",
    ],
    [
        "4",
        "2026-07-22 11:45:00",
        "WildFire malware",
        "Critical",
        "Malware",
        "KB-LT-01",
        "j.mercer",
        "TA0002 - Execution",
        "1",
    ],
]


def _tsv(headers: list[str], rows: list[list[str]]) -> str:
    return "\n".join("\t".join(cells) for cells in [headers, *rows]) + "\n"


@pytest.fixture
def export(tmp_path):
    path = tmp_path / "alerts.tsv"
    path.write_text(_tsv(HEADERS, ROWS), encoding="utf-8")
    return path


# --- loading -------------------------------------------------------------


def test_loads_tab_delimited_export(export):
    load = load_table(export)
    assert (load.rows, load.columns) == (4, 9)
    assert load.delimiter == "\t"
    assert load.delimiter_name == "tab"


def test_headers_are_snake_cased():
    mapping = normalise_columns(["Alert ID", "MITRE Tactic ID & Name", " Host  Name "])
    assert mapping["Alert ID"] == "alert_id"
    assert mapping["MITRE Tactic ID & Name"] == "mitre_tactic_id_and_name"
    assert mapping[" Host  Name "] == "host_name"


def test_duplicate_headers_get_distinct_names():
    mapping = normalise_columns(["Status", "status", "STATUS"])
    assert list(mapping.values()) == ["status", "status_2", "status_3"]


def test_utf16_export_is_decoded(tmp_path):
    """Excel's "save as tab delimited" on Windows writes UTF-16, not UTF-8."""
    path = tmp_path / "alerts_utf16.tsv"
    path.write_text(_tsv(HEADERS, ROWS), encoding="utf-16")
    load = load_table(path)
    assert load.rows == 4
    assert load.encoding == "utf-16"
    assert "alert_name" in load.frame.columns


def test_comma_delimited_file_named_tsv(tmp_path):
    path = tmp_path / "mislabelled.tsv"
    path.write_text("Alert Name,Severity\nPort scan,Low\nImpossible traveler,High\n")
    load = load_table(path)
    assert load.delimiter == ","
    assert load.rows == 2


def test_quoted_field_containing_the_delimiter(tmp_path):
    path = tmp_path / "quoted.tsv"
    path.write_text(
        'Alert Name\tDescription\tSeverity\nRare LOLBIN\t"ran\tregsvr32\non the host"\tLow\n',
        encoding="utf-8",
    )
    load = load_table(path)
    assert load.rows == 1
    assert load.frame.loc[0, "severity"] == "low"  # ordered categorical, lowercased


def test_ragged_row_is_dropped_and_counted_not_shifted(tmp_path):
    """A row with a stray delimiter must not shift every other value one column.

    Left to itself, pandas "repairs" an over-long row by promoting the first
    column to the index — which silently moves hostnames into the user column.
    """
    path = tmp_path / "ragged.tsv"
    path.write_text(
        _tsv(["Alert Name", "Severity"], [["Port scan", "Low", "stray"], ["Foo", "High"]])
    )
    load = load_table(path)
    assert load.ragged_lines == 1
    assert list(load.frame.columns) == ["alert_name", "severity"]
    assert list(load.frame.index) == [0, 1]  # not indexed by alert_name
    # The stray field is lost, but every remaining value stays in its column.
    assert list(load.frame["alert_name"]) == ["Port scan", "Foo"]
    assert [str(s) for s in load.frame["severity"]] == ["low", "high"]


def test_ragged_lines_are_reported(tmp_path):
    path = tmp_path / "ragged.tsv"
    path.write_text(
        _tsv(["Alert Name", "Severity"], [["Port scan", "Low", "stray"], ["Foo", "High"]])
    )
    load = load_table(path)
    text = render_text(analyse(load.frame, roles=load.roles), load)
    assert "1 line(s) do not have the same field count as the header" in text


def test_empty_file_is_rejected(tmp_path):
    path = tmp_path / "empty.tsv"
    path.write_text("")
    with pytest.raises(ValueError, match="empty"):
        load_table(path)


def test_placeholders_count_as_missing(tmp_path):
    path = tmp_path / "blanks.tsv"
    path.write_text("Alert Name\tUser Name\nPort scan\t-\nPort scan\tN/A\nPort scan\tj.mercer\n")
    frame = load_table(path).frame
    assert frame["user_name"].notna().sum() == 1


# --- typing --------------------------------------------------------------


def test_timestamp_column_is_parsed(export):
    load = load_table(export)
    assert "detection_timestamp" in load.parsed_dates
    assert pd.api.types.is_datetime64_any_dtype(load.frame["detection_timestamp"])


def test_epoch_millisecond_timestamps(tmp_path):
    path = tmp_path / "epoch.tsv"
    path.write_text("Alert Name\tDetection Timestamp\nPort scan\t1753000000000\n")
    frame = load_table(path).frame
    assert frame["detection_timestamp"].dt.year.iloc[0] == 2025


def test_severity_sorts_by_rank_not_alphabet(export):
    severity = load_table(export).frame["severity"]
    assert severity.cat.ordered
    assert severity.max() == "critical"  # alphabetically "low" would win


def test_event_count_becomes_numeric_but_alert_id_does_not(export):
    frame = load_table(export).frame
    assert pd.api.types.is_numeric_dtype(frame["number_of_events"])
    assert not pd.api.types.is_numeric_dtype(frame["alert_id"])


def test_roles_resolve_for_both_export_vocabularies():
    ui = resolve_roles(["alert_name", "detection_timestamp", "host_name"])
    xql = resolve_roles(["alert_name", "_time", "agent_hostname"])
    assert ui["timestamp"] == "detection_timestamp"
    assert xql["timestamp"] == "_time"
    assert ui["host"] == "host_name" and xql["host"] == "agent_hostname"


# --- analysis ------------------------------------------------------------


def test_breakdown_counts_and_multivalue_split(export):
    load = load_table(export)
    result = analyse(load.frame, roles=load.roles)
    by_column = {b.column: b for b in result.breakdowns}

    names = by_column["alert_name"]
    assert names.counts["Failed logon burst"] == 2
    assert names.distinct == 3

    tactics = by_column["mitre_tactic_id_and_name"]
    assert tactics.exploded
    # Row 2 carries two tactics: 4 rows, 5 tags.
    assert tactics.total_rows == 4
    assert tactics.total_values == 5
    assert tactics.counts["TA0002 - Execution"] == 2


def test_identifier_and_measure_columns_are_not_broken_down(export):
    load = load_table(export)
    dims = candidate_dimensions(load.frame, load.roles)
    assert "alert_id" not in dims  # unique per row
    assert "number_of_events" not in dims  # a measure — summarised instead
    assert "severity" in dims


def test_measures_are_summarised(export):
    load = load_table(export)
    result = analyse(load.frame, roles=load.roles)
    events = next(n for n in result.numerics if n.column == "number_of_events")
    assert events.total == 23
    assert events.maximum == 12


def test_time_profile(export):
    load = load_table(export)
    result = analyse(load.frame, roles=load.roles)
    assert result.time is not None
    assert result.time.span_days == pytest.approx(2.15, abs=0.01)
    assert len(result.time.per_day) == 3
    assert int(result.time.per_hour.sum()) == 4


def test_group_by_returns_sorted_counts(export):
    frame = load_table(export).frame
    grouped = group_by(frame, ["severity", "alert_name"])
    assert grouped.iloc[0]["count"] == 2
    assert grouped.iloc[0]["alert_name"] == "Failed logon burst"
    assert grouped["count"].sum() == 4


def test_group_by_unknown_column_is_an_error(export):
    frame = load_table(export).frame
    with pytest.raises(KeyError, match="no such column"):
        group_by(frame, ["nonexistent"])


def test_default_grouping_is_severity_by_name(export):
    load = load_table(export)
    result = analyse(load.frame, roles=load.roles)
    assert "severity × alert_name" in result.groupings


def test_observations_flag_a_dominant_alert_name(export):
    load = load_table(export)
    result = analyse(load.frame, roles=load.roles)
    assert any("alert names carry" in note for note in result.observations)
    assert any("high or critical" in note for note in result.observations)


def test_duplicate_and_empty_columns_are_reported(tmp_path):
    path = tmp_path / "dupes.tsv"
    path.write_text(
        _tsv(
            ["Alert Name", "Severity", "Notes"],
            [
                ["Port scan", "Low", ""],
                ["Port scan", "Low", ""],
                ["Impossible traveler", "High", ""],
            ],
        )
    )
    load = load_table(path)
    result = analyse(load.frame, roles=load.roles)
    assert result.duplicate_rows == 1
    assert result.empty_columns == ["notes"]


def test_analysis_survives_a_file_with_no_known_fields(tmp_path):
    path = tmp_path / "unknown.tsv"
    path.write_text("Widget\tColour\nsprocket\tred\ncog\tblue\ncog\tred\n")
    load = load_table(path)
    result = analyse(load.frame, roles=load.roles)
    assert result.roles == {}
    assert result.time is None
    # Unrecognised columns are still profiled and still broken down.
    assert {b.column for b in result.breakdowns} == {"widget", "colour"}
    assert render_text(result, load)


# --- output --------------------------------------------------------------


def test_csv_round_trips(export, tmp_path):
    frame = load_table(export).frame
    out = to_csv(frame, tmp_path / "out" / "alerts.csv")
    assert out.exists()
    reloaded = pd.read_csv(out)
    assert len(reloaded) == 4
    assert list(reloaded.columns) == list(frame.columns)
    assert reloaded.loc[0, "detection_timestamp"] == "2026-07-20T08:15:00"


def test_json_report_is_valid_json(export):
    load = load_table(export)
    payload = json.loads(render_json(analyse(load.frame, roles=load.roles), load))
    assert payload["rows"] == 4
    assert payload["breakdowns"]["alert_name"]["counts"]["Failed logon burst"] == 2
    assert payload["time"]["span_days"] > 0
    assert payload["source"]["delimiter"] == "tab"


def test_text_report_mentions_the_headline_facts(export):
    load = load_table(export)
    text = render_text(analyse(load.frame, roles=load.roles), load)
    assert "What stands out" in text
    assert "Failed logon burst" in text
    assert "4 rows × 9 columns" in text


# --- cli -----------------------------------------------------------------


def test_cli_reports_and_writes_csv(export, tmp_path, capsys):
    out = tmp_path / "converted.csv"
    assert main([str(export), "--csv", str(out)]) == 0
    assert out.exists()
    assert "What stands out" in capsys.readouterr().out


def test_cli_group_by_accepts_roles(export, capsys):
    assert main([str(export), "--group-by", "host,severity"]) == 0
    assert "Grouping — host_name × severity" in capsys.readouterr().out


def test_cli_rejects_unknown_group_field(export, capsys):
    assert main([str(export), "--group-by", "nope"]) == 1
    assert "neither a column nor a known field role" in capsys.readouterr().err


def test_cli_missing_file(tmp_path, capsys):
    assert main([str(tmp_path / "absent.tsv")]) == 1
    assert "no such file" in capsys.readouterr().err


def test_cli_json_mode_emits_only_json(export, capsys):
    assert main([str(export), "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["columns"] == 9
