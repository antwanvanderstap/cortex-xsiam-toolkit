"""Offline tests for the playbook-failure audit.

The evidence is what the tenant answers; the analysis is what this script adds.
Nothing here reaches a tenant: an Evidence object is built by hand in the
shape the datasets return, and the grouping, the contrast that finds a
playbook run on the wrong alerts, and the outputs are held to it.
"""

from __future__ import annotations

import csv
import json

import audit_playbook_failures as apf
import pytest

GCP = "af3c"
ENRICH = "a7e8"
PARENT = "2b4a"

T0 = 1789494604000  # 2026-09-15 17:50 UTC
DAY = 86_400_000


def error(issue, playbook, task, script="", message="", kind="regular", at=T0):
    return {
        "entity_id": str(issue),
        "task_playbook_id": playbook,
        "task_name": task,
        "script_name": script,
        "type": kind,
        "message": message,
        "_time": at,
    }


def evidence(**over) -> apf.Evidence:
    base = {
        "tenant": "https://t.example",
        "days": 7,
        "read_at": "2026-09-22T14:00:00+00:00",
        "runs": [
            {
                "playbook_id": GCP,
                "playbook_name": "GCP OOTB",
                "playbook_status": "waiting",
                "runs": 67,
            },
            {
                "playbook_id": GCP,
                "playbook_name": "GCP OOTB",
                "playbook_status": "completed",
                "runs": 16,
            },
            {
                "playbook_id": ENRICH,
                "playbook_name": "Enrich Host",
                "playbook_status": "failed",
                "runs": 18,
            },
            {
                "playbook_id": ENRICH,
                "playbook_name": "Enrich Host",
                "playbook_status": "completed",
                "runs": 12000,
            },
            {
                "playbook_id": PARENT,
                "playbook_name": "Enrichments",
                "playbook_status": "failed",
                "runs": 18,
            },
        ],
        "stuck": [],
        "errors": [
            *[
                error(100 + i, GCP, "Set Issue Fields", "Builtin|||setIssue", at=T0 + i * 1000)
                for i in range(3)
            ],
            error(200, GCP, "Set Issue Fields", "Builtin|||setIssue", at=T0 + DAY),
            error(
                300,
                ENRICH,
                "PC or Server",
                message="The output [] didn't satisfy",
                kind="condition",
                at=T0 + 2 * DAY,
            ),
            error(300, PARENT, "Enrich Destination Host", kind="playbook", at=T0 + 2 * DAY),
            error("job-abc", GCP, "Set Issue Fields", "Builtin|||setIssue"),
        ],
        "alerts": {
            "100": {
                "alert_name": "Hidden PowerShell",
                "alert_source": "XDR_BIOC",
                "severity": "MEDIUM",
            },
            "101": {
                "alert_name": "Hidden PowerShell",
                "alert_source": "XDR_BIOC",
                "severity": "MEDIUM",
            },
            "102": {
                "alert_name": "Linux PrivEsc",
                "alert_source": "XDR_BIOC",
                "severity": "MEDIUM",
            },
            "200": {
                "alert_name": "Hidden PowerShell",
                "alert_source": "XDR_BIOC",
                "severity": "MEDIUM",
            },
            "300": {"alert_name": "PNG data hiding", "alert_source": "XDR_BIOC", "severity": "LOW"},
            "900": {
                "alert_name": "GCP logging sink deletion",
                "alert_source": "XDR_ANALYTICS_BIOC",
                "severity": "HIGH",
            },
            "901": {
                "alert_name": "GCP logging sink deletion",
                "alert_source": "XDR_ANALYTICS_BIOC",
                "severity": "HIGH",
            },
        },
        "completed": {f"{GCP}|Set Issue Fields|Builtin|||setIssue|": ["900", "901"]},
    }
    return apf.Evidence.from_json({**base, **over})


# --- grouping ---------------------------------------------------------------


def test_errors_are_grouped_by_playbook_task_script_and_message_largest_first():
    groups = apf.groups_of(evidence())
    assert [(g.playbook, g.task, g.count) for g in groups] == [
        ("GCP OOTB", "Set Issue Fields", 5),
        ("Enrich Host", "PC or Server", 1),
        ("Enrichments", "Enrich Destination Host", 1),
    ]
    gcp = groups[0]
    assert len(gcp.issues) == 5 and gcp.message == ""
    assert (apf.when(gcp.first), apf.when(gcp.last)) == ("2026-09-15 17:50", "2026-09-16 17:50")


def test_the_alerts_behind_a_group_are_counted_and_a_job_has_none():
    gcp = apf.groups_of(evidence())[0]
    assert gcp.names == {"Hidden PowerShell": 3, "Linux PrivEsc": 1, "(job, no alert)": 1}
    assert apf.alert_name(evidence(), "777") == "(alert not in window)"


def test_a_failed_sub_playbook_is_a_cascade_not_a_root():
    groups = {g.task: g for g in apf.groups_of(evidence())}
    assert groups["Enrich Destination Host"].cascade
    assert not groups["PC or Server"].cascade and "didn't satisfy" in groups["PC or Server"].message


def test_the_contrast_names_the_alerts_a_task_errors_on_and_never_completes_on():
    """The GCP finding: every completion is a GCP alert, every error is not."""
    gcp = apf.groups_of(evidence())[0]
    done, only = apf.contrast(evidence(), gcp)
    assert done == {"GCP logging sink deletion": 2}
    assert only == ["Hidden PowerShell", "Linux PrivEsc", "(job, no alert)"]
    assert apf.contrast(evidence(), apf.groups_of(evidence())[2]) == ({}, [])


def test_a_message_is_read_from_error_or_the_errors_list_and_flattened():
    assert apf.message_of({"error": " a \n b "}) == "a b"
    assert apf.message_of({"error": None, "errors": ["x", "", "y"]}) == "x | y"
    assert apf.message_of({"errors": []}) == ""


# --- the tables --------------------------------------------------------------


def test_stuck_runs_and_totals_come_from_the_final_status_per_run():
    assert apf.stuck_by_playbook(evidence()) == [
        ("GCP OOTB", "waiting", 67),
        ("Enrich Host", "failed", 18),
        ("Enrichments", "failed", 18),
    ]
    assert apf.run_totals(evidence()) == {"waiting": 67, "completed": 12016, "failed": 36}


def test_the_timeline_counts_errors_per_utc_day_and_task():
    assert apf.timeline(evidence()) == [
        ("2026-09-15", "Set Issue Fields", 4),
        ("2026-09-16", "Set Issue Fields", 1),
        ("2026-09-17", "PC or Server", 1),
        ("2026-09-17", "Enrich Destination Host", 1),
    ]


def test_the_report_reads_top_to_bottom(capsys):
    apf.report(evidence())
    out = capsys.readouterr().out
    assert "67  waiting   GCP OOTB" in out
    assert "1. GCP OOTB › Set Issue Fields [Builtin|||setIssue]" in out
    assert "none recorded" in out and "completed on: GCP logging sink deletion (2)" in out
    assert "errors only on: Hidden PowerShell, Linux PrivEsc" in out
    assert "a sub-playbook that failed" in out
    assert "2026-09-17     1  PC or Server" in out


# --- the files -----------------------------------------------------------------


def test_the_csv_has_one_row_per_group_with_the_contrast(tmp_path):
    path = tmp_path / "out" / "failures.csv"
    apf.write_csv(apf.safe_path(path), evidence())
    with path.open(encoding="utf-8") as handle:
        rows = list(csv.DictReader(handle))
    assert list(rows[0]) == list(apf.CSV_COLUMNS)
    assert rows[0]["errors"] == "5" and rows[0]["issues"] == "5"
    assert rows[0]["completed_on"] == "GCP logging sink deletion (2)"
    assert rows[2]["cascade"] == "yes" and rows[1]["cascade"] == ""
    assert oct(path.stat().st_mode)[-3:] == "600"


def test_the_pdf_is_written_owner_only(tmp_path):
    path = tmp_path / "failures.pdf"
    apf.write_pdf(path, evidence())
    assert path.read_bytes().startswith(b"%PDF") and oct(path.stat().st_mode)[-3:] == "600"


def test_the_evidence_survives_a_save_and_a_load(tmp_path):
    saved = apf.save(evidence(), tmp_path / "keep")
    again = apf.load(tmp_path / "keep")
    assert again.to_json() == evidence().to_json()
    assert json.loads(saved.read_text())["tenant"] == "https://t.example"
    assert oct(saved.stat().st_mode)[-3:] == "600"


def test_output_inside_the_repository_is_refused():
    with pytest.raises(SystemExit, match="inside the repository"):
        apf.safe_path(apf.Path(apf.__file__).parent.parent / "docs" / "failures.pdf")


def test_the_analysis_runs_from_a_saved_directory_without_a_tenant(tmp_path, capsys, monkeypatch):
    apf.save(evidence(), tmp_path / "keep")
    monkeypatch.setattr(apf, "read_tenant", lambda *a, **k: pytest.fail("the tenant was read"))
    assert apf.main(["--from-dir", str(tmp_path / "keep"), "--csv", str(tmp_path / "f.csv")]) == 0
    assert "task errors, largest group first" in capsys.readouterr().out
    assert (tmp_path / "f.csv").exists()
