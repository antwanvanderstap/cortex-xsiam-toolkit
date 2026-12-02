"""Offline tests for the context-size audit.

Nothing here reaches a tenant: contexts are built by hand, the slice lister is
a function over a list of rows, and the reader is a dict lookup. What is held
to account is the yardstick, the search for where the bulk sits, the slicing
that must not drop an issue, and the outputs.
"""

from __future__ import annotations

import csv
import json

import audit_context_size as acs
import pytest

HOUR = acs.HOUR


def context(big: int = 5000) -> dict:
    return {
        "Small": {"a": 1},
        "subplaybook-40": {
            "PaloAltoNetworksXQL": {"GenericQuery": [{"results": ["x" * big]}, {"results": []}]},
            "note": "n",
        },
        "DBotScore": [{"Indicator": f"d{i}.example", "Score": 1} for i in range(20)],
    }


def measured(issue: str, playbook: str, size: int, key: str = "K") -> acs.Measured:
    return acs.Measured(
        issue=issue, playbook=playbook, status="completed", size=size, keys=[(key, size)]
    )


def evidence(items: list[acs.Measured]) -> acs.Evidence:
    return acs.Evidence(
        tenant="https://t.example", days=3, read_at="2026-12-02T00:00:00+00:00",
        listed=len(items), issues=items, cost=0.01,
    )  # fmt: skip


# --------------------------------------------------------------------------
# measuring


def test_size_is_compact_json_in_bytes():
    assert acs.size_of({}) == 2
    assert acs.size_of({"a": 1, "b": [1, 2]}) == len('{"a":1,"b":[1,2]}')
    # Bytes, not characters: a two-byte character counts twice.
    assert acs.size_of("é") == 4


def test_measure_ranks_keys_and_adds_up():
    item = acs.measure("1", "PB", "completed", context())
    assert [key for key, _ in item.keys][0] == "subplaybook-40"
    assert item.size == acs.size_of(context())
    # The keys account for the total less the object's own punctuation.
    assert 0 < item.size - sum(size for _, size in item.keys) < 60


def test_heavy_paths_follow_the_bulk_down_to_the_value():
    item = acs.measure("1", "PB", "completed", context())
    paths = [path for path, _, _ in item.heavy]
    assert paths[:4] == [
        "subplaybook-40",
        "subplaybook-40.PaloAltoNetworksXQL",
        "subplaybook-40.PaloAltoNetworksXQL.GenericQuery",
        "subplaybook-40.PaloAltoNetworksXQL.GenericQuery[0]",
    ]
    # The light sibling and the light list item are not reported.
    assert not any("note" in path or "[1]" in path or path == "Small" for path in paths)
    shapes = {path: shape for path, _, shape in item.heavy}
    assert shapes["subplaybook-40.PaloAltoNetworksXQL.GenericQuery"] == "list[2]"


def test_a_list_heavy_by_count_is_reported_once():
    many = {"Domain": [{"Name": f"d{i}.example"} for i in range(500)], "x": 1}
    item = acs.measure("1", "PB", "completed", many)
    assert [(path, shape) for path, _, shape in item.heavy] == [("Domain", "list[500]")]


def test_an_empty_or_odd_context_measures_without_keys():
    assert acs.measure("1", "PB", "completed", {}).size == 2
    odd = acs.measure("1", "PB", "completed", ["not", "a", "dict"])
    assert odd.keys == [] and odd.size > 2


# --------------------------------------------------------------------------
# listing


def lister_over(rows: list[tuple[int, str]], limit: int, calls: list | None = None):
    def lister(lo: int, hi: int):
        if calls is not None:
            calls.append((lo, hi))
        inside = [
            {"entity_id": issue, "playbook_name": "PB"} for at, issue in rows if lo <= at < hi
        ]
        return inside[:limit], len(inside) > limit

    return lister


def test_listing_halves_a_slice_that_does_not_fit():
    rows = [(i * 60_000, str(i)) for i in range(300)]  # 300 issues in five hours
    calls: list = []
    issues = acs.list_issues(lister_over(rows, limit=100, calls=calls), 0, 12 * HOUR)
    assert len(issues) == 300
    assert len(calls) > 2  # the busy slice was split


def test_listing_keeps_one_row_per_issue_across_slices():
    rows = [(1 * HOUR, "7"), (8 * HOUR, "7"), (9 * HOUR, "8")]
    assert sorted(acs.list_issues(lister_over(rows, limit=100), 0, 12 * HOUR)) == ["7", "8"]


def test_listing_warns_when_one_minute_overflows(capsys):
    rows = [(5, str(i)) for i in range(50)]
    issues = acs.list_issues(lister_over(rows, limit=10), 0, HOUR)
    assert len(issues) == 10
    assert "not listed" in capsys.readouterr().err


def test_a_read_that_fails_is_recorded_not_raised(monkeypatch):
    monkeypatch.setattr(acs.time, "sleep", lambda _: None)
    attempts = {"2": 0}

    def read(issue: str):
        if issue == "2":
            attempts["2"] += 1
            raise RuntimeError("403 not permitted")
        return {"K": "v"}

    rows = {"1": {"playbook_name": "PB", "playbook_status": "completed"}, "2": {}}
    out = {m.issue: m for m in acs.measure_all(rows, read, workers=2)}
    assert out["1"].size == acs.size_of({"K": "v"}) and not out["1"].error
    assert "403" in out["2"].error and attempts["2"] == 2


# --------------------------------------------------------------------------
# the analysis


def test_distribution_puts_each_issue_in_one_band():
    items = [measured("1", "A", 2), measured("2", "A", 20_000), measured("3", "A", 19_000_000)]
    bands = {label: count for label, count, _ in acs.distribution(items)}
    assert bands["empty"] == 1 and bands["10-50 KB"] == 1 and bands["over 10 MB"] == 1
    assert sum(bands.values()) == 3


def test_playbooks_are_ranked_by_median_not_by_one_outlier():
    items = [
        *[measured(f"a{i}", "Steady", 400_000) for i in range(5)],
        *[measured(f"b{i}", "Spiky", 10_000) for i in range(4)],
        measured("b9", "Spiky", 9_000_000, key="Whois"),
    ]
    rows = acs.by_playbook(items)
    assert [row.playbook for row in rows] == ["Steady", "Spiky"]
    spiky = rows[1]
    assert spiky.issues == 5 and spiky.largest == 9_000_000 and spiky.median == 10_000
    assert spiky.keys[0][0] == "Whois"


def test_key_weights_count_bytes_and_issues():
    items = [measured("1", "A", 100, key="Core"), measured("2", "A", 50, key="Core")]
    assert acs.key_weights(items) == [("Core", 150, 2)]


def test_unreadable_issues_stay_out_of_the_figures(capsys):
    broken = acs.Measured(issue="9", playbook="A", status="failed", error="403 refused")
    ev = evidence([measured("1", "A", 1000), broken])
    assert len(ev.measured) == 1 and len(ev.failed) == 1
    acs.report(ev, top=5, drill=1)
    text = capsys.readouterr().out
    assert "1 measured, 1 unreadable" in text and "403 refused" in text


def test_report_shows_the_bulk_of_the_largest_issue(capsys):
    big = acs.measure("42", "Dice", "waiting", context(50_000))
    acs.report(evidence([big, measured("1", "Other", 100)]), top=5, drill=1)
    text = capsys.readouterr().out
    assert "subplaybook-40.PaloAltoNetworksXQL.GenericQuery" in text
    assert text.index("42") < text.index("Heaviest keys")


# --------------------------------------------------------------------------
# outputs


def test_evidence_round_trips(tmp_path):
    ev = evidence([acs.measure("42", "Dice", "waiting", context())])
    path = acs.save(ev, tmp_path / "kept")
    assert oct(path.stat().st_mode)[-3:] == "600"
    again = acs.load(tmp_path / "kept")
    assert again.to_json() == ev.to_json()
    # Sizes and names only: no value from the context is written.
    assert "xxxx" not in path.read_text()


def test_csv_is_one_row_per_issue_largest_first(tmp_path):
    ev = evidence([measured("1", "A", 10), acs.measure("42", "Dice", "waiting", context())])
    out = tmp_path / "sizes.csv"
    acs.write_csv(out, ev)
    rows = list(csv.DictReader(out.open()))
    assert [row["issue"] for row in rows] == ["42", "1"]
    assert rows[0]["largest_key"] == "subplaybook-40"
    assert rows[0]["heaviest_path"].startswith("subplaybook-40.PaloAltoNetworksXQL.GenericQuery")


def test_outputs_are_refused_inside_the_repository():
    with pytest.raises(SystemExit, match="refusing to write tenant data"):
        acs.safe_path(acs.Path(acs.__file__).resolve().parent / "sizes.csv")


def test_from_dir_reruns_without_the_tenant(tmp_path, capsys, monkeypatch):
    acs.save(evidence([measured("1", "A", 1234)]), tmp_path)
    monkeypatch.setattr(acs, "read_tenant", lambda args: pytest.fail("reached the tenant"))
    assert acs.main(["--from-dir", str(tmp_path), "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["issues"][0]["size"] == 1234
