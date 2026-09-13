"""Offline tests for the PROD→DEV dataset round trip.

The parts worth testing without a tenant are the ones that can be wrong
*silently*: an event that keeps a tenant-internal field, a redaction that
matched nothing, a batch that exceeds what the collector takes, and the two
guards — same-tenant replay and a reshaping capture query — whose whole job is
to fire before a request is made.

The push and the queries are not covered; they need a tenant. What is covered
is everything decided before the first byte leaves.
"""

from __future__ import annotations

import gzip
import json
from argparse import Namespace
from pathlib import Path

import clone_dataset as cd
import pytest

ROW = {
    "_time": 1_700_000_000_000,
    "_id": "abc123",
    "_vendor": "google",
    "_collector_name": "gcp",
    "user": "alice@example.com",
    "port": 443,
    "protoPayload": {"methodName": "SetIamPolicy", "caller": "10.0.0.1"},
}


def prepared(rows: list[dict], **kwargs: object) -> tuple[list[dict], dict[str, int]]:
    kwargs.setdefault("capture_id", "20250101_000000")
    kwargs.setdefault("redact", [])
    kwargs.setdefault("drop", [])
    return cd.prepare(rows, **kwargs)  # type: ignore[arg-type]


# --------------------------------------------------------------------------
# prepare: an XQL row is not an ingestable event until this has run
# --------------------------------------------------------------------------


def test_internal_fields_are_stripped() -> None:
    events, _ = prepared([dict(ROW)])
    assert not [k for k in events[0] if k.startswith("_")]
    assert "user" in events[0] and "protoPayload" in events[0]


def test_original_time_survives_under_our_own_name() -> None:
    """The only record of when the event really happened; ingest overwrites _time."""
    events, _ = prepared([dict(ROW)])
    assert events[0][cd.SOURCE_TIME_FIELD] == ROW["_time"]


def test_missing_time_is_not_invented() -> None:
    events, _ = prepared([{"user": "bob"}])
    assert cd.SOURCE_TIME_FIELD not in events[0]


def test_every_event_gets_a_unique_traceable_id() -> None:
    events, _ = prepared([dict(ROW), dict(ROW), dict(ROW)])
    ids = [e[cd.ID_FIELD] for e in events]
    assert len(set(ids)) == 3
    assert all(i.startswith("20250101_000000-") for i in ids)
    assert {e[cd.BATCH_FIELD] for e in events} == {"20250101_000000"}


def test_a_clashing_source_field_is_refused_not_overwritten() -> None:
    with pytest.raises(cd.CloneError, match=cd.ID_FIELD):
        prepared([{cd.ID_FIELD: "theirs"}])


# --------------------------------------------------------------------------
# redaction
# --------------------------------------------------------------------------


def test_redaction_is_stable_within_a_capture() -> None:
    """Grouping must survive it: two events, same user, same pseudonym."""
    events, _ = prepared([dict(ROW), dict(ROW)], redact=["user"])
    assert events[0]["user"] == events[1]["user"]
    assert events[0]["user"] != ROW["user"]
    assert "example.com" not in json.dumps(events)


def test_distinct_values_stay_distinct() -> None:
    rows = [dict(ROW, user="alice"), dict(ROW, user="bob")]
    events, _ = prepared(rows, redact=["user"])
    assert events[0]["user"] != events[1]["user"]


def test_redaction_reaches_a_nested_field() -> None:
    events, _ = prepared([dict(ROW)], redact=["protoPayload.caller"])
    assert events[0]["protoPayload"]["caller"] != "10.0.0.1"
    assert events[0]["protoPayload"]["methodName"] == "SetIamPolicy"


def test_drop_removes_a_nested_field_outright() -> None:
    events, hits = prepared([dict(ROW)], drop=["protoPayload.caller"])
    assert "caller" not in events[0]["protoPayload"]
    assert hits["protoPayload.caller"] == 1


def test_prepare_does_not_write_into_the_rows_it_was_given() -> None:
    """A shallow copy would let redaction rewrite the caller's own nested dicts."""
    row = dict(ROW, protoPayload={"methodName": "SetIamPolicy", "caller": "10.0.0.1"})
    prepared([row], redact=["protoPayload.caller"], drop=["user"])
    assert row["protoPayload"]["caller"] == "10.0.0.1"
    assert row["user"] == ROW["user"]


def test_a_redaction_that_matched_nothing_is_reported() -> None:
    """A mistyped field name redacts nothing, and that must not be silent."""
    _, hits = prepared([dict(ROW)], redact=["usr"])
    assert hits["usr"] == 0


# --------------------------------------------------------------------------
# batching and the wire format
# --------------------------------------------------------------------------


def test_batches_respect_the_byte_budget_and_lose_nothing() -> None:
    events = [{"n": i, "pad": "x" * 200} for i in range(50)]
    chunks = cd.batches(events, max_bytes=1_000, max_events=1_000)
    assert len(chunks) > 1
    assert all(chunks)
    assert [e for chunk in chunks for e in chunk] == events


def test_batches_respect_the_event_cap() -> None:
    chunks = cd.batches([{"n": i} for i in range(10)], max_bytes=10**9, max_events=3)
    assert [len(c) for c in chunks] == [3, 3, 3, 1]


def test_an_oversized_single_event_still_gets_sent() -> None:
    """Better one over-budget request the tenant judges than an event dropped here."""
    chunks = cd.batches([{"pad": "x" * 5_000}], max_bytes=10, max_events=10)
    assert len(chunks) == 1


def test_payload_is_gzipped_ndjson() -> None:
    events = [{"a": 1}, {"b": 2}]
    lines = gzip.decompress(cd.payload(events)).decode().splitlines()
    assert [json.loads(line) for line in lines] == events


# --------------------------------------------------------------------------
# where the replay lands
# --------------------------------------------------------------------------


def manifest(**kwargs: object) -> cd.Manifest:
    base = {
        "capture_id": "20250101_000000",
        "created": "2025-01-01T00:00:00+00:00",
        "source_profile": "prod",
        "source_tenant": "https://api-prod.xdr.us.paloaltonetworks.com",
        "dataset": "gcp_audit_raw",
        "query": "dataset = gcp_audit_raw | limit 10",
        "minutes": 60,
        "limit": 10,
        "captured": 3,
        "matched": 3,
    }
    base.update(kwargs)
    return cd.Manifest(**base)  # type: ignore[arg-type]


def target_args(**kwargs: object) -> Namespace:
    return Namespace(vendor=None, product=None, isolate=False, **kwargs)


def test_replay_target_does_not_double_the_raw_suffix() -> None:
    vendor, product = cd.replay_target(manifest(), target_args())
    assert cd.dataset_name(vendor, product) == "clone_gcp_audit_raw"


def test_replay_target_is_visibly_not_the_real_dataset() -> None:
    vendor, _ = cd.replay_target(manifest(), target_args())
    assert vendor == "clone"


def test_isolate_keeps_two_replays_apart() -> None:
    _, product = cd.replay_target(manifest(), Namespace(vendor=None, product=None, isolate=True))
    assert product == "gcp_audit_20250101_000000"


def test_an_unusable_dataset_name_is_refused_here_not_by_an_empty_query() -> None:
    args = Namespace(vendor="Clone Corp", product=None, isolate=False)
    with pytest.raises(cd.CloneError, match="vendor"):
        cd.replay_target(manifest(), args)


# --------------------------------------------------------------------------
# the capture file
# --------------------------------------------------------------------------


def write_capture(tmp_path: Path, events: list[dict], **kwargs: object) -> Path:
    path = tmp_path / "cap.ndjson"
    path.write_text("\n".join(json.dumps(e) for e in events), encoding="utf-8")
    cd.manifest_path(path).write_text(manifest(**kwargs).to_json(), encoding="utf-8")
    return path


def test_capture_round_trips(tmp_path: Path) -> None:
    path = write_capture(tmp_path, [{"a": 1}, {"a": 2}])
    events, loaded = cd.load_capture(path)
    assert events == [{"a": 1}, {"a": 2}]
    assert loaded.dataset == "gcp_audit_raw"


def test_events_without_a_manifest_are_refused(tmp_path: Path) -> None:
    """Provenance is the point; a bare .ndjson cannot be checked against a tenant."""
    path = tmp_path / "cap.ndjson"
    path.write_text('{"a": 1}\n', encoding="utf-8")
    with pytest.raises(cd.CloneError, match="manifest"):
        cd.load_capture(path)


def test_a_corrupt_line_names_its_line_number(tmp_path: Path) -> None:
    path = write_capture(tmp_path, [{"a": 1}])
    path.write_text('{"a": 1}\nnot json\n', encoding="utf-8")
    with pytest.raises(cd.CloneError, match="line 2"):
        cd.load_capture(path)


def test_manifest_knows_a_capture_is_only_a_sample() -> None:
    assert manifest(matched=5000, captured=500).truncated
    assert not manifest(matched=500, captured=500).truncated


def test_output_refuses_to_write_inside_the_repository() -> None:
    repo = Path(cd.__file__).resolve().parent.parent
    with pytest.raises(cd.CloneError, match="repository"):
        cd.safe_output_dir(str(repo / "captures"))


# --------------------------------------------------------------------------
# the guards
# --------------------------------------------------------------------------


def test_an_aggregating_capture_query_is_refused() -> None:
    """comp returns groups, not events. There would be nothing to re-ingest."""
    args = Namespace(
        dataset=None,
        query="dataset = gcp_audit_raw | comp count() by user",
        limit=10,
    )
    with pytest.raises(cd.CloneError, match="reshapes"):
        cd.capture(args)


def test_replay_refuses_to_push_a_capture_back_into_its_own_tenant(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Two profiles, one command line, -p a keystroke apart."""
    path = write_capture(tmp_path, [{"a": 1}])
    monkeypatch.setattr(
        cd,
        "load_profile",
        lambda _n: Namespace(
            name="prod",
            public_api_url="https://api-prod.xdr.us.paloaltonetworks.com",
            verify=True,
            proxy=None,
        ),
    )
    args = Namespace(
        capture=str(path),
        profile="prod",
        vendor=None,
        product=None,
        isolate=False,
        commit=True,
        allow_same_tenant=False,
        batch_bytes=cd.MAX_BATCH_BYTES,
        timeout=30,
    )
    with pytest.raises(cd.CloneError, match="same tenant|came from the tenant"):
        cd.replay(args)
    assert "accepted" not in capsys.readouterr().out


def test_replay_is_a_dry_run_until_commit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    path = write_capture(tmp_path, [{"a": 1}])
    monkeypatch.setattr(
        cd,
        "load_profile",
        lambda _n: Namespace(
            name="dev",
            public_api_url="https://api-dev.xdr.us.paloaltonetworks.com",
            verify=True,
            proxy=None,
        ),
    )
    args = Namespace(
        capture=str(path),
        profile="dev",
        vendor=None,
        product=None,
        isolate=False,
        commit=False,
        allow_same_tenant=False,
        batch_bytes=cd.MAX_BATCH_BYTES,
        timeout=30,
    )
    assert cd.replay(args) == 0
    out = capsys.readouterr().out
    assert "dry run" in out
    assert "clone_gcp_audit_raw" in out
    assert cd.load_capture(path)[1].replayed_to is None


# --------------------------------------------------------------------------
# reading the comparison
# --------------------------------------------------------------------------


def test_time_dependent_queries_are_recognised() -> None:
    """These are the ones replay's ingest timestamps quietly change the answer to."""
    assert cd.TIME_DEPENDENT.search("dataset = x | bin _time span=1h")
    assert cd.TIME_DEPENDENT.search("dataset = x | filter _time > 1000")
    assert not cd.TIME_DEPENDENT.search('dataset = x | filter user = "alice"')


def test_matched_ids_reports_rows_that_carry_no_identity() -> None:
    """An aggregating rule returns groups; only its counts are comparable."""
    ids, anonymous = cd.matched_ids([{cd.ID_FIELD: "a-1"}, {"count": 4}])
    assert ids == {"a-1"}
    assert anonymous == 1


def test_a_query_is_taken_from_a_file_when_one_exists(tmp_path: Path) -> None:
    path = tmp_path / "rule.xql"
    path.write_text("dataset = $dataset | filter a = 1\n", encoding="utf-8")
    assert cd.read_query(str(path)) == "dataset = $dataset | filter a = 1"
    assert cd.read_query("dataset = x") == "dataset = x"
