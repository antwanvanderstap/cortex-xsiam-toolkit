"""Offline tests for the XQL transport.

The cases here are the ones where the tenant's answer is *not* an error and is
still not the rows you asked for:

* a result set large enough that the tenant returns a stream id instead of
  rows, which this module used to read as "no rows" while charging full quota;
* a streamed result, whose scalars arrive as strings where the inline path
  sends numbers.

Neither needs a tenant.
"""

from __future__ import annotations

import json

import pytest

from xsoar_dev.xql import XqlError, _rows_of, _start, _stream_rows


class _FakeClient:
    """Just enough CortexClient to answer a stream fetch."""

    def __init__(self, body: str = "") -> None:
        self.body = body
        self.calls: list[tuple[str, dict]] = []

    def post_text(self, endpoint: str, payload: dict | None = None) -> str:
        self.calls.append((endpoint, payload or {}))
        return self.body


def test_inline_rows_are_returned_as_they_arrive():
    reply = {"results": {"data": [{"alerts": 3}]}}
    assert _rows_of(_FakeClient(), reply) == [{"alerts": 3}]


def test_a_stream_id_is_followed_rather_than_read_as_no_rows():
    """The regression this exists for: 2,191 rows once came back as zero."""
    body = '{"alerts": "12", "rule_id": "A"}\n{"alerts": "7", "rule_id": "B"}\n'
    client = _FakeClient(body)

    rows = _rows_of(client, {"results": {"stream_id": "s-1"}})

    assert rows == [{"alerts": "12", "rule_id": "A"}, {"alerts": "7", "rule_id": "B"}]
    endpoint, payload = client.calls[0]
    assert endpoint.endswith("get_query_results_stream")
    assert payload["stream_id"] == "s-1"


def test_blank_lines_in_a_stream_are_skipped():
    client = _FakeClient('{"a": 1}\n\n  \n{"a": 2}\n')
    assert _stream_rows(client, "s-1") == [{"a": 1}, {"a": 2}]


def test_a_stream_line_that_is_not_json_raises_rather_than_being_dropped():
    client = _FakeClient('{"a": 1}\nnot json at all\n')
    with pytest.raises(XqlError, match="line 2"):
        _stream_rows(client, "s-1")


def test_results_carrying_neither_rows_nor_a_stream_raise():
    """Returning [] here is what made a streamed result look like an empty one."""
    with pytest.raises(XqlError, match="neither data nor a stream"):
        _rows_of(_FakeClient(), {"results": {"something_new": 1}})


def test_an_unrecognised_results_shape_raises():
    with pytest.raises(XqlError, match="unrecognised results shape"):
        _rows_of(_FakeClient(), {"results": "surprise"})


def test_a_bare_list_of_results_still_works():
    assert _rows_of(_FakeClient(), {"results": [{"a": 1}]}) == [{"a": 1}]


def test_the_stream_request_asks_for_uncompressed_json():
    client = _FakeClient("")
    _stream_rows(client, "s-1")
    assert client.calls[0][1]["is_gzip_compressed"] is False


def test_a_stream_of_one_row_round_trips():
    row = {"alerts": "1", "issue_type": "Missing X-Frame-Options"}
    client = _FakeClient(json.dumps(row))
    assert _stream_rows(client, "s-1") == [row]


def test_an_absolute_window_is_sent_as_from_and_to_not_as_minutes_back():
    sent = {}

    class Client:
        def post(self, endpoint, request):
            sent.update(request)
            return {"reply": "query-id"}

    _start(Client(), "dataset = x", 0, (1000, 2000))
    assert sent["timeframe"] == {"from": 1000, "to": 2000}
