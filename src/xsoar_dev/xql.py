"""Run an XQL query and get its rows back, with what it cost.

    from xsoar_dev.xql import run_query
    result = run_query(client, "dataset = xdr_data | limit 5", minutes=60)
    for row in result.rows:
        ...
    print(result.cost, result.matched)

The three endpoints are a submit/poll pair plus a quota reader. Callers should
not have to know that, nor own a polling loop, which is why this lives in the
package rather than being copied into a third script.

On the time window
------------------
``minutes`` is required and has no default. An XQL query costs quota measured
against what it scans, so the window is the difference between a cheap question
and an expensive one; a caller that has not thought about it should be made to.
Pass ``minutes=0`` deliberately for the tenant's own default window.

On what comes back
------------------
:class:`QueryResult` carries ``matched`` (what the tenant found) alongside
``rows`` (what was fetched). They differ whenever a query out-runs its limit,
and a result set that quietly stops at the limit reads as the whole answer.

Above roughly 1,000 results the tenant stops inlining rows and answers with a
``stream_id`` to be fetched separately, as newline-delimited JSON. Callers do
not see the difference — :func:`run_query` follows the stream — but a reader of
this module should know the branch is there, because before it existed a large
query returned zero rows, cost full quota, and raised nothing.

The two paths are not quite identical, and the difference bites: **the stream
renders every scalar as a string**, so ``comp count()`` arrives as ``"12"``
where the inline path gives ``12``, and a field that is null is omitted from the
line rather than sent as null. Nothing here coerces it, because guessing which
strings are meant to be numbers is how an identifier like ``"0012"`` becomes
``12``. A caller doing arithmetic on a column it defined — a ``count()`` it
named itself — should coerce that column, and only that column.
"""

from __future__ import annotations

import json
import time
from dataclasses import dataclass, field
from typing import Any

from xsoar_dev.client import CortexApiError, CortexClient

START_ENDPOINT = "/public_api/v1/xql/start_xql_query"
RESULTS_ENDPOINT = "/public_api/v1/xql/get_query_results"
QUOTA_ENDPOINT = "/public_api/v1/xql/get_quota"
STREAM_ENDPOINT = "/public_api/v1/xql/get_query_results_stream"

# Above this many results the tenant stops inlining rows in the results reply
# and returns a stream id instead. Measured, not documented: a 2,191-row
# aggregation comes back as a stream, a 500-row one comes back inline.
INLINE_LIMIT = 1000

DONE = "SUCCESS"
RUNNING = ("PENDING", "RUNNING")


class XqlError(RuntimeError):
    """The tenant refused, or could not run, the query."""


@dataclass
class QueryResult:
    """One finished query: its rows, and what asking cost."""

    rows: list[dict]
    matched: int
    cost: float
    remaining: float | None = None
    query_id: str = ""
    raw: dict = field(default_factory=dict)

    @property
    def truncated(self) -> bool:
        """True when the tenant matched more rows than were fetched."""
        return self.matched > len(self.rows)


def run_query(
    client: CortexClient,
    query: str,
    *,
    minutes: int,
    limit: int = 100,
    wait: int = 180,
    window: tuple[int, int] | None = None,
) -> QueryResult:
    """Submit ``query``, wait for it, and return its rows.

    ``window`` is an absolute ``(from, to)`` in epoch milliseconds and, when
    given, is used instead of ``minutes`` — for "what happened on Tuesday
    between two and four", which no count of minutes back from now can say.

    Raises :class:`XqlError` if the tenant rejects the query, refuses the
    endpoint, or the query does not finish within ``wait`` seconds.
    """
    query_id = _start(client, query, minutes, window)
    reply = _poll(client, query_id, limit, wait)
    return QueryResult(
        rows=_rows_of(client, reply),
        matched=int(reply.get("number_of_results") or 0),
        cost=_cost_of(reply),
        remaining=reply.get("remaining_quota"),
        query_id=query_id,
        raw=reply,
    )


def quota(client: CortexClient) -> dict:
    """What is left to spend on queries."""
    try:
        return client.post(QUOTA_ENDPOINT, {}).get("reply", {})
    except CortexApiError as exc:
        raise XqlError(_detail(exc)) from exc


# --------------------------------------------------------------------------


def _start(
    client: CortexClient, query: str, minutes: int, window: tuple[int, int] | None = None
) -> str:
    request: dict[str, Any] = {"query": query}
    if window:
        request["timeframe"] = {"from": int(window[0]), "to": int(window[1])}
    elif minutes:
        request["timeframe"] = {"relativeTime": minutes * 60_000}
    try:
        response = client.post(START_ENDPOINT, request)
    except CortexApiError as exc:
        raise XqlError(_detail(exc)) from exc
    query_id = response.get("reply")
    if not isinstance(query_id, str):
        raise XqlError(f"no query id in reply: {json.dumps(response)[:200]}")
    return query_id


def _poll(client: CortexClient, query_id: str, limit: int, wait: int) -> dict:
    """Wait for a query, on a widening interval.

    A query that takes a minute should not be asked sixty times whether it is
    done.
    """
    deadline = time.monotonic() + wait
    interval = 1.0
    while True:
        try:
            response = client.post(
                RESULTS_ENDPOINT, {"query_id": query_id, "pending_flag": False, "limit": limit}
            )
        except CortexApiError as exc:
            raise XqlError(_detail(exc)) from exc
        reply = response.get("reply")
        if not isinstance(reply, dict):
            raise XqlError(f"unrecognised results reply: {json.dumps(response)[:200]}")
        status = reply.get("status")
        if status == DONE:
            return reply
        if status not in RUNNING:
            raise XqlError(f"query {status}: {reply.get('error') or json.dumps(reply)[:300]}")
        if time.monotonic() > deadline:
            raise XqlError(
                f"still {status} after {wait}s (query id {query_id}); "
                "raise wait, or narrow the query"
            )
        time.sleep(interval)
        interval = min(interval * 1.5, 10.0)


def _rows_of(client: CortexClient, reply: dict) -> list[dict]:
    """The rows, inline or streamed.

    The unrecognised-shape case raises rather than returning ``[]``. It used to
    return ``[]``, which is how a 2,191-row aggregation came back empty: the
    tenant had answered with a ``stream_id``, the caller saw no rows, full quota
    was charged, and nothing distinguished it from a query that legitimately
    matched nothing.
    """
    results = reply.get("results")
    if isinstance(results, list):
        return results
    if not isinstance(results, dict):
        raise XqlError(f"unrecognised results shape: {json.dumps(results)[:200]}")

    data = results.get("data")
    if isinstance(data, list):
        return data

    stream_id = results.get("stream_id")
    if stream_id:
        return _stream_rows(client, stream_id)

    raise XqlError(f"results carried neither data nor a stream id: {json.dumps(results)[:200]}")


def _stream_rows(client: CortexClient, stream_id: str) -> list[dict]:
    """Fetch a streamed result set: newline-delimited JSON, one row per line."""
    try:
        body = client.post_text(
            STREAM_ENDPOINT, {"stream_id": stream_id, "is_gzip_compressed": False}
        )
    except CortexApiError as exc:
        raise XqlError(_detail(exc)) from exc

    rows = []
    for number, line in enumerate(body.splitlines(), start=1):
        line = line.strip()
        if not line:
            continue
        try:
            rows.append(json.loads(line))
        except json.JSONDecodeError as exc:
            raise XqlError(f"stream {stream_id} line {number} is not JSON: {line[:120]}") from exc
    return rows


def _cost_of(reply: dict) -> float:
    """Charge for this one query. The tenant reports it keyed by tenant id."""
    charged = reply.get("query_cost_charged") or reply.get("query_cost") or {}
    if isinstance(charged, dict):
        return float(sum(v for v in charged.values() if isinstance(v, int | float)))
    return float(charged) if isinstance(charged, int | float) else 0.0


def _detail(exc: CortexApiError) -> str:
    """The tenant's own words, which distinguish permission from typo."""
    body = exc.body or ""
    if "generated by waitress" in body:
        return f"{exc.status}: no such route on this tenant"
    try:
        reply = json.loads(body).get("reply", {})
        extra = reply.get("err_extra") or reply.get("err_msg")
    except (json.JSONDecodeError, AttributeError):
        extra = None
    return f"{exc.status}: {extra or body[:200]}"
