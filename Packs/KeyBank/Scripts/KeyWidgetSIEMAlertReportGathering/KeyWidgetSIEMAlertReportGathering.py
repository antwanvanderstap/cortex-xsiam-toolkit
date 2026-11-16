"""Key-Widget-SIEMAlertReportGathering (XSIAM)

Dashboard and report widget: every alert named ``alertName`` the tenant raised in the
window, one row each (time, alert name, alert id). Port of Tyler Olexa's XSOAR widget of
the same name; same query through the XQL Query Engine integration.

Window: the ``from`` / ``to`` the dashboard passes when it has a time range; without
them, the last ``days`` days (default 1, the daily report's window).

Returns ``{"total": n, "data": [rows]}``, the shape a table widget takes. The XSOAR
version returned a Markdown table for a text widget ("Table 1: All SIEM Secondary Review
Alerts"); the rows are the same.

Ported to XSIAM by Antwan van der Stap, 2026-11-13.
"""

import time
from datetime import datetime, timedelta

# No `import demistomock` / `from CommonServerPython import *`: the XSIAM runtime injects
# both and the docker image has no demistomock module.

FMT = "%Y-%m-%dT%H:%M:%S"
POLL_SECONDS = 5
POLL_LIMIT = 36  # three minutes


def window(args):
    """(from, to) as the strings xdr-xql-generic-query takes in ``between A and B``."""
    end = arg_to_datetime(args.get("to")) if args.get("to") else None
    if end is None or end.year < 1971:  # an unset widget date arrives as 0001-01-01
        end = datetime.utcnow()
    start = arg_to_datetime(args.get("from")) if args.get("from") else None
    if start is None or start.year < 1971:
        start = end - timedelta(days=float(args.get("days") or 1))
    return start.strftime(FMT), end.strftime(FMT)


def run_xql(query, start, end):
    """Rows of one XQL query, polled to completion."""
    reply = demisto.executeCommand(
        "xdr-xql-generic-query",
        {
            "query": query,
            "time_frame": f"between {start} and {end}",
            "max_fields": "3",
            "query_name": "SIEMParameterChangeDashboard",
        },
    )
    if is_error(reply):
        raise DemistoException(f"XQL query failed: {get_error(reply)}")
    entry = reply[0]
    contents = entry.get("Contents") or {}
    if isinstance(contents, dict) and contents.get("status") == "SUCCESS":
        return contents.get("results") or []
    polling = (entry.get("Metadata") or {}).get("pollingArgs") or {}
    query_id = polling.get("query_id") or (
        contents.get("execution_id") if isinstance(contents, dict) else None
    )
    if not query_id:
        raise DemistoException(f"XQL query returned no query id: {str(contents)[:300]}")
    for _ in range(POLL_LIMIT):
        result = demisto.executeCommand("xdr-xql-get-query-results", {"query_id": query_id})
        if is_error(result):
            raise DemistoException(f"XQL results failed: {get_error(result)}")
        contents = result[0].get("Contents") or {}
        if contents.get("status") != "PENDING":
            return contents.get("results") or []
        time.sleep(POLL_SECONDS)
    raise DemistoException(f"XQL query {query_id} still pending after {POLL_SECONDS * POLL_LIMIT}s")


def shown_time(value):
    """_time arrives as epoch milliseconds; show it as a UTC timestamp."""
    try:
        return datetime.utcfromtimestamp(int(value) / 1000).strftime("%Y-%m-%d %H:%M:%S")
    except (TypeError, ValueError):
        return str(value or "")


def main():
    args = demisto.args()
    alert_name = args.get("alertName") or ""
    if not alert_name:
        return_error("This widget was not configured properly, please supply an alert name.")
    start, end = window(args)
    rows = run_xql(
        f'dataset = alerts | filter alert_name = "{alert_name}" | fields _time, alert_name, '
        "alert_id | limit 100000",
        start,
        end,
    )
    data = [
        {
            "Time (UTC)": shown_time(row.get("_time")),
            "Alert Name": row.get("alert_name"),
            "Alert ID": row.get("alert_id"),
        }
        for row in sorted(rows, key=lambda row: row.get("_time") or 0, reverse=True)
    ]
    demisto.results({"total": len(data), "data": data})


if __name__ in ("__main__", "__builtin__", "builtins"):
    main()
