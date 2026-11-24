"""Key-Widget-SIEMAlertParameterChangeIntegrityTable (XSIAM)

Dashboard and report widget: the closed "KB SIEM - SIEM Alert Parameter Changes Integrity
Check" alerts of the window, one row each, for the detailed secondary review. Port of
Tyler Olexa's XSOAR widget of the same name (CSCD-2057).

It is the Integrity Check twin of Key-Widget-SIEMAlertParameterChangeTable: same columns,
same sources, the other rule. The XSOAR widget read XSOAR incidents of type
"Key - SIEM - SIEM Alert Parameter Changes" whose alert name was the Integrity Check; on
XSIAM the same work is done on the alert itself, so the rows are alerts:

    ID, Case              the alert id and its case (parentXDRIncident)
    Occurred              created (XSIAM leaves occurred empty on these alerts)
    Closed, Status        closed, status
    SLA Start/End Time    the xdmresolutiontimer field (XSOAR: timetoassignment)
    SLA Duration          that timer's total, e.g. "8 m, 29 s" (XSOAR: Time To Assignment)
    Alert Description     details
    Close Reason/Notes    closeReason, closeNotes
    RITM                  answer 1 of the playbook's "Please validate and explain your
                          findings" questionnaire, when the alert's context holds it
    SIR Ticket            servicenowticketnumber or ticketnumber, when set

Alerts closed before the 1 Nov 2026 cutover were handled on XSOAR ("Resolved by XSOAR,
due to incident N"): their RITM and SLA timer live on the XSOAR incident, not here.

``query`` overrides the alert search. The default takes the Integrity Check alerts under
every name the playbook gives them (the mail prefix). Window: ``from`` / ``to`` from the
dashboard, else the last ``days`` days (default 7, the XSOAR dashboard's period).

Returns ``{"total": n, "data": [rows]}``, the shape a table widget takes.

Ported to XSIAM by Antwan van der Stap, 2026-11-24.
"""

import json
from datetime import datetime, timedelta

# No `import demistomock` / `from CommonServerPython import *`: the XSIAM runtime injects
# both and the docker image has no demistomock module.

FMT = "%Y-%m-%dT%H:%M:%S"
DEFAULT_DAYS = 7
DEFAULT_QUERY = 'name:"*KB SIEM - SIEM Alert Parameter Changes Integrity Check*" status:closed'
QUESTIONNAIRE = "Please validate and explain your findings"
INTERVALS = (("w", 604800), ("d", 86400), ("h", 3600), ("m", 60), ("s", 1))
STATUS = {0: "Pending", 1: "Active", 2: "Closed", 3: "Archived"}


def window(args):
    end = arg_to_datetime(args.get("to")) if args.get("to") else None
    if end is None or end.year < 1971:  # an unset widget date arrives as 0001-01-01
        end = datetime.utcnow()
    start = arg_to_datetime(args.get("from")) if args.get("from") else None
    if start is None or start.year < 1971:
        start = end - timedelta(days=float(args.get("days") or DEFAULT_DAYS))
    return start.strftime(FMT), end.strftime(FMT)


def display_time(seconds, granularity=2):
    parts = []
    seconds = int(seconds or 0)
    for name, count in INTERVALS:
        value = seconds // count
        if value:
            seconds -= value * count
            parts.append(f"{value} {name}")
    return ", ".join(parts[:granularity])


def shown(value):
    """A tenant timestamp as 'Nov 12 2026 14:28:11'; empty for an unset one."""
    if not value or str(value).startswith("0001"):
        return ""
    try:
        return arg_to_datetime(str(value)).strftime("%b %-d %Y %X")
    except Exception:  # noqa: BLE001 - show what is there rather than fail the table
        return str(value)


def field(alert, name):
    """A field wherever this tenant's search puts it: top level or CustomFields."""
    if alert.get(name) not in (None, ""):
        return alert.get(name)
    return (alert.get("CustomFields") or {}).get(name)


def ritm_of(alert):
    """Answer 1 of the questionnaire, from the alert's own context.

    Read one alert at a time: an alert nobody opened has no investigation, and asking
    the search for context (includeContext) then fails the whole search, not that row.
    """
    try:
        reply = demisto.executeCommand("getContext", {"id": str(alert.get("id"))})
        if is_error(reply):
            return ""
        context = (reply[0].get("Contents") or {}).get("context") or {}
        answers = (context.get(QUESTIONNAIRE) or {}).get("Answers") or {}
        return str(answers.get("1") or "") if isinstance(answers, dict) else ""
    except Exception:  # noqa: BLE001 - a row without a RITM, not a table without rows
        return ""


def main():
    args = demisto.args()
    start, end = window(args)
    reply = demisto.executeCommand(
        "GetIncidentsByQuery",
        {
            "query": args.get("query") or DEFAULT_QUERY,
            "fromDate": start,
            "toDate": end,
            "timeField": "created",
            "limit": 1000,
            "includeContext": False,
            "outputFormat": "json",
        },
    )
    if is_error(reply):
        return_error(f"Alert search failed: {get_error(reply)}")
    contents = reply[0].get("Contents") or []
    alerts = json.loads(contents) if isinstance(contents, str) else contents

    rows = []
    for alert in alerts or []:
        timer = field(alert, "xdmresolutiontimer") or {}
        if not isinstance(timer, dict):
            timer = {}
        status = alert.get("status")
        rows.append(
            {
                "ID": alert.get("id"),
                "Case": alert.get("parentXDRIncident") or "",
                "Occurred": shown(alert.get("created")),
                "Closed": shown(alert.get("closed")),
                "SLA Start Time": shown(timer.get("startDate")),
                "SLA End Time": shown(timer.get("endDate")),
                "SLA Duration": display_time(timer.get("totalDuration"))
                if timer.get("endDate")
                else "",
                "Status": STATUS.get(status, str(status))
                if isinstance(status, int)
                else str(status or ""),
                "Alert Description": field(alert, "details")
                or field(alert, "alertdescription")
                or "",
                "Close Reason": alert.get("closeReason") or "",
                "Close Notes": alert.get("closeNotes") or "",
                "RITM": ritm_of(alert),
                "SIR Ticket": field(alert, "servicenowticketnumber")
                or field(alert, "ticketnumber")
                or "",
            }
        )
    demisto.results({"total": len(rows), "data": rows})


if __name__ in ("__main__", "__builtin__", "builtins"):
    main()
