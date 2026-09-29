"""Why did a XSIAM case not become a XSOAR incident? One case traced end to end, or a sweep.

    # one case: its issues, the playbooks that ran on them, the star, the fetch
    # instances that could have taken it, the pre-process rules that would drop
    # it, and whether XSOAR has it
    python scripts/trace_case.py --case 475718

    # every starred case of the last 7 days that XSOAR does not have, and every
    # case whose playbook ended failed, each with a verdict
    python scripts/trace_case.py --sweep --days 7
    python scripts/trace_case.py --sweep --csv ~/xsiam/output/undelivered.csv

How a case reaches XSOAR
------------------------
Four things have to line up, and a case that never arrives failed one of them:

1. **A playbook stars it.** Playbooks run on the case's issues; the star path
   (the BIOC incident handling playbook on this tenant) stars the case and
   records a ``Star`` claim for ``INCIDENT-<id>`` in the ``actionledger``
   custom field, with the time. A playbook that ends ``failed`` or ``waiting``
   before that step leaves the case unstarred. Playbooks for issue types that
   are handled on XSIAM alone never star, by design.
2. **A fetch instance is looking.** The ``Cortex XDR - IR`` instances on XSOAR
   fetch starred cases only, and only cases **created** within the instance's
   ``starred_incidents_fetch_window`` of now. The clock is the case's creation,
   not its star: a case starred later than the window after it was created is
   never fetched by that instance. That happens when a case-worthy issue joins
   a case that other issues opened hours or days earlier.
3. **Its status is one the instance fetches** (``new`` / ``under_investigation``).
4. **No pre-process rule drops it.** XSOAR sees the fetched case as
   ``XDR Incident <id> - <name>`` with ``alertsource`` set to the case's
   source, and an enabled ``drop`` rule matching that never becomes an
   incident. Some of those drops are deliberate (test alerts, one instance's
   sources kept out of another).

The instance settings and the pre-process rules are read from XSOAR, not
assumed, and each instance is judged on its own: the verdict names the one
that should have fetched the case, or says why none could. Rule conditions are
evaluated for the fields the fetch sets (name, alertname, alertsource,
sourceInstance, sourceBrand, type), any other field reading empty; a condition
against a list or another field is "cannot tell" and is shown as such rather
than guessed.

What it reads
-------------
XSIAM: the case (``get_incident_extra_data`` for one, ``get_incidents`` with a
starred filter for a sweep) and, by XQL (a little quota), ``playbook_runs``,
``playbook_tasks`` and ``alerts`` for the case's issues. XSOAR: the XDR fetch
instances, the pre-process rules, and the incidents whose ``dbotMirrorId`` is
the case. Nothing is written to either tenant. ``--csv`` holds case names and
is refused inside the repository.
"""

from __future__ import annotations

import argparse
import csv
import json
import os
import re
import sys
import time
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from xsoar_dev.client import CortexApiError, CortexClient  # noqa: E402
from xsoar_dev.config import load_profile  # noqa: E402
from xsoar_dev.xql import XqlError, run_query  # noqa: E402

DEFAULT_OUT = "~/xsiam/output"
XSOAR_PROFILE = "xsoar-prod"

XDR_BRAND = "Cortex XDR - IR"
LEDGER_FIELD = "actionledger"
XSOAR_ID_FIELD = "xsoarid"

CASE_ONE = "/public_api/v1/incidents/get_incident_extra_data/"
CASE_LIST = "/public_api/v1/incidents/get_incidents/"
XSOAR_SEARCH = "/xsoar/public/v1/incidents/search"
XSOAR_INSTANCES = "/xsoar/settings/integration/search"
XSOAR_RULES = "/xsoar/preprocess/rules"

PAGE = 100  # get_incidents answers at most 100 per page
LOOKUP = 50  # cases per XSOAR dbotMirrorId query
CHUNK = 500  # ids per XQL `in (...)`

# A star this recent may simply not have been fetched yet (fetch runs every minute).
PENDING_MS = 10 * 60_000

# Final run statuses that are not a clean finish.
STUCK = ("failed", "waiting")

# A task running this closes the investigation, and every playbook still
# running on the issue stops where it is: "waiting", with no task in Error.
CLOSE_SCRIPT = "closeInvestigation"

HOUR_MS = 3_600_000
UNITS_MS = {
    "minute": 60_000,
    "hour": HOUR_MS,
    "day": 24 * HOUR_MS,
    "week": 7 * 24 * HOUR_MS,
}


# --------------------------------------------------------------------------
# the model


@dataclass
class FetchInstance:
    """A Cortex XDR - IR instance on XSOAR, as far as fetching is concerned."""

    name: str
    window_ms: int | None  # starred_incidents_fetch_window; None = not set
    statuses: list[str]
    starred_only: bool
    max_fetch: int | None
    incident_type: str = ""
    brand: str = XDR_BRAND


@dataclass
class DropRule:
    """An enabled pre-process rule whose action keeps a fetched case out."""

    name: str
    action: str
    when: list  # newEventFilters: AND of OR-groups of conditions


@dataclass
class Case:
    """What the verdict needs from a XSIAM case."""

    id: str
    name: str
    created: int
    status: str
    starred: bool
    sources: list[str]
    xsoar_id: str = ""
    star_at: int | None = None  # from the ledger claim
    star_issue: str = ""  # the issue whose playbook made the claim
    resolved: int | None = None
    issues: list[dict] = field(default_factory=list)

    @property
    def alertsource(self) -> str:
        return ", ".join(self.sources)


@dataclass
class Check:
    """One instance judged against one case."""

    instance: str
    ok: bool | None  # True could fetch; False could not; None cannot tell
    reason: str


@dataclass
class Verdict:
    code: str
    text: str
    checks: list[Check] = field(default_factory=list)


# --------------------------------------------------------------------------
# pure pieces


def window_ms(text: Any) -> int | None:
    """``"8 hours"`` → milliseconds; blank or unreadable → None."""
    match = re.match(r"^\s*(\d+)\s*([a-zA-Z]+?)s?\s*$", str(text or ""))
    if not match:
        return None
    unit = UNITS_MS.get(match.group(2).lower())
    return int(match.group(1)) * unit if unit else None


def span(ms: int) -> str:
    """A duration as an analyst reads it: ``11h55m``, ``3d4h``, ``12m``."""
    minutes = max(0, int(ms // 60_000))
    days, minutes = divmod(minutes, 1440)
    hours, minutes = divmod(minutes, 60)
    if days:
        return f"{days}d{hours}h"
    if hours:
        return f"{hours}h{minutes:02d}m"
    return f"{minutes}m"


def when(ms: int | None) -> str:
    if not ms:
        return "—"
    return datetime.fromtimestamp(ms / 1000, UTC).strftime("%Y-%m-%d %H:%M UTC")


def iso_ms(text: str) -> int | None:
    try:
        return int(datetime.fromisoformat(text.replace("Z", "+00:00")).timestamp() * 1000)
    except (TypeError, ValueError):
        return None


def star_claim(case_id: str, custom_fields: dict | None) -> tuple[int | None, str]:
    """When the star path claimed this case, and from which issue, per the ledger."""
    raw = (custom_fields or {}).get(LEDGER_FIELD)
    try:
        ledger = json.loads(raw) if isinstance(raw, str) else (raw or {})
    except ValueError:
        return None, ""
    claim = ((ledger or {}).get("Star") or {}).get(f"INCIDENT-{case_id}") or {}
    return iso_ms(str(claim.get("claimed_at") or "")), str(claim.get("issue_id") or "")


def case_from(raw: dict) -> Case:
    """A case from either XSIAM listing; ``xsoarid`` may sit on top or in custom_fields."""
    fields = raw.get("custom_fields") or {}
    case_id = str(raw.get("incident_id") or "")
    star_at, star_issue = star_claim(case_id, fields)
    return Case(
        id=case_id,
        name=str(raw.get("incident_name") or raw.get("description") or ""),
        created=int(raw.get("creation_time") or 0),
        status=str(raw.get("status") or ""),
        starred=bool(raw.get("starred")),
        sources=list(raw.get("incident_sources") or []),
        xsoar_id=str(fields.get(XSOAR_ID_FIELD) or raw.get(XSOAR_ID_FIELD) or ""),
        star_at=star_at,
        star_issue=star_issue,
        resolved=int(raw["resolved_timestamp"]) if raw.get("resolved_timestamp") else None,
    )


def instances_from(reply: dict, tenant_url: str = "") -> list[FetchInstance]:
    """The enabled, fetching XDR instances, keeping only those that point at this tenant."""
    host = re.sub(r"^https?://", "", tenant_url).split("/")[0].lower()
    found = []
    for inst in reply.get("instances") or []:
        if inst.get("brand") != XDR_BRAND or str(inst.get("enabled")).lower() != "true":
            continue
        data = {d.get("name"): d.get("value") for d in inst.get("data") or []}
        if str(data.get("isFetch", inst.get("isFetch"))).lower() != "true":
            continue
        url = re.sub(r"^https?://", "", str(data.get("url") or "")).split("/")[0].lower()
        if host and url and url != host:
            continue
        statuses = data.get("status") or []
        found.append(
            FetchInstance(
                name=str(inst.get("name") or ""),
                window_ms=window_ms(data.get("starred_incidents_fetch_window")),
                statuses=[str(s) for s in (statuses if isinstance(statuses, list) else [statuses])],
                starred_only=str(data.get("starred")).lower() == "true",
                max_fetch=int(data["max_fetch"])
                if str(data.get("max_fetch", "")).isdigit()
                else None,
                incident_type=str(data.get("incidentType") or ""),
            )
        )
    return found


def rules_from(reply: Any) -> list[DropRule]:
    """Enabled pre-process rules that drop: the only kind that leaves no incident behind."""
    rules = reply if isinstance(reply, list) else (reply or {}).get("rules") or []
    return [
        DropRule(str(r.get("name") or ""), str(r.get("action")), r.get("newEventFilters") or [])
        for r in rules
        if r.get("enabled") and r.get("action") == "drop"
    ]


def view_of(case: Case, instance: FetchInstance) -> dict[str, str]:
    """The fields a pre-process rule sees on this case fetched by this instance."""
    return {
        "name": f"XDR Incident {case.id} - {case.name}",
        "alertname": case.name,
        "alertsource": case.alertsource,
        "sourceInstance": instance.name,
        "sourceBrand": instance.brand,
        "type": instance.incident_type,
    }


def _simple(side: dict) -> str:
    return str(((side or {}).get("value") or {}).get("simple") or "")


def condition(cond: dict, view: dict[str, str]) -> bool | None:
    """One condition; None when it compares against a list or another field.

    A field the fetch does not set is empty on the fetched incident, so a rule
    on ``emailsubject`` reads "" here, as it does on XSOAR.
    """
    left, right = cond.get("left") or {}, cond.get("right") or {}
    if not left.get("isContext") or right.get("isContext"):
        return None
    have, want = view.get(_simple(left), ""), _simple(right)
    fold = cond.get("ignoreCase")
    if fold:
        have, want = have.lower(), want.lower()
    op = cond.get("operator")
    if op == "isEqualString":
        return have == want
    if op == "isNotEqualString":
        return have != want
    if op == "containsGeneral":
        return want.lower() in have.lower()
    if op == "notContainsGeneral":
        return want.lower() not in have.lower()
    if op == "containsString":
        return want in have
    if op == "notContainsString":
        return want not in have
    if op == "startWith":
        return have.startswith(want)
    if op == "isEmpty":
        return not have
    if op == "isNotEmpty":
        return bool(have)
    return None


def matches(when_: list, view: dict[str, str]) -> bool | None:
    """Rule filters are an AND of OR-groups; unknowns stay unknown unless decided."""
    result: bool | None = True
    for group in when_ or []:
        values = [condition(c, view) for c in group or []]
        if any(v is True for v in values):
            continue
        if values and all(v is False for v in values):
            return False
        result = None
    return result


def judge(case: Case, instance: FetchInstance, rules: list[DropRule]) -> Check:
    """Could this instance have fetched this case? One reason, the first that decides."""
    window = instance.window_ms
    if case.star_at is None:
        gap_text = "star time unknown (no ledger claim)"
        in_window = None
    else:
        gap = case.star_at - case.created
        gap_text = f"starred {span(gap)} after creation"
        in_window = None if window is None else gap <= window
    limit = span(window) if window is not None else "not set"
    if in_window is False:
        return Check(instance.name, False, f"window {limit}; {gap_text} — outside")
    view = view_of(case, instance)
    hits = [(rule, matches(rule.when, view)) for rule in rules]
    dropped = [rule.name for rule, hit in hits if hit]
    if dropped:
        return Check(
            instance.name, False, f"window {limit}; dropped by pre-process rule '{dropped[0]}'"
        )
    unsure = [rule.name for rule, hit in hits if hit is None]
    if unsure:
        return Check(
            instance.name,
            None,
            f"window {limit}; pre-process rule '{unsure[0]}' reads a field "
            "this cannot evaluate — may drop it",
        )
    if in_window is None:
        return Check(instance.name, None, f"window {limit}; {gap_text}")
    return Check(instance.name, True, f"window {limit}; {gap_text} — inside, nothing drops it")


def verdict(
    case: Case,
    instances: list[FetchInstance],
    rules: list[DropRule],
    xsoar_incidents: list[str],
    stuck_runs: list[dict] | None = None,
    now_ms: int | None = None,
    closed_by: dict[str, str] | None = None,
) -> Verdict:
    """Why this case is, or is not, a XSOAR incident."""
    now_ms = now_ms or int(time.time() * 1000)
    if xsoar_incidents or case.xsoar_id:
        found = ", ".join(xsoar_incidents) or case.xsoar_id
        return Verdict("delivered", f"XSOAR has it: incident {found}.")
    if not case.starred:
        if stuck_runs:
            names = sorted(
                {f"{r.get('playbook_name')} ({r.get('playbook_status')})" for r in stuck_runs}
            )
            closers = {
                (closed_by or {}).get(str(r.get("entity_id")))
                for r in stuck_runs
                if r.get("playbook_status") == "waiting"
            } - {None}
            if closers:
                return Verdict(
                    "closed_by_playbook",
                    "Not starred: a playbook closed the investigation before the star step ("
                    + "; ".join(sorted(closers))
                    + "), which leaves "
                    + "; ".join(names)
                    + " stopped where it was. Deliberate if that close is right for these issues.",
                )
            return Verdict(
                "playbook_failed",
                "Not starred, and a playbook on its issues did not finish: "
                + "; ".join(names)
                + ". The star step never ran.",
            )
        return Verdict(
            "not_starred",
            "Not starred, and every playbook on its issues completed: no star path ran. "
            "By design for issue types handled on XSIAM alone; otherwise the playbook "
            "that should star it was not the one that ran.",
        )
    checks = [judge(case, inst, rules) for inst in instances]
    if not instances:
        return Verdict(
            "no_instance", "Starred, but no enabled XDR fetch instance points at this tenant."
        )
    status = case.status.lower()
    if any(c.ok for c in checks):
        if case.star_at and now_ms - case.star_at < PENDING_MS:
            return Verdict(
                "pending",
                f"Starred {span(now_ms - case.star_at)} ago; the next fetch should take it.",
                checks,
            )
        able = [c.instance for c in checks if c.ok]
        takes = [
            i for i in instances if i.name in able and (not i.statuses or status in i.statuses)
        ]
        if not takes:
            closed = (
                f" It was resolved {span(case.resolved - case.star_at)} after the star."
                if case.resolved and case.star_at
                else ""
            )
            return Verdict(
                "status",
                f"An instance could have fetched it ({', '.join(able)}), but the case is now "
                f"'{case.status}', which those instances do not fetch.{closed} A case resolved "
                "before the next fetch is never fetched.",
                checks,
            )
        return Verdict(
            "should_have",
            f"{', '.join(able)} should have fetched it and did not. Look at that instance's "
            "fetch history and errors, and at its backlog: max_fetch "
            + ", ".join(str(i.max_fetch) for i in takes)
            + " per minute.",
            checks,
        )
    if any(c.ok is None for c in checks):
        return Verdict(
            "unclear", "Starred and not fetched; no instance is ruled out for certain.", checks
        )
    if any("outside" in c.reason for c in checks):
        return Verdict(
            "outside_window",
            "Starred too long after the case was created: every instance either looks back "
            "less far than that or drops this kind of case. The playbook did its part.",
            checks,
        )
    return Verdict(
        "dropped", "Every instance that could fetch it drops it by a pre-process rule.", checks
    )


# --------------------------------------------------------------------------
# reading


def progress(message: str) -> None:
    if sys.stderr.isatty():
        print(f"  … {message}", file=sys.stderr, flush=True)


def query(client: CortexClient, xql: str, days: int, limit: int = 5000) -> list[dict]:
    result = run_query(client, xql, minutes=days * 1440, limit=limit, wait=300)
    if result.truncated:
        print(f"warning: {result.matched} rows matched, {len(result.rows)} read", file=sys.stderr)
    return result.rows


def quoted(ids: list[str]) -> str:
    return ", ".join(f'"{i}"' for i in ids)


def read_xsoar(xsoar: CortexClient, tenant_url: str) -> tuple[list[FetchInstance], list[DropRule]]:
    progress("XSOAR fetch instances and pre-process rules")
    instances = instances_from(
        xsoar.post_json(XSOAR_INSTANCES, {"size": 500, "page": 0}), tenant_url
    )
    try:
        rules = rules_from(xsoar.get(XSOAR_RULES))
    except CortexApiError as exc:
        print(
            f"warning: pre-process rules unreadable ({exc.status}); drops not evaluated",
            file=sys.stderr,
        )
        rules = []
    return instances, rules


def xsoar_incidents(xsoar: CortexClient, case_ids: list[str]) -> dict[str, list[str]]:
    """Case id → the XSOAR incidents mirrored from it."""
    found: dict[str, list[str]] = {}
    for start in range(0, len(case_ids), LOOKUP):
        chunk = case_ids[start : start + LOOKUP]
        terms = " ".join(f'"{c}"' for c in chunk)
        reply = xsoar.post_json(
            XSOAR_SEARCH, {"filter": {"query": f"dbotMirrorId:({terms})", "size": LOOKUP * 4}}
        )
        for inc in reply.get("data") or []:
            found.setdefault(str(inc.get("dbotMirrorId")), []).append(str(inc.get("id")))
    return found


def playbook_runs(client: CortexClient, issue_ids: list[str], days: int) -> list[dict]:
    """Every run row on these issues, oldest first; the newest per playbook is its final status."""
    rows: list[dict] = []
    for start in range(0, len(issue_ids), CHUNK):
        batch = quoted(issue_ids[start : start + CHUNK])
        rows += query(
            client,
            f"dataset = playbook_runs | filter entity_id in ({batch}) "
            "| fields _time, entity_id, playbook_id, playbook_name, playbook_status, "
            "is_sub_playbook "
            "| sort asc _time",
            days,
        )
    return rows


def task_problems(client: CortexClient, issue_ids: list[str], days: int) -> list[dict]:
    rows: list[dict] = []
    for start in range(0, len(issue_ids), CHUNK):
        batch = quoted(issue_ids[start : start + CHUNK])
        rows += query(
            client,
            f"dataset = playbook_tasks | filter entity_id in ({batch}) "
            'and task_status != "Completed" '
            "| fields _time, entity_id, task_playbook_id, task_name, script_name, type, "
            "task_status, error "
            "| sort asc _time",
            days,
        )
    return rows


def closing_tasks(client: CortexClient, issue_ids: list[str], days: int) -> dict[str, str]:
    """Issue id → the task that closed its investigation, where one did."""
    found: dict[str, str] = {}
    for start in range(0, len(issue_ids), CHUNK):
        batch = quoted(issue_ids[start : start + CHUNK])
        for row in query(
            client,
            f"dataset = playbook_tasks | filter entity_id in ({batch}) "
            f'and script_name contains "{CLOSE_SCRIPT}" | fields entity_id, task_name',
            days,
        ):
            found[str(row.get("entity_id"))] = str(row.get("task_name") or CLOSE_SCRIPT)
    return found


def final_runs(rows: list[dict]) -> dict[tuple[str, str], dict]:
    """(issue, playbook) → its newest row."""
    last: dict[tuple[str, str], dict] = {}
    for row in rows:
        last[(str(row.get("entity_id")), str(row.get("playbook_id")))] = row
    return last


def trace(
    client: CortexClient, xsoar: CortexClient, tenant_url: str, case_id: str, days: int
) -> dict:
    progress(f"case {case_id}")
    reply = client.post(CASE_ONE, {"incident_id": case_id, "alerts_limit": 1000})["reply"]
    case = case_from(reply["incident"])
    case.issues = [
        {
            "id": str(a.get("alert_id")),
            "name": a.get("name") or "",
            "at": a.get("detection_timestamp"),
        }
        for a in (reply.get("alerts") or {}).get("data") or []
    ]
    listed = {i["id"] for i in case.issues}
    ids = sorted(listed | ({case.star_issue} if case.star_issue else set()))
    moved: dict[str, str] = {}
    if case.star_issue and case.star_issue not in listed:
        progress(f"where issue {case.star_issue} went")
        for row in query(
            client,
            f"dataset = alerts | filter alert_id = {int(case.star_issue)} "
            "| fields alert_id, alert_name, incident_id",
            days,
            10,
        ):
            moved[case.star_issue] = (
                f"{row.get('alert_name')} — now in case {row.get('incident_id')}"
            )
    progress("playbook runs and task problems on its issues")
    runs = playbook_runs(client, ids, days)
    problems = task_problems(client, ids, days)
    instances, rules = read_xsoar(xsoar, tenant_url)
    progress("XSOAR incidents mirrored from it")
    incidents = xsoar_incidents(xsoar, [case.id]).get(case.id, [])
    stuck = [r for r in final_runs(runs).values() if r.get("playbook_status") in STUCK]
    stuck_issues = sorted({str(r.get("entity_id")) for r in stuck})
    closed_by = closing_tasks(client, stuck_issues, days) if stuck_issues else {}
    return {
        "case": case,
        "moved": moved,
        "runs": runs,
        "problems": problems,
        "instances": instances,
        "xsoar": incidents,
        "closed_by": closed_by,
        "verdict": verdict(case, instances, rules, incidents, stuck, closed_by=closed_by),
    }


def starred_cases(client: CortexClient, since_ms: int) -> list[Case]:
    cases: list[Case] = []
    start = 0
    while True:
        progress(f"starred cases {start}–{start + PAGE}")
        reply = client.post(
            CASE_LIST,
            {
                "filters": [
                    {"field": "starred", "operator": "eq", "value": True},
                    {"field": "creation_time", "operator": "gte", "value": since_ms},
                ],
                "search_from": start,
                "search_to": start + PAGE,
            },
        )["reply"]
        page = reply.get("incidents") or []
        cases += [case_from(raw) for raw in page]
        if len(page) < PAGE:
            return cases
        start += PAGE


def cases_by_id(client: CortexClient, ids: list[str]) -> list[Case]:
    cases: list[Case] = []
    for start in range(0, len(ids), PAGE):
        reply = client.post(
            CASE_LIST,
            {
                "filters": [
                    {
                        "field": "incident_id_list",
                        "operator": "in",
                        "value": ids[start : start + PAGE],
                    }
                ],
                "search_from": 0,
                "search_to": PAGE,
            },
        )["reply"]
        cases += [case_from(raw) for raw in reply.get("incidents") or []]
    return cases


def sweep(client: CortexClient, xsoar: CortexClient, tenant_url: str, days: int) -> dict:
    since = int(time.time() * 1000) - days * 24 * HOUR_MS
    starred = starred_cases(client, since)
    instances, rules = read_xsoar(xsoar, tenant_url)
    unclaimed = [c for c in starred if not c.xsoar_id]
    progress(f"XSOAR lookup for {len(unclaimed)} starred cases with no xsoarid")
    found = xsoar_incidents(xsoar, [c.id for c in unclaimed])

    progress("playbook runs that ended failed or waiting")
    statuses = ", ".join(f'"{s}"' for s in STUCK)
    stuck_rows = query(
        client,
        "dataset = playbook_runs | sort desc _time | dedup entity_id, playbook_id "
        f"| filter playbook_status in ({statuses}) "
        "| fields entity_id, playbook_id, playbook_name, playbook_status",
        days,
    )
    issue_ids = sorted(
        {str(r["entity_id"]) for r in stuck_rows if str(r.get("entity_id")).isdigit()}
    )
    issue_case: dict[str, str] = {}
    for start in range(0, len(issue_ids), CHUNK):
        batch = ", ".join(issue_ids[start : start + CHUNK])  # alert_id is a number
        for row in query(
            client,
            f"dataset = alerts | filter alert_id in ({batch}) | fields alert_id, incident_id",
            days,
        ):
            issue_case[str(row.get("alert_id"))] = str(row.get("incident_id") or "")
    stuck_by_case: dict[str, list[dict]] = {}
    for row in stuck_rows:
        case_id = issue_case.get(str(row.get("entity_id")))
        if case_id:
            stuck_by_case.setdefault(case_id, []).append(row)
    starred_ids = {c.id for c in starred}
    blocked = [
        c for c in cases_by_id(client, sorted(set(stuck_by_case) - starred_ids)) if not c.starred
    ]
    blocked_issues = sorted(
        {str(r.get("entity_id")) for c in blocked for r in stuck_by_case.get(c.id, [])}
    )
    closed_by = closing_tasks(client, blocked_issues, days) if blocked_issues else {}

    rows = []
    for case in unclaimed:
        v = verdict(case, instances, rules, found.get(case.id, []))
        if v.code != "delivered":
            rows.append((case, v))
    for case in blocked:
        rows.append(
            (
                case,
                verdict(
                    case, instances, rules, [], stuck_by_case.get(case.id), closed_by=closed_by
                ),
            )
        )
    return {
        "days": days,
        "starred": len(starred),
        "delivered": len(starred) - sum(1 for c, _ in rows if c.starred),
        "instances": instances,
        "rows": rows,
    }


# --------------------------------------------------------------------------
# output


def report_trace(result: dict) -> None:
    case: Case = result["case"]
    print(f"case {case.id} — {case.name}")
    print(f"  created  {when(case.created)}   status {case.status}   sources {case.alertsource}")
    if case.resolved:
        print(f"  resolved {when(case.resolved)}")
    star = (
        f"claimed {when(case.star_at)} by issue {case.star_issue}"
        if case.star_at
        else "no ledger claim"
    )
    print(f"  starred  {case.starred} ({star})   xsoarid {case.xsoar_id or '—'}")
    print(f"\nissues in the case ({len(case.issues)})")
    for issue in case.issues:
        print(f"  {issue['id']}  {when(issue['at'])}  {issue['name']}")
    for issue, where in result["moved"].items():
        print(f"  {issue}  made the star claim, no longer in this case: {where}")

    print("\nplaybook runs (final status per issue and playbook)")
    finals = final_runs(result["runs"])
    for (issue, _), row in sorted(finals.items(), key=lambda kv: kv[1].get("_time") or 0):
        sub = " (sub)" if row.get("is_sub_playbook") else ""
        print(
            f"  {when(row.get('_time'))}  {issue}  {row.get('playbook_status'):<9} "
            f"{row.get('playbook_name')}{sub}"
        )
    if not finals:
        print("  none in the window — widen --days, or no playbook ran on these issues")
    for issue, task in result.get("closed_by", {}).items():
        print(f"  {issue}  investigation closed by task '{task}'")
    problems = result["problems"]
    print(f"\ntasks that did not complete: {len(problems)}")
    for row in problems:
        print(
            f"  {when(row.get('_time'))}  {row.get('entity_id')}  {row.get('task_status')}  "
            f"{row.get('task_name')} [{row.get('script_name') or row.get('type')}]  "
            f"{row.get('error') or ''}"
        )

    print("\nXSOAR")
    print(f"  incidents mirrored from this case: {', '.join(result['xsoar']) or 'none'}")
    v: Verdict = result["verdict"]
    for check in v.checks:
        mark = {True: "✓", False: "✗", None: "?"}[check.ok]
        print(f"  {mark} {check.instance}: {check.reason}")
    print(f"\nverdict: {v.code}\n  {v.text}")


def report_sweep(result: dict) -> None:
    rows = result["rows"]
    print(f"last {result['days']} days")
    print(f"  starred cases: {result['starred']}, of which XSOAR has {result['delivered']}")
    for inst in result["instances"]:
        window = span(inst.window_ms) if inst.window_ms is not None else "not set"
        print(
            f"  instance {inst.name}: window {window}, max_fetch {inst.max_fetch}, "
            f"statuses {inst.statuses}"
        )
    counts: dict[str, int] = {}
    for _, v in rows:
        counts[v.code] = counts.get(v.code, 0) + 1
    print("\nnot delivered, by verdict")
    for code, n in sorted(counts.items(), key=lambda kv: -kv[1]):
        print(f"  {n:>5}  {code}")
    print()
    for case, v in sorted(rows, key=lambda cv: (cv[1].code, cv[0].created)):
        gap = span(case.star_at - case.created) if case.star_at else "—"
        print(f"  {case.id:>8}  {v.code:<15} star+{gap:<7} {case.alertsource:<16} {case.name[:70]}")
        if v.code != "dropped":
            print(f"{'':12}{v.text}")
        for check in v.checks:
            if check.ok is not True:
                print(f"{'':12}{check.instance}: {check.reason}")
    if rows:
        print("\ntrace one: python scripts/trace_case.py --case <id>")


CSV_COLUMNS = [
    "case_id",
    "name",
    "sources",
    "created",
    "status",
    "starred",
    "star_at",
    "star_after",
    "verdict",
    "reason",
    "instances",
]


def csv_rows(result: dict) -> list[dict]:
    out = []
    for case, v in result["rows"]:
        out.append(
            {
                "case_id": case.id,
                "name": case.name,
                "sources": case.alertsource,
                "created": when(case.created),
                "status": case.status,
                "starred": case.starred,
                "star_at": when(case.star_at),
                "star_after": span(case.star_at - case.created) if case.star_at else "",
                "verdict": v.code,
                "reason": v.text,
                "instances": " | ".join(f"{c.instance}: {c.reason}" for c in v.checks),
            }
        )
    return out


def safe_path(raw: Path) -> Path:
    out = raw.expanduser().resolve()
    repo = Path(__file__).resolve().parent.parent
    if out == repo or repo in out.parents:
        raise SystemExit(
            f"refusing to write tenant data inside the repository ({out}). "
            f"Case names are tenant data; use {DEFAULT_OUT}"
        )
    out.parent.mkdir(parents=True, exist_ok=True)
    return out


def write_csv(path: Path, result: dict) -> None:
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=CSV_COLUMNS)
        writer.writeheader()
        writer.writerows(csv_rows(result))
    os.chmod(path, 0o600)


def as_json(result: dict) -> str:
    def plain(obj: Any) -> Any:
        if hasattr(obj, "__dataclass_fields__"):
            return {k: plain(v) for k, v in vars(obj).items()}
        if isinstance(obj, (list, tuple)):
            return [plain(v) for v in obj]
        if isinstance(obj, dict):
            return {str(k): plain(v) for k, v in obj.items()}
        return obj

    return json.dumps(plain(result), indent=1, default=str)


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        description="Why a XSIAM case did not become a XSOAR incident: one case, or a sweep.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    mode = ap.add_mutually_exclusive_group(required=True)
    mode.add_argument("--case", metavar="ID", help="trace one XSIAM case")
    mode.add_argument("--sweep", action="store_true", help="every undelivered case over --days")
    ap.add_argument("--days", type=int, default=7, help="how far back to read (default 7)")
    ap.add_argument("--profile", default=None, help="XSIAM profile (default: default)")
    ap.add_argument(
        "--xsoar-profile", default=XSOAR_PROFILE, help=f"XSOAR profile (default: {XSOAR_PROFILE})"
    )
    out = ap.add_argument_group("output")
    out.add_argument("--json", action="store_true", help="print the result as JSON")
    out.add_argument("--csv", type=Path, metavar="PATH", help="sweep rows, outside the repository")
    ap.add_argument("--timeout", type=int, default=120)
    return ap


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.csv:
        if not args.sweep:
            raise SystemExit("--csv goes with --sweep")
        safe_path(args.csv)
    profile = load_profile(args.profile)
    print(f"tenant : {profile.public_api_url}", file=sys.stderr)
    client = CortexClient(profile, timeout=args.timeout)
    xsoar = CortexClient.from_profile(args.xsoar_profile, timeout=args.timeout)
    try:
        if args.case:
            result = trace(client, xsoar, profile.public_api_url, str(args.case), args.days)
        else:
            result = sweep(client, xsoar, profile.public_api_url, args.days)
    except XqlError as exc:
        print(f"✗ the tenant refused a query: {exc}", file=sys.stderr)
        return 1
    except CortexApiError as exc:
        print(f"✗ {exc}", file=sys.stderr)
        return 1
    if args.json:
        print(as_json(result))
    elif args.case:
        report_trace(result)
    else:
        report_sweep(result)
    if args.csv:
        path = safe_path(args.csv)
        write_csv(path, result)
        print(f"\nwrote {path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
