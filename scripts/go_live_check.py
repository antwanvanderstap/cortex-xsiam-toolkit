#!/usr/bin/env python3
"""The go-live check for correlation rules: who responds, what type, which playbook, how many.

    python scripts/go_live_check.py --rule 690 694               # PROD, last 90 days
    python scripts/go_live_check.py --rule 694 --no-retro        # no retro-run, almost no quota
    python scripts/go_live_check.py --rule 612 --profile xsiam_dev --no-xsoar
    python scripts/go_live_check.py --rule 690 694 --plan        # the queries, nothing run

Before a rule leaves test (its alert name loses ``KB SIEM TEST``), four things
have to be known and written down. This answers each from the tenant, for one
rule or several, in one Markdown report:

1. **Who responds.** What the playbook's own tasks route to — the case queue,
   the team, a ServiceNow assignment group, a mail recipient, a star (the case
   is then fetched into XSOAR) — and who was actually assigned the rule's cases.
2. **Incident type.** The use case type the playbook sets, the type the rule's
   issues carry, and the type XSOAR gave the incidents made from its cases.
3. **Playbook.** The top-level playbooks that ran on the rule's issues, and how
   soon after the alert: one that starts within a day is what the tenant
   starts on the rule; one that starts later was run by hand.
4. **Expected events.** The rule's deployed query over the window, counted the
   way the rule would raise alerts: one per suppression key per suppression
   period. Beside it, the alerts the rule did raise, split at its last edit.

Each rule ends with its open items; a rule with none is READY, otherwise NOT
READY. Exit status is 1 when any rule is not ready.

Where the answers come from
---------------------------
Playbook triggers cannot be read through the API, so "the playbook associated
with the rule" is observed, not configured: the ``playbook_runs`` rows for the
rule's alerts. What a playbook routes to is read from the console's YAML export
of that playbook — its own tasks and the inputs it hands its sub-playbooks,
not what the sub-playbooks do inside. Responder and type as observed come from
up to ``--sample`` of the rule's most recent issues and from its cases.

What it cannot tell you
-----------------------
A rule that raised nothing in the window has no runs to observe; the report
says the association is unproven rather than guessing. The retro-run puts the
whole window through the query at once: for a rule that aggregates, the count
is indicative. A ServiceNow assignment group is printed as the playbook holds
it, usually a sys_id.

Read-only. XQL quota is spent: two small queries per rule for alerts and
playbook runs, and one retro-run per rule over the window (the cost of the
rule's own query; ``--no-retro`` skips it). The report holds rule content,
people and alert data, so it is refused inside the repository and written
``0600``.
"""

from __future__ import annotations

import argparse
import collections
import re
import sys
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import requests
import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from compare_correlation import audit_event, read_audit  # noqa: E402
from document_playbooks import Tenant, fix_text, outside_repo, table, value_text  # noqa: E402
from regression_report import (  # noqa: E402
    DAY_MS,
    Runner,
    Shot,
    aggregates,
    join_stages,
    number,
    source_index,
    stages_of,
    when,
)
from update_correlation import OUTPUT_DIR, Refused, fetch_rules, find_rule  # noqa: E402

from xsoar_dev.client import CortexApiError, CortexClient  # noqa: E402

TAG_LIST = "Key-CSDA-AlertTagging"
TEST_MARK = "TEST"
ISSUE_SEARCH = "/public_api/v1/issue/search"
CASE_LIST = "/public_api/v1/incidents/get_incidents/"
XSOAR_SEARCH = "/xsoar/public/v1/incidents/search"
ALERT_LIMIT = 5000
RUN_LIMIT = 20000
RETRO_LIMIT = 20000
CASE_PAGE = 100
XSOAR_CHUNK = 50
# A run that starts within a day of its alert was started by the tenant. A scheduled rule's
# alert carries the event's time, so its playbook starts up to a search window later; a run by
# hand on an old alert comes days later.
PROMPT_MS = DAY_MS
OPEN_AFTER_DAYS = 7
RECENT_DAYS = 30  # a rate over the whole window hides a source that stopped, or started
SPAN = re.compile(r"^\s*(\d+)\s*(minute|hour|day)s?\s*$", re.I)
# Argument names, lower-cased, that say where a case goes.
QUEUE_ARGS = ("queue",)
TEAM_ARGS = ("team name (tla)", "teamname", "team")
TYPE_ARGS = ("use case", "usecasetype", "usecase")
TICKET_COMMANDS = ("servicenow-create-ticket", "servicenow-create-record")
MAIL_COMMANDS = ("send-mail",)
CLOSE_COMMANDS = ("closeinvestigation",)


# --------------------------------------------------------------------------- playbook routing


@dataclass
class Routing:
    """Where one playbook sends a case, read from its own tasks."""

    playbook: str
    playbook_id: str = ""
    version: str = ""
    queues: list[str] = field(default_factory=list)
    teams: list[str] = field(default_factory=list)
    use_cases: list[str] = field(default_factory=list)
    tickets: list[dict] = field(default_factory=list)
    mails: list[tuple[str, str]] = field(default_factory=list)
    closes: list[str] = field(default_factory=list)
    stars: bool = False
    subs: list[str] = field(default_factory=list)
    note: str = ""

    @property
    def routes(self) -> bool:
        """Does anything in the playbook put the case in front of someone?"""
        return bool(self.queues or self.teams or self.tickets or self.stars)


def command_of(task: dict) -> str:
    """The command or automation a task runs: the part after ``brand|||``."""
    inner = task.get("task") or {}
    return str(inner.get("script") or inner.get("scriptName") or "").split("|||")[-1].strip()


def add(values: list[str], value: str) -> None:
    if value and value not in values:
        values.append(value)


def routing_of(doc: dict, playbook_id: str = "") -> Routing:
    """What the playbook's tasks say about queue, team, type, tickets, mail, close and star."""
    out = Routing(
        playbook=str(doc.get("name") or "").strip(),
        playbook_id=playbook_id or str(doc.get("id") or ""),
        version=str(doc.get("version") or ""),
    )
    for task in (doc.get("tasks") or {}).values():
        inner = task.get("task") or {}
        title = " ".join(str(inner.get("name") or "").split())
        args = {
            str(k).strip().lower(): value_text(v)
            for k, v in (task.get("scriptarguments") or {}).items()
        }
        command = command_of(task).lower()
        if task.get("type") == "playbook":
            add(out.subs, str(inner.get("playbookName") or inner.get("playbookId") or "").strip())
        for name in QUEUE_ARGS:
            add(out.queues, args.get(name, ""))
        for name in TEAM_ARGS:
            add(out.teams, args.get(name, ""))
        for name in TYPE_ARGS:
            add(out.use_cases, args.get(name, ""))
        if command in TICKET_COMMANDS:
            out.tickets.append(
                {
                    "task": title,
                    "type": args.get("ticket_type") or args.get("table_name") or "incident",
                    "group": args.get("assignment_group", ""),
                    "using": args.get("using", ""),
                }
            )
        if command in MAIL_COMMANDS and (title, args.get("to", "")) not in out.mails:
            out.mails.append((title, args.get("to", "")))
        if command in CLOSE_COMMANDS:
            out.closes.append(args.get("closereason") or "closed")
        if args.get("starred", "").lower() == "true":
            out.stars = True
    return out


# --------------------------------------------------------------------------- the evidence


@dataclass
class Retro:
    """The deployed query over the window, counted as the rule would alert."""

    days: int
    rows: int | None = None
    alerts: int | None = None  # one per suppression key per period; None when not derivable
    span: str = ""  # the period used, e.g. "1h"
    keys: list[str] = field(default_factory=list)
    weekly: dict[str, list[int]] = field(default_factory=dict)  # week → [rows, alerts]
    top: list[tuple[str, int, int]] = field(default_factory=list)  # key, rows, alerts
    partial: bool = False
    indicative: bool = False
    error: str = ""
    skipped: bool = False
    source: str = ""  # the query's source stage
    source_first: int | None = None  # its oldest event in the window
    source_events: int | None = None
    covered: int | None = None  # days of the window the source holds; None when not read
    recent: int | None = None  # alerts in the last RECENT_DAYS of the window


@dataclass
class Check:
    """Everything read about one rule."""

    rule: dict
    days: int
    alerts: list[dict] = field(default_factory=list)
    alerts_matched: int | None = None
    alerts_error: str = ""
    runs: list[dict] = field(default_factory=list)
    routings: dict[str, Routing] = field(default_factory=dict)  # by playbook name
    issues: list[dict] = field(default_factory=list)
    cases: list[dict] = field(default_factory=list)
    cases_note: str = ""
    xsoar: list[dict] | None = None  # None: not looked up
    xsoar_note: str = ""
    tags: dict[str, str] | None = None  # None: the list could not be read
    tags_note: str = ""
    last_edit: int = 0
    history_note: str = ""
    retro: Retro | None = None
    now: int = 0  # the end of the window, epoch ms

    @property
    def rule_id(self) -> str:
        return str(self.rule.get("rule_id"))

    @property
    def alert_name(self) -> str:
        return str(self.rule.get("alert_name") or self.rule.get("name") or "")

    @property
    def live_name(self) -> str:
        """The alert name once the test mark is taken off."""
        return re.sub(rf"\s+{TEST_MARK}\b", "", self.alert_name, count=1)

    @property
    def is_test(self) -> bool:
        return self.live_name != self.alert_name


def millis(value: Any) -> int:
    """Epoch milliseconds from what a dataset column holds: a number, or the timestamp as text."""
    if value in (None, ""):
        return 0
    try:
        return int(value)
    except (TypeError, ValueError):
        pass
    text = str(value).replace(" UTC", "").strip()
    for shape in ("%Y-%m-%d %H:%M:%S.%f", "%Y-%m-%d %H:%M:%S"):
        try:
            return int(datetime.strptime(text, shape).replace(tzinfo=UTC).timestamp() * 1000)
        except ValueError:
            continue
    return 0


def span_of(rule: dict) -> str:
    """The suppression period as an XQL span, or "" when the rule does not suppress."""
    if not rule.get("suppression_enabled"):
        return ""
    found = SPAN.match(str(rule.get("suppression_duration") or ""))
    return f"{found.group(1)}{found.group(2)[0].lower()}" if found else ""


def week_of(ms: Any) -> str:
    """The Monday of the week a timestamp falls in."""
    try:
        day = millis(ms) // DAY_MS
    except (TypeError, ValueError):
        return ""
    return when((day - (day + 3) % 7) * DAY_MS, minutes=False)


def retro_query(rule: dict) -> tuple[str, str, list[str]]:
    """The query to run, the span it bins by, and the keys it groups by.

    A rule that suppresses raises one alert per key per period, so its rows are
    counted per period and key. A rule that does not, or one that aggregates
    (its rows are already per search window), is counted per day.
    """
    stages = stages_of(str(rule.get("xql_query") or ""))
    span = span_of(rule)
    keys = [str(k) for k in rule.get("suppression_fields") or []] if span else []
    if aggregates(stages) or not span:
        span, keys = "1d", []
    by = ", ".join(["_time", *keys])
    return (
        join_stages(stages) + f"\n| bin _time span = {span}\n| comp count() as rows by {by}",
        span,
        keys,
    )


def fold(retro: Retro, shot: Shot, suppressed: bool, end: int = 0) -> None:
    """Turn the per-period rows of a retro-run into totals, weeks and the busiest keys.

    With ``end`` (the window's end) every week of the window is listed, the quiet ones as
    zero, and the alerts of the last ``RECENT_DAYS`` are counted on their own.
    """
    retro.rows = sum(int(r.get("rows") or 0) for r in shot.rows)
    retro.partial = (shot.matched or 0) > len(shot.rows)
    retro.alerts = (shot.matched if suppressed else retro.rows) if not retro.indicative else None
    top: dict[str, list[int]] = collections.defaultdict(lambda: [0, 0])
    if end:
        for day in range(retro.days):
            retro.weekly.setdefault(week_of(end - day * DAY_MS), [0, 0])
        if retro.days > RECENT_DAYS and not retro.partial and not retro.indicative:
            retro.recent = 0
    for row in shot.rows:
        rows = int(row.get("rows") or 0)
        if retro.recent is not None and millis(row.get("_time")) >= end - RECENT_DAYS * DAY_MS:
            retro.recent += 1 if suppressed else rows
        week = retro.weekly.setdefault(week_of(row.get("_time")), [0, 0])
        week[0] += rows
        week[1] += 1 if suppressed else rows
        if retro.keys:
            key = " · ".join(fix_text(row.get(k)) or "(empty)" for k in retro.keys)
            top[key][0] += rows
            top[key][1] += 1
    retro.top = sorted(((k, v[0], v[1]) for k, v in top.items()), key=lambda t: -t[2])[:10]


def run_retro(check: Check, runner: Runner) -> None:
    query, span, keys = retro_query(check.rule)
    stages = stages_of(str(check.rule.get("xql_query") or ""))
    retro = Retro(days=check.days, span=span, keys=keys, indicative=aggregates(stages))
    check.retro = retro
    read_reach(retro, runner, stages, f"rule {check.rule_id}")
    shot = guarded(runner, f"rule {check.rule_id}: retro-run", query, check.days, RETRO_LIMIT)
    if shot.ok:
        fold(retro, shot, suppressed=bool(keys) or bool(span_of(check.rule)), end=runner.end)
        return
    if shot.skipped or runner.plan:
        retro.skipped = True
        return
    # The query may not keep _time to its end; a plain count still answers "how many rows".
    plain = guarded(
        runner,
        f"rule {check.rule_id}: retro-run, rows only",
        join_stages(stages) + "\n| comp count() as rows",
        check.days,
        1,
    )
    if plain.ok:
        retro.rows = int(plain.rows[0].get("rows") or 0) if plain.rows else 0
        retro.span, retro.keys = "", []
    else:
        retro.error = plain.error or shot.error


def read_reach(retro: Retro, runner: Runner, stages: list[str], label: str) -> None:
    """How far back the rule's source holds events: a count over 90 days of a 30-day dataset
    is a 30-day count."""
    if not stages:
        return
    retro.source = " ".join(stages[source_index(stages)].split())
    shot = guarded(
        runner,
        f"{label}: how far back its source reaches",
        retro.source + "\n| comp min(_time) as first, count() as events",
        retro.days,
        1,
    )
    if shot.ok and shot.rows:
        first = shot.rows[0].get("first")
        retro.source_first = int(first) if first else None
        retro.source_events = int(shot.rows[0].get("events") or 0)
        retro.covered = covered_days(retro, runner.end)


def covered_days(retro: Retro, end: int) -> int | None:
    """Days of the window the source holds events for; None when that was not read."""
    if retro.source_events is None:
        return None
    if not retro.source_first:
        return 0
    return min(retro.days, round((end - retro.source_first) / DAY_MS))


def guarded(runner: Runner, label: str, query: str, days: int, limit: int) -> Shot:
    """One query; a network stall while polling is tried again, then recorded as the error."""
    for attempt in (1, 2, 3):
        try:
            return runner.run(label, query, days, limit=limit)
        except requests.RequestException as exc:
            failed = runner.shots.pop()
            failed.error = f"{type(exc).__name__} on attempt {attempt}"
            print(f"    {failed.error}", file=sys.stderr)
    runner.shots.append(failed)
    return failed


def read_alerts(check: Check, runner: Runner) -> None:
    shot = guarded(
        runner,
        f"rule {check.rule_id}: alerts raised",
        f'dataset = alerts | filter alert_source = "CORRELATION" and rule_id = "{check.rule_id}" '
        "| fields _time, alert_id, alert_name, alert_type, severity, incident_id, "
        "resolution_status | sort desc _time",
        check.days,
        ALERT_LIMIT,
    )
    if not shot.ok:
        check.alerts_error = shot.error
        return
    check.alerts, check.alerts_matched = shot.rows, shot.matched
    for row in check.alerts:
        row["_time"] = millis(row.get("_time"))
        row["alert_name"] = fix_text(row.get("alert_name"))


def read_runs(check: Check, runner: Runner) -> None:
    if not check.alerts and not runner.plan:
        return
    shot = guarded(
        runner,
        f"rule {check.rule_id}: playbook runs on those alerts",
        f'dataset = alerts | filter alert_source = "CORRELATION" and rule_id = "{check.rule_id}" '
        "| fields alert_id, _time as alert_time "
        "| join type = inner (dataset = playbook_runs | fields entity_id, playbook_name, "
        "playbook_id, playbook_status, is_sub_playbook, start_date) as pb "
        "pb.entity_id = to_string(alert_id) "
        "| fields alert_id, alert_time, playbook_name, playbook_id, playbook_status, "
        "is_sub_playbook, start_date",
        check.days,
        RUN_LIMIT,
    )
    for row in shot.rows:
        row["playbook_name"] = fix_text(row.get("playbook_name")).strip()
    check.runs = shot.rows


@dataclass
class Wiring:
    """One top-level playbook as it ran on a rule's alerts."""

    name: str
    playbook_id: str
    alerts: int
    prompt: int  # alerts it started on within a day
    statuses: dict[str, int]
    first: int
    last: int

    @property
    def by_hand(self) -> bool:
        return self.prompt == 0


def wirings(runs: list[dict]) -> list[Wiring]:
    """Top-level playbooks by the alerts they ran on; a sub-playbook is not a wiring."""
    seen: dict[str, dict] = {}
    for row in runs:
        if str(row.get("is_sub_playbook")).lower() == "true":
            continue
        name = str(row.get("playbook_name") or "")
        entry = seen.setdefault(
            name,
            {"id": "", "alerts": {}, "status": collections.Counter(), "starts": []},
        )
        entry["id"] = str(row.get("playbook_id") or entry["id"])
        start, alert = millis(row.get("start_date")), millis(row.get("alert_time"))
        lag = start - alert if start and alert else None
        alert_id = str(row.get("alert_id"))
        best = entry["alerts"].get(alert_id)
        entry["alerts"][alert_id] = (
            lag if best is None or (lag is not None and lag < best) else best
        )
        entry["status"][str(row.get("playbook_status") or "")] += 1
        if start:
            entry["starts"].append(start)
    out = [
        Wiring(
            name=name,
            playbook_id=e["id"],
            alerts=len(e["alerts"]),
            prompt=sum(1 for lag in e["alerts"].values() if lag is not None and lag <= PROMPT_MS),
            statuses=dict(e["status"]),
            first=min(e["starts"], default=0),
            last=max(e["starts"], default=0),
        )
        for name, e in seen.items()
    ]
    return sorted(out, key=lambda w: (-w.prompt, -w.alerts, w.name))


def read_routings(checks: list[Check], tenant: Tenant) -> None:
    """The YAML of every top-level playbook any rule ran, read once each."""
    cache: dict[str, Routing] = {}
    for check in checks:
        for wiring in wirings(check.runs):
            if wiring.name not in cache:
                print(f"  playbook: {wiring.name}", file=sys.stderr, flush=True)
                try:
                    doc = yaml.safe_load(tenant.playbook_yaml(wiring.playbook_id)) or {}
                    cache[wiring.name] = routing_of(doc, wiring.playbook_id)
                except (RuntimeError, yaml.YAMLError, ValueError, SyntaxError) as exc:
                    cache[wiring.name] = Routing(
                        playbook=wiring.name,
                        playbook_id=wiring.playbook_id,
                        note=f"could not be read ({str(exc)[:80]})",
                    )
            check.routings[wiring.name] = cache[wiring.name]


def read_issues(check: Check, client: CortexClient, sample: int) -> None:
    ids = [int(a["alert_id"]) for a in check.alerts[:sample] if a.get("alert_id")]
    if not ids:
        return
    try:
        reply = client.post(
            ISSUE_SEARCH,
            {
                "request_data": {
                    "filters": [{"field": "id", "operator": "in", "value": ids}],
                    "search_from": 0,
                    "search_to": len(ids),
                    "include_fields": ["custom_fields"],
                }
            },
        )
    except (CortexApiError, requests.RequestException) as exc:
        print(f"    issues unreadable: {type(exc).__name__}", file=sys.stderr)
        return
    body = reply.get("reply", reply) if isinstance(reply, dict) else {}
    check.issues = [r for r in (body.get("DATA") or []) if isinstance(r, dict)]


def read_cases(check: Check, client: CortexClient) -> None:
    ids = list(dict.fromkeys(str(a["incident_id"]) for a in check.alerts if a.get("incident_id")))
    if len(ids) > 3 * CASE_PAGE:
        check.cases_note = f"the {3 * CASE_PAGE} most recent of {len(ids):,} cases"
        ids = ids[: 3 * CASE_PAGE]
    for start in range(0, len(ids), CASE_PAGE):
        try:
            reply = client.post(
                CASE_LIST,
                {
                    "filters": [
                        {
                            "field": "incident_id_list",
                            "operator": "in",
                            "value": ids[start : start + CASE_PAGE],
                        }
                    ],
                    "search_from": 0,
                    "search_to": CASE_PAGE,
                },
            )["reply"]
        except (CortexApiError, requests.RequestException, KeyError) as exc:
            check.cases_note = f"cases could not be read ({type(exc).__name__})"
            return
        check.cases += reply.get("incidents") or []


def read_xsoar(check: Check, xsoar: CortexClient) -> None:
    ids = [str(c.get("incident_id")) for c in check.cases if c.get("incident_id")]
    check.xsoar = []
    for start in range(0, len(ids), XSOAR_CHUNK):
        terms = " ".join(f'"{c}"' for c in ids[start : start + XSOAR_CHUNK])
        try:
            reply = xsoar.post_json(
                XSOAR_SEARCH,
                {"filter": {"query": f"dbotMirrorId:({terms})", "size": XSOAR_CHUNK * 4}},
            )
        except (CortexApiError, requests.RequestException) as exc:
            check.xsoar, check.xsoar_note = None, f"XSOAR could not be read ({type(exc).__name__})"
            return
        check.xsoar += reply.get("data") or []


def read_history(checks: list[Check], client: CortexClient) -> None:
    try:
        rows, coverage = read_audit(client)
    except (CortexApiError, requests.RequestException) as exc:
        for check in checks:
            check.history_note = f"the audit log could not be read ({type(exc).__name__})"
        return
    events = list(filter(None, map(audit_event, rows)))
    for check in checks:
        check.last_edit = max(
            (e["millis"] for r, e in events if str(r) == check.rule_id and e["action"] == "edited"),
            default=0,
        )
        check.history_note = f"audit log back to {coverage['oldest']}"


def read_tags(profile: str | None) -> tuple[dict[str, str] | None, str]:
    """The alert tagging list as {alert name: tag}."""
    try:
        from edit_list import XsoarClient, all_lists, entries, find_list

        _, _, parsed = entries(find_list(all_lists(XsoarClient(profile)), TAG_LIST))
    except (Exception, SystemExit) as exc:  # noqa: BLE001 — any failure is "not read", never fatal
        return None, f"{TAG_LIST} could not be read ({str(exc)[:80]})"
    if not isinstance(parsed, dict):
        return None, f"{TAG_LIST} is not a name-to-tag object"
    return {str(k): str(v) for k, v in parsed.items()}, ""


# --------------------------------------------------------------------------- the answers


def counted(values: list[Any], empty: str = "(none)") -> str:
    """``a ×3, b ×1`` for a list of values, most frequent first."""
    tally = collections.Counter(str(v) if v not in (None, "", [], {}) else empty for v in values)
    return ", ".join(f"{k} ×{n}" for k, n in tally.most_common(6))


def custom(issue: dict, name: str) -> str:
    return str((issue.get("custom_fields") or {}).get(name) or "")


def started_by_tenant(check: Check) -> list[Wiring]:
    return [w for w in wirings(check.runs) if not w.by_hand]


def responder(check: Check) -> list[str]:
    """Who the rule's cases go to: each line one fact and where it was read."""
    lines: list[str] = []
    for wiring in started_by_tenant(check):
        routing = check.routings.get(wiring.name)
        if routing is None:
            continue
        via = f"playbook *{wiring.name}*"
        if routing.queues:
            lines.append(f"Case queue **{', '.join(routing.queues)}** ({via}).")
        if routing.teams:
            lines.append(f"Team **{', '.join(routing.teams)}** ({via}).")
        for ticket in routing.tickets:
            group = ticket["group"] or "no assignment group"
            lines.append(
                f"ServiceNow {ticket['type']} to assignment group `{group}`"
                f"{' through ' + ticket['using'] if ticket['using'] else ''} ({via}, task "
                f"“{ticket['task']}”)."
            )
        if routing.stars:
            lines.append(
                f"The case is starred, which hands it to XSOAR's fetch and the analysts "
                f"working that queue ({via})."
            )
        if routing.closes:
            lines.append(
                f"The playbook then closes the issue itself ({', '.join(routing.closes)}): "
                f"nobody works it in XSIAM ({via})."
            )
    assigned = [
        c.get("assigned_user_pretty_name") or c.get("assigned_user_mail") for c in check.cases
    ]
    if check.cases:
        named = [a for a in assigned if a]
        lines.append(
            f"Assigned on the rule's {len(check.cases):,} cases: "
            + (
                counted(named) + f"; {len(assigned) - len(named):,} unassigned"
                if named
                else "nobody"
            )
            + "."
        )
    if check.xsoar:
        lines.append(
            f"XSOAR owners of the {len(check.xsoar):,} incidents made from those cases: "
            + counted([i.get("owner") for i in check.xsoar], "(unowned)")
            + "."
        )
    return lines


def incident_type(check: Check) -> list[str]:
    lines: list[str] = []
    for wiring in started_by_tenant(check):
        routing = check.routings.get(wiring.name)
        if routing and routing.use_cases:
            lines.append(
                f"Use case type **{', '.join(routing.use_cases)}**, set by playbook "
                f"*{wiring.name}*."
            )
    if check.issues:
        lines.append(
            f"On the {len(check.issues):,} most recent issues — use case type: "
            f"{counted([custom(i, 'usecasetype') for i in check.issues], '(not set)')}; "
            f"issue type: {counted([i.get('type') for i in check.issues])}."
        )
    elif check.alerts:
        lines.append(
            f"Issue type on its alerts: {counted([a.get('alert_type') for a in check.alerts])}."
        )
    lines.append(
        f"The rule itself sets alert type `{check.rule.get('alert_type') or 'none'}`, category "
        f"`{check.rule.get('alert_category') or 'none'}`."
    )
    if check.xsoar:
        lines.append(
            f"XSOAR incident type on the {len(check.xsoar):,} incidents from its cases: "
            + counted([i.get("type") for i in check.xsoar])
            + "."
        )
    elif check.xsoar is not None and check.cases:
        lines.append("No XSOAR incident was made from any of its cases.")
    return lines


def tag_of(check: Check) -> tuple[str, str]:
    """The tag under the alert name it has now, and under the name it will go live with."""
    tags = check.tags or {}
    return tags.get(check.alert_name, ""), tags.get(check.live_name, "")


def open_items(check: Check, max_per_day: float) -> list[str]:
    """What stands between the rule and go-live. Empty means ready."""
    items: list[str] = []
    rule = check.rule
    if not rule.get("is_enabled"):
        items.append("The rule is disabled.")
    live = started_by_tenant(check)
    by_hand = [w for w in wirings(check.runs) if w.by_hand]
    if check.alerts_error:
        items.append(f"The rule's alerts could not be read: {check.alerts_error[:160]}")
    elif not check.alerts:
        items.append(
            f"The rule raised no alert in {check.days} days, so no playbook run can be observed: "
            "which playbook starts on it, who responds and the type are unproven. Raise one "
            "test alert and run this again."
        )
    elif not live:
        items.append("No playbook started on the rule's alerts.")
    routed = [w for w in live if (r := check.routings.get(w.name)) and r.routes]
    if live and not routed:
        items.append(
            "The playbook that starts on the rule sets no queue, team, ticket or star: nothing "
            "puts the case in front of a responder."
        )
    typed = any((r := check.routings.get(w.name)) and r.use_cases for w in live)
    carrying = sum(1 for i in check.issues if custom(i, "usecasetype"))
    if live and not typed and carrying * 2 < max(len(check.issues), 1):
        items.append(
            "No use case type is set: the playbook that starts on the rule sets none, and "
            f"{carrying} of its {len(check.issues)} most recent issues carry one."
        )
    for wiring in by_hand:
        items.append(
            f"*{wiring.name}* ran on {wiring.alerts:,} of the rule's alerts, each time more than "
            f"a day after the alert (last {when(wiring.last)} UTC): a run by hand. If it is "
            "the intended playbook, its trigger does not cover this rule yet."
        )
    if check.is_test:
        items.append(
            f"The alert name still carries {TEST_MARK} (`{check.alert_name}`): playbooks and "
            f"XSOAR's pre-process rules treat it as a test. Go-live renames it to "
            f"`{check.live_name}`."
        )
    if check.tags is not None:
        now, later = tag_of(check)
        if not later:
            items.append(
                f"`{check.live_name}` is not in {TAG_LIST}"
                + (f" (the test name is, as {now})" if now else "")
                + ": the live alert will be untagged."
            )
    retro = check.retro
    if retro is not None and retro.error:
        items.append(
            f"The retro-run failed, so the expected volume is unknown: {retro.error[:160]}"
        )
    if retro is not None and retro.covered is not None and retro.covered < retro.days - 2:
        items.append(
            f"`{retro.source}` holds {retro.covered} days of events, not {retro.days}: the "
            "expected count covers that much and no more."
            if retro.covered
            else f"`{retro.source}` holds no events in the window: the rule cannot fire."
        )
    expected = None if retro is None else retro.alerts if retro.alerts is not None else retro.rows
    if expected is not None and expected / check.days > max_per_day:
        items.append(
            f"Expected volume is {expected / check.days:.1f} a day, over the {max_per_day:g} a "
            "day this check allows."
        )
    stale = [
        a
        for a in check.alerts
        if not str(a.get("resolution_status") or "").upper().startswith("RESOLVED")
        and a["_time"] < check.now - OPEN_AFTER_DAYS * DAY_MS
    ]
    if stale:
        items.append(
            f"{len(stale):,} of its alerts are not resolved more than {OPEN_AFTER_DAYS} days on "
            f"(oldest {when(min(a['_time'] for a in stale), minutes=False)}): close them before "
            "the count starts to matter."
        )
    return items


def expected_text(check: Check) -> str:
    retro = check.retro
    if retro is None or retro.skipped:
        return "not run"
    if retro.error:
        return "retro-run failed"
    if retro.alerts is not None:
        monthly = retro.alerts * 30 / retro.days
        recent = (
            f"; {retro.recent:,} in the last {RECENT_DAYS} d" if retro.recent is not None else ""
        )
        return f"{retro.alerts:,} alerts / {retro.days} d ({monthly:.1f} a month{recent})"
    return f"{number(retro.rows)} rows / {retro.days} d"


# --------------------------------------------------------------------------- the report


def summary_row(check: Check, max_per_day: float) -> list[str]:
    live = started_by_tenant(check)
    routings = [check.routings[w.name] for w in live if w.name in check.routings]
    who = [*sum((r.queues for r in routings), []), *sum((r.teams for r in routings), [])]
    if any(r.tickets for r in routings):
        who.append("ServiceNow ticket")
    if any(r.stars for r in routings):
        who.append("XSOAR (starred)")
    types = sum((r.use_cases for r in routings), [])
    items = open_items(check, max_per_day)
    return [
        f"{check.rule_id} · {check.rule.get('name')}",
        ", ".join(dict.fromkeys(who)) or "**not defined**",
        ", ".join(dict.fromkeys(types)) or "**not set**",
        ", ".join(w.name for w in live) or "**none observed**",
        expected_text(check),
        "READY" if not items else f"NOT READY ({len(items)})",
    ]


def bullets(lines: list[str], none: str) -> str:
    return "\n".join(f"- {line}" for line in lines) + "\n" if lines else f"_{none}_\n"


def render_rule(check: Check, max_per_day: float) -> str:
    rule = check.rule
    out = [f"## Rule {check.rule_id} — {rule.get('name')}\n"]
    items = open_items(check, max_per_day)
    out.append(f"**{'READY' if not items else 'NOT READY'}** — {len(items)} open item(s).\n")
    out.append(
        table(
            ["", ""],
            [
                ["Alert name", f"`{check.alert_name}`"],
                ["Enabled", "yes" if rule.get("is_enabled") else "no"],
                [
                    "Severity",
                    str(rule.get("severity") or "").replace("SEV_0", "").lstrip("0123456789_"),
                ],
                [
                    "Runs",
                    f"{rule.get('execution_mode')}, every {rule.get('simple_schedule') or '—'}, "
                    f"looking back {rule.get('search_window') or '—'}",
                ],
                [
                    "Suppression",
                    f"{rule.get('suppression_duration')} by "
                    f"{', '.join(rule.get('suppression_fields') or [])}"
                    if rule.get("suppression_enabled")
                    else "off",
                ],
                [
                    "Last edited",
                    f"{when(check.last_edit)} UTC"
                    if check.last_edit
                    else f"not in the {check.history_note}",
                ],
                [
                    f"Tag in {TAG_LIST}",
                    check.tags_note
                    or " / ".join(
                        f"{label}: {tag or 'none'}"
                        for label, tag in zip(("now", "live name"), tag_of(check), strict=True)
                    ),
                ],
            ],
        )
    )

    out.append("### 1. Who responds\n")
    out.append(bullets(responder(check), "Nothing routes this rule's cases to anyone."))

    out.append("### 2. Incident type\n")
    out.append(bullets(incident_type(check), "No type information."))

    out.append("### 3. Playbook\n")
    found = wirings(check.runs)
    if found:
        out.append(
            "Top-level playbooks that ran on the rule's alerts. The trigger itself is not readable "
            "through the API; a playbook that starts within a day of the alert is the one the "
            "tenant starts on the rule.\n"
        )
        out.append(
            table(
                [
                    "Playbook",
                    "Alerts",
                    "Started within a day",
                    "Final status",
                    "First run",
                    "Last run",
                ],
                [
                    [
                        w.name,
                        f"{w.alerts:,}",
                        f"{w.prompt:,}" if w.prompt else "0 — by hand",
                        ", ".join(f"{k} {v:,}" for k, v in sorted(w.statuses.items())),
                        when(w.first),
                        when(w.last),
                    ]
                    for w in found
                ],
            )
        )
        without = len({str(a.get("alert_id")) for a in check.alerts}) - len(
            {str(r.get("alert_id")) for r in check.runs}
        )
        if without > 0:
            out.append(f"{without:,} of its alerts have no playbook run on record.\n")
        for w in found:
            routing = check.routings.get(w.name)
            if routing is None:
                continue
            facts = [
                ["Playbook id / version", f"`{routing.playbook_id}` / {routing.version or '—'}"],
                ["Queue", ", ".join(routing.queues) or "—"],
                ["Team", ", ".join(routing.teams) or "—"],
                ["Use case type", ", ".join(routing.use_cases) or "—"],
                [
                    "Tickets",
                    "; ".join(
                        f"{t['type']} → `{t['group'] or '—'}` ({t['using'] or 'default instance'})"
                        for t in routing.tickets
                    )
                    or "—",
                ],
                ["Mail", "; ".join(f"“{task}” → {to or '—'}" for task, to in routing.mails) or "—"],
                ["Stars the case (XSOAR)", "yes" if routing.stars else "no"],
                ["Closes the issue", ", ".join(routing.closes) or "no"],
                ["Sub-playbooks", ", ".join(routing.subs) or "—"],
            ]
            out.append(f"**{w.name}**{' — ' + routing.note if routing.note else ''}\n")
            out.append(table(["Its own tasks say", ""], facts))
    else:
        out.append("_No playbook run on record for this rule's alerts in the window._\n")

    out.append("### 4. Expected events\n")
    retro = check.retro
    if retro is None or retro.skipped:
        out.append("_The retro-run was not run._\n")
    elif retro.error:
        out.append(f"_The retro-run failed: {retro.error[:300]}_\n")
    else:
        if retro.covered is not None:
            out.append(
                f"`{retro.source}` holds {number(retro.source_events)} events in the window, "
                f"the oldest from {when(retro.source_first, minutes=False) or '—'}: "
                f"{retro.covered} of the {retro.days} days are covered.\n"
            )
        basis = (
            f"one alert per {retro.span} per {', '.join(retro.keys) or 'row'}"
            if retro.alerts is not None and retro.keys
            else "one alert per row"
            if retro.alerts is not None
            else "rows only"
        )
        out.append(
            f"The deployed query over the last {retro.days} days returns **{number(retro.rows)} "
            f"rows**"
            + (
                f", which the rule would raise as **{retro.alerts:,} alerts** ({basis}): "
                f"{retro.alerts * 30 / retro.days:.1f} a month, "
                f"{retro.alerts / retro.days:.2f} a day."
                if retro.alerts is not None
                else "."
            )
            + (
                f" The last {RECENT_DAYS} days hold **{retro.recent:,}** of them."
                if retro.recent is not None and retro.alerts
                else ""
            )
            + (
                " The query aggregates, so a whole-window count is indicative."
                if retro.indicative
                else ""
            )
            + (
                " The per-week and per-key tables cover the first 20,000 periods only."
                if retro.partial
                else ""
            )
            + "\n"
        )
        if retro.weekly and retro.rows:
            out.append(
                table(
                    ["Week of", "Rows", "Alerts"],
                    [[w, f"{v[0]:,}", f"{v[1]:,}"] for w, v in sorted(retro.weekly.items())],
                )
            )
        if retro.top:
            out.append("Busiest suppression keys:\n")
            out.append(
                table(
                    [" · ".join(retro.keys), "Rows", "Alerts"],
                    [[k, f"{r:,}", f"{a:,}"] for k, r, a in retro.top],
                )
            )
    if check.alerts_matched:
        since = [a for a in check.alerts if a["_time"] >= check.last_edit]
        out.append(
            f"Alerts the rule actually raised in the window: **{check.alerts_matched:,}**"
            + (
                f", of which {len(since):,} since its last edit ({when(check.last_edit)} UTC); the "
                "earlier ones came from a query that is no longer deployed."
                if check.last_edit
                else "."
            )
            + f" By status: {counted([a.get('resolution_status') for a in check.alerts])}.\n"
        )
    else:
        out.append(
            f"Alerts the rule actually raised in the window: **{check.alerts_error or 'none'}**.\n"
        )

    out.append("### Open items\n")
    out.append(bullets(items, "None."))
    return "\n".join(out)


def render(
    checks: list[Check], runner: Runner, tenant: str, command: str, max_per_day: float
) -> str:
    days = checks[0].days
    out = [
        f"# Go-live check — rule{'s' if len(checks) > 1 else ''} "
        f"{', '.join(c.rule_id for c in checks)}\n",
        f"{tenant} · last {days} days · {datetime.now(UTC).strftime('%Y-%m-%d %H:%M UTC')}\n",
        table(
            ["Rule", "Who responds", "Incident type", "Playbook", "Expected", "Verdict"],
            [summary_row(c, max_per_day) for c in checks],
        ),
        "Who responds, the type and the playbook are what was observed on the rule's own alerts "
        "and read from the playbook that started on them; expected is the deployed query run "
        "over the window. Each rule's section gives the evidence and its open items.\n",
    ]
    out += [render_rule(c, max_per_day) for c in checks]
    out.append("## Appendix — queries\n")
    out.append(f"`{command}` · {runner.issued} queries, {runner.spent:.1f} quota units.\n")
    for i, shot in enumerate(runner.shots, 1):
        result = (
            shot.error[:200]
            if shot.error
            else f"{number(shot.matched)} rows, {shot.cost:.2f} units"
        )
        out.append(
            f"**Q{i}. {shot.label}** · {shot.days} d · {result}\n\n"
            f"```sql\n{shot.query.strip()}\n```\n"
        )
    return "\n".join(out)


# --------------------------------------------------------------------------- entry point


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="go_live_check",
        description="Before a correlation rule goes live: who responds, the incident type, "
        "the playbook, and the expected events.",
        epilog=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--rule", type=int, nargs="+", required=True, metavar="ID", help="rule ids on the tenant"
    )
    parser.add_argument("--profile", help="credentials profile (default: default, PROD)")
    parser.add_argument(
        "--days", type=int, default=90, metavar="N", help="window in days (default: 90)"
    )
    parser.add_argument(
        "--sample",
        type=int,
        default=50,
        metavar="N",
        help="most recent issues per rule read for their type and fields (default: 50)",
    )
    parser.add_argument(
        "--max-per-day",
        type=float,
        default=25,
        metavar="N",
        help="expected alerts a day above which the rule is not ready (default: 25)",
    )
    parser.add_argument(
        "--no-retro", action="store_true", help="skip the retro-run (most of the quota)"
    )
    parser.add_argument(
        "--xsoar-profile",
        default="xsoar-prod",
        metavar="PROFILE",
        help="XSOAR profile for the incidents made from the rule's cases (default: xsoar-prod)",
    )
    parser.add_argument("--no-xsoar", action="store_true", help="do not look the cases up on XSOAR")
    parser.add_argument(
        "--max-queries", type=int, default=20, metavar="N", help="XQL queries at most (default: 20)"
    )
    parser.add_argument(
        "--plan", action="store_true", help="print the queries and stop; nothing is run"
    )
    parser.add_argument(
        "--out",
        type=Path,
        metavar="PATH",
        help=f"report file (default: {OUTPUT_DIR / 'go-live'}/<date>_rule-<ids>-go-live.md); "
        "refused inside the repo",
    )
    parser.add_argument("--timeout", type=int, default=300, help="seconds per tenant request")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.days < 1:
        raise SystemExit("--days is whole days, 1 or more")
    ids = list(dict.fromkeys(args.rule))
    default = (
        OUTPUT_DIR
        / "go-live"
        / (f"{datetime.now().strftime('%Y-%m-%d')}_rule-{'-'.join(map(str, ids))}-go-live.md")
    )
    path = outside_repo(args.out or default, "--out")

    tenant = Tenant(args.profile, args.timeout)
    client = tenant.client
    label = f"{tenant.profile.name} ({tenant.profile.public_api_url.split('//')[-1]})"
    checks: list[Check] = []
    for rule_id in ids:
        try:
            checks.append(
                Check(rule=find_rule(fetch_rules(client, rule_id), rule_id), days=args.days)
            )
        except Refused as exc:
            raise SystemExit(str(exc)) from exc

    runner = Runner(client, args.max_queries, plan=args.plan)
    for check in checks:
        check.now = runner.end
        print(f"{label}: rule {check.rule_id} · {check.rule.get('name')}", file=sys.stderr)
        read_alerts(check, runner)
        read_runs(check, runner)
        if not args.no_retro:
            run_retro(check, runner)
    if args.plan:
        for i, shot in enumerate(runner.shots, 1):
            print(f"Q{i}. {shot.label} · {shot.days} d\n{shot.query.strip()}\n")
        return 0

    read_history(checks, client)
    read_routings(checks, tenant)
    tags, tags_note = read_tags(args.profile)
    xsoar = None
    xsoar_note = "XSOAR was not looked up (--no-xsoar)" if args.no_xsoar else ""
    if not args.no_xsoar:
        try:
            xsoar = CortexClient.from_profile(args.xsoar_profile, timeout=args.timeout)
        except Exception as exc:  # noqa: BLE001 — a missing profile is a note, not a failure
            xsoar_note = (
                f"XSOAR profile {args.xsoar_profile} could not be loaded ({type(exc).__name__})"
            )
    for check in checks:
        check.tags, check.tags_note = tags, tags_note
        read_issues(check, client, args.sample)
        read_cases(check, client)
        check.xsoar_note = xsoar_note
        if xsoar is not None:
            read_xsoar(check, xsoar)

    command = "python scripts/go_live_check.py " + " ".join(
        argv if argv is not None else sys.argv[1:]
    )
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(render(checks, runner, label, command, args.max_per_day), encoding="utf-8")
    path.chmod(0o600)

    ready = True
    for check in checks:
        items = open_items(check, args.max_per_day)
        ready = ready and not items
        print(f"\nrule {check.rule_id}: {'READY' if not items else 'NOT READY'}")
        for row, head in zip(
            summary_row(check, args.max_per_day)[1:5],
            ("who", "type", "playbook", "expected"),
            strict=True,
        ):
            print(f"  {head:<9} {row.replace('**', '')}")
        for item in items:
            print(f"  open      {item}")
    print(
        f"\n{runner.issued} queries, {runner.spent:.1f} quota units\n"
        f"wrote {path} (0600, outside the repo)"
    )
    return 0 if ready else 1


if __name__ == "__main__":
    raise SystemExit(main())
