"""Regression-test one correlation rule against the tenant's own data, and write the report.

    python scripts/regression_report.py --rule 1788                    # PROD, last 30 days
    python scripts/regression_report.py --rule 1788 --days 30 90
    python scripts/regression_report.py --rule 612 --profile xsiam_dev
    python scripts/regression_report.py --rule 1788 --candidate new.xql   # a proposed change
    python scripts/regression_report.py --candidate draft.xql --name "KB SIEM - New rule"
    python scripts/regression_report.py --rule 1788 --plan             # the queries, nothing run

The report is one Markdown file for two readers: whoever asked for the rule
(does it do what was asked, and on what evidence) and the team that will triage
what it raises (how many alerts, carrying which fields, handled by which
playbook). Section 1 is the verdict; the rest is the evidence, and the appendix
holds every query that was issued so any number can be re-run.

What is tested
--------------
* **Retro-run.** The rule's exact query over each ``--days`` window: how many
  rows it returns on data the tenant already holds.
* **Funnel.** The source's event count, then the count after each ``filter``
  stage, so a rule that returns nothing shows *where* it loses everything.
* **Conditions, one at a time.** Each ``and``-ed condition of a filter stage is
  run alone on that stage's input. One that matches nothing is why the rule is
  silent; one that matches everything excludes nothing. For a condition that
  matches nothing, the column it reads is checked for ever holding a value: a
  column that never does is a wrong field name or path, not a quiet tenant.
* **Alert content.** Every mapped column, ``$token`` of the alert description
  and suppression field is checked against the query's final columns and
  against sampled rows: present, and how often filled.
* **Alerts raised.** What the rule actually raised (``alerts`` dataset): by
  status, by alert name, before and after the rule's last edit, still open, and
  which playbooks ran on them (``playbook_runs``).
* **Change history.** The rule's own edits, enables and disables from the
  management audit log (no quota), so alerts can be dated against the query
  that raised them.

With ``--candidate`` the file's query is the one under test and the deployed
query is retro-run beside it over the same window: that pair is the regression
in the strict sense. Without ``--rule`` the candidate is a draft that is not on
the tenant yet, and only the query tests apply.

What the verdict means
----------------------
``FAIL`` — the query errors, its source holds no events, a column a silent
condition reads is never filled, or ``--expect`` was not met. ``REVIEW`` — a
condition matched nothing in the window (unproven, not disproven), the volume is
over ``--max-per-day``, or the alert would reach triage missing something.
``PASS`` — none of those. Exit status is 1 on FAIL, else 0.

What it cannot tell you
-----------------------
A retro-run puts the whole window through the query at once. A rule that
aggregates (``comp``, ``dedup``…) on a schedule sees one search window per run,
so its row count here is indicative and the report says so. Suppression is
applied by the tenant after the query and is not simulated. Ingestion lag
against the search window is not measured: ``_insert_time`` is not readable
through the API.

Read-only. XQL quota is spent: one query per window, one per filter stage and
condition, three for alerts and playbooks — ``--plan`` lists them first and
``--max-queries`` caps them. The report holds rule content and alert data, so it
is refused inside the repository and written ``0600``.
"""

from __future__ import annotations

import argparse
import collections
import difflib
import re
import sys
import time
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

import requests

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from compare_correlation import audit_event, read_audit  # noqa: E402
from document_playbooks import cell, fix_text, outside_repo, table  # noqa: E402
from update_correlation import OUTPUT_DIR, Refused, fetch_rules, find_rule  # noqa: E402

from xsoar_dev.client import CortexApiError, CortexClient  # noqa: E402
from xsoar_dev.config import load_profile  # noqa: E402
from xsoar_dev.xql import XqlError, run_query  # noqa: E402
from xsoar_dev.xql_edit import (  # noqa: E402
    IDENT,
    SOURCE_STAGE,
    norm,
    output_columns,
    split_top,
    strip_comments,
)

DAY_MS = 86_400_000
SAMPLE = (
    200  # rows fetched from a retro-run; under the tenant's inline limit, so nulls arrive as nulls
)
ALERT_LIMIT = 5000
PLAYBOOK_ALERTS = 300  # most recent alerts whose playbook runs are looked up
OPEN_AFTER_DAYS = 7
# Stages that neither add nor remove rows: a count taken before or after is the same count.
COUNT_NEUTRAL = ("alter", "fields", "sort", "config")
# Stages that fold rows together, so a whole-window retro-run is not what a scheduled run sees.
AGGREGATING = ("comp", "dedup", "windowcomp", "transaction", "top", "bin")
TOKEN = re.compile(rf"\$({IDENT})")
LEADING_COLUMN = re.compile(
    rf"^\s*({IDENT})\s*(?:!=|=|~=|<|>|\bnot\s+in\b|\bin\b|\bnot\s+contains\b|\bcontains\b)", re.I
)
LEVELS = ("FAIL", "REVIEW", "INFO")
RETRO = "the retro-run"


# --------------------------------------------------------------------------- the query


def stages_of(query: str) -> list[str]:
    """The query's top-level stages, comments removed, without their pipes."""
    return [s.strip() for s in split_top(strip_comments(query), "|") if s.strip()]


def keyword(stage: str) -> str:
    found = re.match(r"\s*(\w+)", stage)
    return found.group(1).lower() if found else ""


def join_stages(stages: list[str]) -> str:
    return "\n| ".join(stages)


def source_index(stages: list[str]) -> int:
    """Index of the stage that names the dataset; -1 when there is none."""
    return next((i for i, s in enumerate(stages) if SOURCE_STAGE.match(s)), -1)


def trimmed(stages: list[str], floor: int) -> list[str]:
    """``stages`` without trailing stages that cannot change a row count."""
    end = len(stages)
    while end - 1 > floor and keyword(stages[end - 1]) in COUNT_NEUTRAL:
        end -= 1
    return stages[:end]


def split_conjuncts(expression: str) -> list[str]:
    """The conditions of a filter joined by a top-level ``and``.

    A top-level ``or`` makes the expression one condition: its halves cannot be
    judged alone. Strings and brackets are respected, so ``not (a and b)`` and a
    literal holding the word stay whole.
    """
    parts: list[str] = []
    depth, in_string, last, i = 0, False, 0, 0
    while i < len(expression):
        ch = expression[i]
        if ch == '"':
            in_string = not in_string
        elif not in_string:
            if ch in "([":
                depth += 1
            elif ch in ")]":
                depth -= 1
            elif depth == 0 and (
                i == 0 or not (expression[i - 1].isalnum() or expression[i - 1] in "_.")
            ):
                word = re.match(r"(and|or)\b", expression[i:], re.I)
                if word:
                    if word.group(1).lower() == "or":
                        return [expression.strip()]
                    parts.append(expression[last:i])
                    i += 3
                    last = i
                    continue
        i += 1
    parts.append(expression[last:])
    return [p.strip() for p in parts if p.strip()]


def aggregates(stages: list[str]) -> bool:
    return any(keyword(s) in AGGREGATING for s in stages)


# --------------------------------------------------------------------------- running


@dataclass
class Shot:
    """One query put to the tenant, and what came of it."""

    label: str
    query: str
    days: int
    rows: list[dict] = field(default_factory=list)
    matched: int | None = None
    cost: float = 0.0
    error: str = ""
    skipped: bool = False

    @property
    def ok(self) -> bool:
        return self.matched is not None


class Runner:
    """Issues queries over one fixed end time, counts them, and keeps the record."""

    def __init__(self, client: CortexClient | None, max_queries: int, plan: bool = False):
        self.client = client
        self.max_queries = max_queries
        self.plan = plan
        self.end = int(time.time() * 1000)
        self.shots: list[Shot] = []
        self._counts: dict[tuple[str, int], Shot] = {}

    @property
    def spent(self) -> float:
        return sum(s.cost for s in self.shots)

    @property
    def issued(self) -> int:
        return sum(1 for s in self.shots if not s.skipped)

    def run(self, label: str, query: str, days: int, limit: int = SAMPLE) -> Shot:
        shot = Shot(label, query, days)
        self.shots.append(shot)
        if self.plan:
            return shot
        if self.issued > self.max_queries:
            shot.skipped = True
            return shot
        print(f"  {label} ({days} d)", file=sys.stderr, flush=True)
        try:
            result = run_query(
                self.client,
                query,
                minutes=days * 1440,
                limit=limit,
                wait=600,
                window=(self.end - days * DAY_MS, self.end),
            )
        except XqlError as exc:
            shot.error = " ".join(str(exc).split())
            return shot
        shot.rows, shot.matched, shot.cost = result.rows, result.matched, result.cost
        return shot

    def count(self, label: str, stages: list[str], days: int) -> Shot:
        """Rows the stages return, as one number; the same question is asked once."""
        query = join_stages(stages) + "\n| comp count() as n"
        key = (query, days)
        if key not in self._counts:
            shot = self.run(label, query, days, limit=1)
            if shot.ok:
                shot.matched = int(shot.rows[0].get("n") or 0) if shot.rows else 0
            self._counts[key] = shot
        return self._counts[key]


# --------------------------------------------------------------------------- the evidence


@dataclass
class Test:
    what: str
    window: str
    expected: str
    observed: str
    result: str
    number: int = 0


@dataclass
class Finding:
    level: str  # FAIL | REVIEW | INFO
    reader: str  # detection | triage
    text: str


@dataclass
class Evidence:
    name: str
    rule: dict | None
    query: str
    baseline: str | None  # the deployed query, when a candidate is under test
    days: list[int]
    alert_days: int
    tenant: str
    tests: list[Test] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    hits: dict[int, int | None] = field(default_factory=dict)
    baseline_hits: dict[int, int | None] = field(default_factory=dict)
    funnel: list[tuple[str, str, int | None]] = field(default_factory=list)
    clauses: list[tuple[str, int | None, int | None, str]] = field(default_factory=list)
    columns: list[tuple[str, str, str, str]] = field(default_factory=list)
    alerts: list[dict] = field(default_factory=list)
    alerts_matched: int | None = None
    playbooks: list[tuple[str, str, str, int]] = field(default_factory=list)
    playbook_sampled: int = 0
    playbook_none: int = 0
    history: list[dict] = field(default_factory=list)
    history_note: str = ""

    def test(self, what: str, window: str, expected: str, observed: str, result: str) -> None:
        self.tests.append(Test(what, window, expected, observed, result, len(self.tests) + 1))

    def find(self, level: str, reader: str, text: str) -> None:
        self.findings.append(Finding(level, reader, text))

    @property
    def verdict(self) -> str:
        levels = {f.level for f in self.findings}
        return "FAIL" if "FAIL" in levels else "REVIEW" if "REVIEW" in levels else "PASS"

    @property
    def last_edit(self) -> int:
        return max((e["millis"] for e in self.history if e["action"] == "edited"), default=0)


def number(value: int | None) -> str:
    return "not run" if value is None else f"{value:,}"


def observed(shot: Shot) -> str:
    if shot.skipped:
        return "not run (query cap)"
    if shot.error:
        return f"error: {shot.error[:160]}"
    if shot.matched is None:
        return "planned"
    return f"{shot.matched:,} rows"


def code(text: str, limit: int = 110) -> str:
    text = " ".join(text.split())
    return "`" + (text if len(text) <= limit else text[: limit - 1] + "…") + "`"


def when(ms: int | str | None, minutes: bool = True) -> str:
    try:
        stamp = datetime.fromtimestamp(int(ms) / 1000, UTC)
    except (TypeError, ValueError):
        return ""
    return stamp.strftime("%Y-%m-%d %H:%M" if minutes else "%Y-%m-%d")


# --------------------------------------------------------------------------- tests


def retro_runs(ev: Evidence, runner: Runner, expect: str | None, max_per_day: float) -> Shot | None:
    """The exact query over each window; returns the first window's shot, for its rows."""
    first: Shot | None = None
    for days in ev.days:
        if ev.baseline is not None:
            shot = runner.run("retro-run, deployed query", ev.baseline, days, limit=1)
            ev.baseline_hits[days] = shot.matched
            ev.test(
                "Deployed query, exact, retro-run",
                f"{days} d",
                "—",
                observed(shot),
                "baseline" if shot.ok else "error",
            )
        label = "candidate query" if ev.baseline is not None else "exact query"
        shot = runner.run(f"retro-run, {label}", ev.query, days)
        first = first or shot
        ev.hits[days] = shot.matched
        want = {"fires": "> 0", "quiet": "0"}.get(expect or "", "—")
        result = "baseline"
        if shot.error:
            result = "FAIL"
            ev.find(
                "FAIL",
                "detection",
                f"The query does not run on the tenant ({days} d): {shot.error[:300]}",
            )
        elif shot.ok and expect:
            met = (shot.matched > 0) == (expect == "fires")
            result = "pass" if met else "FAIL"
            if not met:
                ev.find(
                    "FAIL",
                    "detection",
                    f"Expected the rule to {'return rows' if expect == 'fires' else 'stay quiet'} "
                    f"over {days} days; it returned {shot.matched:,}.",
                )
        ev.test(f"{label.capitalize()}, retro-run", f"{days} d", want, observed(shot), result)
        if shot.ok and shot.matched / days > max_per_day:
            ev.find(
                "REVIEW",
                "triage",
                f"Volume: {shot.matched:,} rows in {days} days, about {shot.matched / days:,.0f} "
                "a day, "
                f"over the {max_per_day:g}-a-day threshold of this test."
                + (
                    " Suppression on the rule will fold some of these into one alert."
                    if (ev.rule or {}).get("suppression_enabled")
                    else ""
                ),
            )
        if shot.ok and ev.baseline is not None and ev.baseline_hits[days] is not None:
            delta = shot.matched - ev.baseline_hits[days]
            ev.find(
                "INFO",
                "detection",
                f"Candidate against deployed over {days} days: {shot.matched:,} rows against "
                f"{ev.baseline_hits[days]:,} ({delta:+,}).",
            )
    return first


def funnel(ev: Evidence, runner: Runner, stages: list[str], days: int) -> None:
    """Counts down the query, then each condition alone on its stage's input."""
    src = source_index(stages)
    if src < 0:
        ev.find(
            "INFO",
            "detection",
            "The query names no dataset in a form this test reads; the funnel and condition tests "
            "were not run.",
        )
        return
    shot = runner.count("events in the source", stages[: src + 1], days)
    ev.funnel.append(("source", stages[src], shot.matched))
    if shot.ok and shot.matched == 0:
        ev.find(
            "FAIL",
            "detection",
            f"The source ({code(stages[src])}) holds no events in the last {days} days. The rule "
            "has nothing to read.",
        )
        ev.test("Source holds events", f"{days} d", "> 0", "0 rows", "FAIL")
        return

    for i in range(src + 1, len(stages)):
        if keyword(stages[i]) != "filter":
            continue
        before = runner.count("rows entering a filter", trimmed(stages[:i], src), days)
        after = runner.count("rows leaving a filter", stages[: i + 1], days)
        ev.funnel.append((f"filter (stage {i + 1})", stages[i], after.matched))
        expression = re.sub(r"^\s*filter\b", "", stages[i], flags=re.I).strip()
        conditions = split_conjuncts(expression)
        if len(conditions) < 2:
            judge(ev, runner, stages[:i], expression, before.matched, after.matched, days)
            continue
        for condition in conditions:
            alone = runner.count("one condition alone", [*stages[:i], f"filter {condition}"], days)
            judge(ev, runner, stages[:i], condition, before.matched, alone.matched, days)


def judge(
    ev: Evidence,
    runner: Runner,
    prefix: list[str],
    condition: str,
    entering: int | None,
    kept: int | None,
    days: int,
) -> None:
    """Record one condition; say what a condition that keeps nothing, or everything, means."""
    note = ""
    if entering is None or kept is None or entering == 0:
        note = "not measured" if kept is None or entering is None else "no rows reach it"
    elif kept == 0:
        note = "matches nothing"
        column = LEADING_COLUMN.match(condition)
        filled = None
        if column and not re.search(r"\bnull\b", condition, re.I):
            filled = runner.count(
                "is the column ever filled", [*prefix, f"filter {column.group(1)} != null"], days
            ).matched
        if filled == 0:
            note = f"matches nothing; `{column.group(1)}` is never filled"
            ev.find(
                "FAIL",
                "detection",
                f"The condition {code(condition)} reads `{column.group(1)}`, which holds no value "
                "on any of "
                f"the {entering:,} rows that reach it in {days} days. That is a wrong field name "
                "or path, "
                "not a quiet tenant: the rule cannot fire.",
            )
        else:
            seen = (
                f" The column it reads is filled on {filled:,} of them, with other values."
                if filled
                else ""
            )
            ev.find(
                "REVIEW",
                "detection",
                f"The condition {code(condition)} matched none of the {entering:,} rows that "
                "reach it in "
                f"{days} days.{seen} Either the behaviour did not occur, or the condition cannot "
                "match this "
                "data. Until one matching event is shown, the rule is not proven able to fire.",
            )
    elif kept == entering:
        note = "excludes nothing"
        ev.find(
            "INFO",
            "detection",
            f"The condition {code(condition)} kept all {entering:,} rows it was given in {days} "
            "days: it excludes nothing on today's data.",
        )
    ev.clauses.append((condition, entering, kept, note))


def alert_columns(ev: Evidence) -> list[tuple[str, str]]:
    """(what it is for, column) for everything the alert takes from the query."""
    rule = ev.rule or {}
    wanted = [(f"alert field `{k}`", v) for k, v in (rule.get("alert_fields") or {}).items() if v]
    wanted += [
        ("alert description", t)
        for t in dict.fromkeys(TOKEN.findall(rule.get("alert_description") or ""))
    ]
    wanted += [
        ("suppression", f)
        for f in rule.get("suppression_fields") or []
        if rule.get("suppression_enabled")
    ]
    return wanted


def check_columns(ev: Evidence, rows: list[dict], sampled_from: str) -> None:
    """Every column the alert needs: does it reach the end of the query, and is it filled."""
    rule = ev.rule or {}
    fields = rule.get("alert_fields") or {}
    empty = sorted(k for k, v in fields.items() if not v)
    if not fields:
        ev.find(
            "REVIEW",
            "triage",
            "The rule maps no alert fields: its alerts carry no user, host or address for triage "
            "or for a playbook to read.",
        )
    if empty:
        ev.find(
            "REVIEW",
            "triage",
            "Alert fields are on the rule but mapped to nothing: "
            + ", ".join(f"`{k}`" for k in empty)
            + ".",
        )

    final, replaced, dropped = output_columns(ev.query)
    final_names = {norm(c) for c in final}
    folded = [{norm(k): v for k, v in row.items()} for row in rows]
    for use, column in alert_columns(ev):
        key = norm(column)
        if key in dropped or (replaced and key not in final_names):
            ev.columns.append((use, column, "no", "—"))
            ev.find(
                "REVIEW",
                "triage",
                f"{use.capitalize()} reads `{column}`, which does not reach the end of the query. "
                "It will be empty on every alert.",
            )
            continue
        if not folded:
            ev.columns.append(
                (
                    use,
                    column,
                    "yes" if key in final_names else "from the source",
                    "no rows to sample",
                )
            )
            continue
        filled = sum(1 for row in folded if row.get(key) not in (None, "", []))
        ev.columns.append(
            (
                use,
                column,
                "yes" if key in final_names else "from the source",
                f"{filled} of {len(folded)}",
            )
        )
        if filled == 0:
            # Rows the rule would fire on are a subset of a lifted sample and may
            # well carry the column, so only the rule's own rows make it a finding to act on.
            level = "REVIEW" if sampled_from == RETRO else "INFO"
            ev.find(
                level,
                "triage",
                f"{use.capitalize()} reads `{column}`, which is absent or empty on all "
                f"{len(folded)} rows sampled from {sampled_from}.",
            )
    if ev.columns:
        bad = sum(
            1
            for c in ev.columns
            if c[2] == "no" or (c[3].startswith("0 of") and sampled_from == RETRO)
        )
        ev.test(
            f"Columns the alert takes from the query ({sampled_from})",
            f"{ev.days[0]} d",
            "present and filled",
            f"{len(ev.columns) - bad} of {len(ev.columns)} usable",
            "pass" if not bad else "review",
        )


def lifted_sample(ev: Evidence, runner: Runner, stages: list[str], days: int) -> list[dict]:
    """Rows of the query with its last filter removed, when only neutral stages follow it.

    A rule with no hits gives no rows to check its mappings on. The rows it
    reads just before its last filter have the same columns, and do exist.
    """
    filters = [i for i, s in enumerate(stages) if keyword(s) == "filter"]
    if not filters or any(keyword(s) not in COUNT_NEUTRAL for s in stages[filters[-1] + 1 :]):
        return []
    lifted = stages[: filters[-1]] + stages[filters[-1] + 1 :]
    return runner.run(
        "sample with the last filter lifted", join_stages(lifted) + "\n| limit 100", days, limit=100
    ).rows


def read_alerts(ev: Evidence, runner: Runner) -> None:
    rule_id = (ev.rule or {}).get("rule_id")
    shot = runner.run(
        "alerts the rule raised",
        f'dataset = alerts | filter alert_source = "CORRELATION" and rule_id = "{rule_id}" '
        "| fields _time, alert_id, alert_name, severity, incident_id, resolution_status, "
        "description "
        "| sort desc _time",
        ev.alert_days,
        limit=ALERT_LIMIT,
    )
    if not shot.ok:
        if shot.error:
            ev.find("INFO", "triage", f"The alerts dataset could not be read: {shot.error[:200]}")
        return
    ev.alerts, ev.alerts_matched = shot.rows, shot.matched
    for row in ev.alerts:
        row["_time"] = int(row.get("_time") or 0)
    current = (ev.rule or {}).get("alert_name") or ev.name
    old = collections.Counter(
        fix_text(a.get("alert_name")) for a in ev.alerts if fix_text(a.get("alert_name")) != current
    )
    if old:
        ev.find(
            "INFO",
            "triage",
            f"{sum(old.values()):,} alerts were raised under an earlier alert name "
            f"({', '.join(sorted(old))}).",
        )
    if ev.last_edit:
        earlier = sum(1 for a in ev.alerts if a["_time"] < ev.last_edit)
        if earlier:
            ev.find(
                "INFO",
                "triage",
                f"{earlier:,} of {len(ev.alerts):,} alerts predate the rule's last edit "
                f"({when(ev.last_edit)} UTC) "
                "and say nothing about the rule as it stands.",
            )
    cutoff = runner.end - OPEN_AFTER_DAYS * DAY_MS
    stale = [a for a in ev.alerts if is_open(a) and a["_time"] < cutoff]
    if stale:
        ev.find(
            "REVIEW",
            "triage",
            f"{len(stale):,} alerts older than {OPEN_AFTER_DAYS} days are not resolved (oldest "
            f"{when(min(a['_time'] for a in stale))} UTC).",
        )


def is_open(alert: dict) -> bool:
    return not str(alert.get("resolution_status") or "").upper().startswith("RESOLVED")


def read_playbooks(ev: Evidence, runner: Runner) -> None:
    ids = [str(a["alert_id"]) for a in ev.alerts[:PLAYBOOK_ALERTS] if a.get("alert_id")]
    if not ids:
        return
    shot = runner.run(
        "playbooks that ran on those alerts",
        "dataset = playbook_runs | filter entity_id in (" + ", ".join(f'"{i}"' for i in ids) + ") "
        "| comp count() as runs by entity_id, playbook_name, playbook_status, is_sub_playbook",
        ev.alert_days,
        limit=20000,
    )
    if not shot.ok:
        return
    seen: set[str] = set()
    tally: dict[tuple[str, str, str], set[str]] = collections.defaultdict(set)
    for row in shot.rows:
        seen.add(str(row.get("entity_id")))
        kind = "sub-playbook" if str(row.get("is_sub_playbook")).lower() == "true" else "playbook"
        tally[
            (fix_text(row.get("playbook_name")), kind, str(row.get("playbook_status") or ""))
        ].add(str(row.get("entity_id")))
    ev.playbooks = sorted(
        ((n, k, s, len(v)) for (n, k, s), v in tally.items()),
        key=lambda r: (r[1] != "playbook", -r[3], r[0]),
    )
    ev.playbook_sampled, ev.playbook_none = len(ids), len(set(ids) - seen)
    if ev.playbook_none:
        ev.find(
            "REVIEW",
            "triage",
            f"{ev.playbook_none:,} of the {len(ids):,} most recent alerts have no playbook run on "
            "record.",
        )
    failed = sum(n for _, _, status, n in ev.playbooks if status.lower() in ("failed", "error"))
    if failed:
        ev.find(
            "REVIEW",
            "triage",
            "A playbook ended in failure on some of the rule's alerts; see section 4.",
        )


def read_history(ev: Evidence, client: CortexClient, names: bool) -> None:
    rule_id = int((ev.rule or {}).get("rule_id") or 0)
    try:
        rows, coverage = read_audit(client)
    except (CortexApiError, requests.RequestException) as exc:
        reason = getattr(exc, "status", None) or type(exc).__name__
        ev.history_note = f"The management audit log could not be read ({reason})."
        return
    events = sorted(
        (e for r, e in filter(None, map(audit_event, rows)) if r == rule_id),
        key=lambda e: e["millis"],
    )
    aliases: dict[str, str] = {}
    for event in events:
        who = event["by"]
        if not names and not who.startswith("Public API"):
            who = aliases.setdefault(who, f"console user {chr(ord('A') + len(aliases) % 26)}")
        event["who"] = who
    ev.history = events
    skipped = f" Not read: {', '.join(coverage['skipped'])}." if coverage["skipped"] else ""
    ev.history_note = f"The audit log reaches back to {coverage['oldest']}.{skipped}"


def static_findings(ev: Evidence, stages: list[str]) -> None:
    rule = ev.rule
    if rule is None:
        ev.find(
            "INFO",
            "detection",
            "The query is a draft that is not on the tenant: alert content, alerts raised and "
            "change history do not apply yet.",
        )
        return
    if not rule.get("is_enabled"):
        ev.find("INFO", "detection", "The rule is disabled on this tenant.")
    if rule.get("is_enabled") and re.search(
        r"\b(TEST|DRAFT)\b", rule.get("alert_name") or "", re.I
    ):
        ev.find(
            "REVIEW",
            "triage",
            f"The rule is enabled and its alert name still reads as a test: "
            f"“{rule.get('alert_name')}”.",
        )
    if rule.get("execution_mode") == "SCHEDULED" and aggregates(stages):
        ev.find(
            "INFO",
            "detection",
            f"The query aggregates and the rule runs on a schedule over a "
            f"{rule.get('search_window') or 'set'} "
            "search window. The retro-run puts the whole window through at once, so its row count "
            "is "
            "indicative; the alerts actually raised (section 4) are the firmer number.",
        )


def collect(
    ev: Evidence,
    runner: Runner,
    client: CortexClient | None,
    *,
    expect: str | None,
    max_per_day: float,
    run_funnel: bool = True,
    names: bool = False,
) -> Evidence:
    stages = stages_of(ev.query)
    static_findings(ev, stages)
    if ev.rule is not None and client is not None and not runner.plan:
        read_history(ev, client, names)
    first = retro_runs(ev, runner, expect, max_per_day)
    usable = bool(first and not first.error)
    if run_funnel and usable:
        funnel(ev, runner, stages, ev.days[0])
    if ev.rule is not None:
        rows, source = (first.rows if first else []), RETRO
        if usable and not rows and alert_columns(ev):
            rows, source = (
                lifted_sample(ev, runner, stages, ev.days[0]),
                "the rows entering the last filter",
            )
        check_columns(ev, rows, source)
        read_alerts(ev, runner)
        read_playbooks(ev, runner)
    quiet = usable and all(v == 0 for v in ev.hits.values() if v is not None)
    if quiet and ev.verdict == "PASS" and ev.clauses:
        ev.find(
            "INFO",
            "detection",
            "The query returned nothing, and every condition matches data on its own: the "
            "conditions are live and their combination did not occur in the window.",
        )
    skipped = sum(1 for s in runner.shots if s.skipped)
    if skipped:
        ev.find(
            "REVIEW",
            "detection",
            f"{skipped} queries were not run: the cap of {runner.max_queries} was reached. Raise "
            "--max-queries for the full test.",
        )
    return ev


# --------------------------------------------------------------------------- the report


def settings_rows(rule: dict) -> list[list[str]]:
    schedule = rule.get("execution_mode") or ""
    if rule.get("crontab") or rule.get("simple_schedule"):
        schedule += f", `{rule.get('crontab') or rule.get('simple_schedule')}`"
        schedule += f" ({rule.get('timezone')})" if rule.get("timezone") else ""
        schedule += (
            f", search window {rule.get('search_window')}" if rule.get("search_window") else ""
        )
    suppression = "off"
    if rule.get("suppression_enabled"):
        suppression = f"on, {rule.get('suppression_duration')}, by " + ", ".join(
            f"`{f}`" for f in rule.get("suppression_fields") or []
        )
    mitre = "; ".join(
        f"{tactic}: {', '.join(techniques) or 'no technique'}"
        for tactic, techniques in (rule.get("mitre_defs") or {}).items()
    )
    mapped = ", ".join(
        f"`{k}` ← `{v}`" if v else f"`{k}` ← (empty)"
        for k, v in (rule.get("alert_fields") or {}).items()
    )
    return [
        ["Rule id", str(rule.get("rule_id"))],
        ["Name", rule.get("name") or ""],
        ["Alert name", rule.get("alert_name") or ""],
        ["Enabled", "yes" if rule.get("is_enabled") else "no"],
        [
            "Severity",
            str(rule.get("severity") or rule.get("user_defined_severity") or "")
            .replace("SEV_0", "")
            .lstrip("0123456789_")
            .title(),
        ],
        ["Execution", schedule],
        ["Suppression", suppression],
        [
            "Alert category / domain",
            f"{rule.get('alert_category') or rule.get('user_defined_category') or ''} / "
            f"{rule.get('alert_domain') or ''}",
        ],
        ["MITRE", mitre or "none"],
        [
            "Alert description",
            f"`{rule.get('alert_description')}`" if rule.get("alert_description") else "none",
        ],
        ["Alert field mappings", mapped or "none"],
        ["Investigation query", "set" if rule.get("investigation_query_link") else "none"],
        ["Description", rule.get("description") or ""],
    ]


def summary_rows(ev: Evidence) -> list[list[str]]:
    rule = ev.rule or {}
    rows = []
    if ev.rule is not None:
        rows.append(
            [
                "State",
                ("Enabled" if rule.get("is_enabled") else "Disabled")
                + f", {str(rule.get('execution_mode') or '').replace('_', '-').lower()}",
            ]
        )
    label = (
        "Rows on the candidate query" if ev.baseline is not None else "Rows on the current query"
    )
    rows.append([label, " / ".join(f"{number(ev.hits.get(d))} in {d} d" for d in ev.days)])
    if ev.baseline is not None:
        rows.append(
            [
                "Rows on the deployed query",
                " / ".join(f"{number(ev.baseline_hits.get(d))} in {d} d" for d in ev.days),
            ]
        )
    if ev.rule is not None and ev.alerts_matched is not None:
        later = sum(1 for a in ev.alerts if a["_time"] >= ev.last_edit)
        since = f", {later:,} since the rule's last edit" if ev.last_edit and ev.alerts else ""
        rows.append([f"Alerts raised in {ev.alert_days} d", f"{ev.alerts_matched:,}{since}"])
        rows.append(["Alerts not resolved", f"{sum(1 for a in ev.alerts if is_open(a)):,}"])
        cases = {a.get("incident_id") for a in ev.alerts if a.get("incident_id")}
        rows.append(["Cases", f"{len(cases):,}"])
    counts = collections.Counter(f.level for f in ev.findings)
    rows.append(
        [
            "Findings",
            ", ".join(f"{counts[level]} {level}" for level in LEVELS if counts[level]) or "none",
        ]
    )
    rows.append(["Verdict", f"**{ev.verdict}**"])
    return rows


def findings_text(ev: Evidence, reader: str) -> str:
    chosen = sorted(
        (f for f in ev.findings if f.reader == reader), key=lambda f: LEVELS.index(f.level)
    )
    if not chosen:
        return "_None._\n"
    return "\n".join(f"{i}. **{f.level}.** {f.text}" for i, f in enumerate(chosen, 1)) + "\n"


def render(ev: Evidence, runner: Runner, command: str) -> str:
    rule = ev.rule or {}
    title = (
        f"rule {rule.get('rule_id')} · {ev.name}"
        if ev.rule is not None
        else f"draft rule · {ev.name}"
    )
    windows = " and ".join(
        f"{d} days ({when(runner.end - d * DAY_MS, False)} → {when(runner.end, False)})"
        for d in ev.days
    )
    out = [
        f"# Regression test of correlation {title}\n",
        f"**Tenant:** {ev.tenant} · **Data windows:** {windows} · **Prepared:** "
        f"{when(runner.end)} UTC  ",
        "**Audience:** whoever requested the rule, and the team that triages its alerts. Section "
        "1 is the "
        "verdict; sections 2 to 4 are the evidence.  ",
        f"**Method:** read-only. The rule was read through the public API, its query was re-run "
        "over the "
        f"windows above, each filter condition was tested alone on the same data, and the alerts "
        "the rule "
        f"raised were read from the `alerts` dataset. Nothing on the tenant was changed. "
        f"{runner.issued} queries, {runner.spent:.1f} XQL quota units.\n",
        "---\n",
        "## 1. Summary\n",
        table(["", ""], summary_rows(ev)),
        "\n**PASS** means no test failed and nothing needs a decision. **REVIEW** means the rule "
        "runs but "
        "something is unproven or would reach triage incomplete. **FAIL** means the rule cannot "
        "do what it is "
        "for as it stands.\n",
        "### For the requester and the rule's owner\n",
        findings_text(ev, "detection"),
        "\n### For triage and incident response\n",
        findings_text(ev, "triage"),
        "\n---\n",
    ]

    out.append("## 2. The rule under test\n")
    if ev.rule is not None:
        out.append(table(["Setting", "Value"], settings_rows(rule)))
    label = "Candidate query (under test)" if ev.baseline is not None else "Query"
    out.append(f"\n### {label}\n\n```\n{ev.query.strip()}\n```\n")
    if ev.baseline is not None:
        diff = difflib.unified_diff(
            ev.baseline.strip().splitlines(),
            ev.query.strip().splitlines(),
            "deployed",
            "candidate",
            lineterm="",
            n=2,
        )
        out.append(
            "### Change against the deployed query\n\n```diff\n"
            + ("\n".join(diff) or "(no difference)")
            + "\n```\n"
        )
    if ev.rule is not None:
        out.append("### Change history (management audit log, UTC)\n")
        out.append(
            table(
                ["When", "Change", "By"],
                [[when(e["millis"]), e["action"], e["who"]] for e in ev.history[-30:]],
            )
        )
        more = (
            f" The last 30 of {len(ev.history)} changes are shown." if len(ev.history) > 30 else ""
        )
        out.append(f"\n{ev.history_note}{more}\n")

    out.append("---\n\n## 3. Regression tests\n")
    out.append(
        table(
            ["#", "Test", "Window", "Expected", "Observed", "Result"],
            [
                [f"T{t.number}", t.what, t.window, t.expected, t.observed, t.result]
                for t in ev.tests
            ],
        )
    )
    if ev.funnel:
        out.append(f"\n### Where the rows go ({ev.days[0]} days)\n")
        out.append(
            table(
                ["Step", "Stage", "Rows after it"],
                [[step, code(stage), number(n)] for step, stage, n in ev.funnel],
            )
        )
    if ev.clauses:
        out.append(f"\n### Each condition on its own ({ev.days[0]} days)\n")
        out.append(
            "Every condition of a filter is run alone on the rows that reach that filter. A "
            "condition that matches nothing is why a rule is silent; one that keeps everything "
            "excludes nothing.\n"
        )
        out.append(
            table(
                ["Condition", "Rows reaching it", "Rows it keeps", "Reading"],
                [[code(c), number(a), number(b), note] for c, a, b, note in ev.clauses],
            )
        )
    if ev.columns:
        out.append("\n### What the alert takes from the query\n")
        out.append(
            table(
                ["Used for", "Column", "Reaches the end of the query", "Filled, in sampled rows"],
                [list(c) for c in ev.columns],
            )
        )

    if ev.rule is not None:
        out.append(f"\n---\n\n## 4. Alerts the rule raised ({ev.alert_days} days)\n")
        if ev.alerts_matched is None:
            out.append("_Not read._\n")
        elif not ev.alerts:
            out.append("The rule raised no alert in the window.\n")
        else:
            if ev.alerts_matched > len(ev.alerts):
                out.append(
                    f"{ev.alerts_matched:,} alerts matched; the {len(ev.alerts):,} most recent "
                    "were read and are what the tables below count.\n"
                )
            status = collections.Counter(str(a.get("resolution_status") or "") for a in ev.alerts)
            out.append(
                table(["Status", "Alerts"], [[s, f"{n:,}"] for s, n in status.most_common()])
            )
            names = collections.Counter(fix_text(a.get("alert_name")) for a in ev.alerts)
            out.append(
                "\n"
                + table(
                    ["Alert name at the time", "Alerts", "First", "Last"],
                    [
                        [
                            name,
                            f"{n:,}",
                            when(
                                min(
                                    a["_time"]
                                    for a in ev.alerts
                                    if fix_text(a.get("alert_name")) == name
                                )
                            ),
                            when(
                                max(
                                    a["_time"]
                                    for a in ev.alerts
                                    if fix_text(a.get("alert_name")) == name
                                )
                            ),
                        ]
                        for name, n in names.most_common()
                    ],
                )
            )
            days = collections.Counter(when(a["_time"], False) for a in ev.alerts)
            out.append(f"\nAlerts fell on {len(days)} days. The busiest:\n")
            out.append(
                table(["Day (UTC)", "Alerts"], [[d, f"{n:,}"] for d, n in days.most_common(10)])
            )
            out.append("\n### Playbooks that ran\n")
            if ev.playbook_sampled:
                out.append(
                    f"On the {ev.playbook_sampled:,} most recent alerts; {ev.playbook_none:,} of "
                    "them have no run on record.\n"
                )
            out.append(
                table(
                    ["Playbook", "Kind", "Ended", "Alerts"],
                    [[n, k, s, f"{c:,}"] for n, k, s, c in ev.playbooks],
                )
            )
            out.append("\n### Most recent alerts\n")
            out.append(
                table(
                    ["Alert id", "Time (UTC)", "Case", "Description", "Status"],
                    [
                        [
                            a.get("alert_id"),
                            when(a["_time"]),
                            a.get("incident_id") or "",
                            fix_text(a.get("description"))[:140],
                            a.get("resolution_status") or "",
                        ]
                        for a in ev.alerts[:10]
                    ],
                )
            )

    out.append("\n---\n\n## Appendix. Reproducing the tests\n")
    out.append(f"From `cortex-xsiam-toolkit`, read-only:\n\n```sh\n{command}\n```\n")
    out.append("Every query issued, in order. Each can be re-run with `scripts/run_xql.py`.\n")
    for i, shot in enumerate(runner.shots, 1):
        result = (
            "not run (query cap)"
            if shot.skipped
            else f"error: {shot.error[:200]}"
            if shot.error
            else f"{shot.matched:,}"
        )
        out.append(
            f"**Q{i}. {shot.label}** · {shot.days} d · result {cell(result)} · cost "
            f"{shot.cost:.2f}\n\n```\n{shot.query.strip()}\n```\n"
        )
    return "\n".join(out)


# --------------------------------------------------------------------------- command line


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        prog="regression_report",
        description="Regression-test one correlation rule on the tenant's data; write a report.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    ap.add_argument("--rule", type=int, metavar="ID", help="rule id on the tenant")
    ap.add_argument(
        "--candidate",
        type=Path,
        metavar="FILE",
        help="an XQL file to test instead of the deployed query: "
        "a proposed change with --rule, a draft without",
    )
    ap.add_argument("--name", help="what to call a draft (default: the candidate's file name)")
    ap.add_argument("--profile", default=None, help="credentials profile (default: default, PROD)")
    ap.add_argument(
        "--days",
        type=int,
        nargs="+",
        default=[30],
        metavar="N",
        help="retro-run windows in days; the first also drives the funnel (default: 30)",
    )
    ap.add_argument(
        "--alert-days",
        type=int,
        default=90,
        metavar="N",
        help="how far back to read the rule's alerts (default: 90)",
    )
    ap.add_argument(
        "--expect",
        choices=("fires", "quiet"),
        help="what the requester expects of the retro-run; not met is a FAIL",
    )
    ap.add_argument(
        "--max-per-day",
        type=float,
        default=25,
        metavar="N",
        help="rows a day above which the volume is flagged (default: 25)",
    )
    ap.add_argument(
        "--max-queries", type=int, default=40, metavar="N", help="XQL queries at most (default: 40)"
    )
    ap.add_argument(
        "--no-funnel",
        action="store_true",
        help="skip the per-stage and per-condition tests (the bulk of the quota)",
    )
    ap.add_argument(
        "--names",
        action="store_true",
        help="name who changed the rule, instead of “console user A”",
    )
    ap.add_argument(
        "--plan",
        action="store_true",
        help="print the queries a run starts with and stop; nothing is run",
    )
    ap.add_argument(
        "--out",
        type=Path,
        metavar="PATH",
        help=f"report file (default: {OUTPUT_DIR}/regression/<date>_rule-<id>-regression.md); "
        "refused inside the repo",
    )
    ap.add_argument("--timeout", type=int, default=90, help="seconds per tenant request")
    return ap


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.rule is None and args.candidate is None:
        raise SystemExit("give --rule, --candidate, or both")
    if any(d < 1 for d in [*args.days, args.alert_days]):
        raise SystemExit("--days and --alert-days are whole days, 1 or more")
    candidate = args.candidate.expanduser().read_text(encoding="utf-8") if args.candidate else None
    if candidate is not None and not stages_of(candidate):
        raise SystemExit(f"{args.candidate}: no query in the file")

    profile = load_profile(args.profile)
    client = CortexClient(profile, timeout=args.timeout)
    rule = None
    if args.rule is not None:
        try:
            rule = find_rule(fetch_rules(client, args.rule), args.rule)
        except Refused as exc:
            raise SystemExit(str(exc)) from exc
    deployed = (rule or {}).get("xql_query") or ""
    name = (rule or {}).get("name") or args.name or args.candidate.stem
    slug = f"rule-{args.rule}" if rule else re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")
    default = (
        OUTPUT_DIR / "regression" / f"{datetime.now().strftime('%Y-%m-%d')}_{slug}-regression.md"
    )
    path = outside_repo(args.out or default, "--out")

    ev = Evidence(
        name=name,
        rule=rule,
        query=candidate if candidate is not None else deployed,
        baseline=deployed if candidate is not None and rule is not None else None,
        days=list(dict.fromkeys(args.days)),
        alert_days=args.alert_days,
        tenant=f"{profile.name} ({profile.public_api_url.split('//')[-1]})",
    )
    runner = Runner(client, args.max_queries, plan=args.plan)
    print(f"{ev.tenant}: {'rule ' + str(args.rule) if rule else 'draft'} · {name}", file=sys.stderr)
    collect(
        ev,
        runner,
        client,
        expect=args.expect,
        max_per_day=args.max_per_day,
        run_funnel=not args.no_funnel,
        names=args.names,
    )

    if args.plan:
        for i, shot in enumerate(runner.shots, 1):
            print(f"Q{i}. {shot.label} · {shot.days} d\n{shot.query.strip()}\n")
        print(
            f"{len(runner.shots)} queries to start with; a condition that matches nothing adds "
            "one more."
        )
        return 0

    command = "python scripts/regression_report.py " + " ".join(
        argv if argv is not None else sys.argv[1:]
    )
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(render(ev, runner, command), encoding="utf-8")
    path.chmod(0o600)

    print(f"\nverdict: {ev.verdict}")
    for finding in sorted(ev.findings, key=lambda f: LEVELS.index(f.level)):
        print(f"  {finding.level:<6} {finding.text}")
    print(
        f"\n{runner.issued} queries, {runner.spent:.1f} quota units\nwrote {path} (0600, outside "
        "the repo)"
    )
    return 1 if ev.verdict == "FAIL" else 0


if __name__ == "__main__":
    raise SystemExit(main())
