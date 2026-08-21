"""What ASM has actually found: its alerts, over XQL.

    from asm.alerts import search_alerts
    result = search_alerts(client, days=365)

ASM findings arrive in the ordinary ``alerts`` dataset rather than a dataset of
their own. They are identified by ``alert_source`` and by an ``original_tags``
entry of ``DS:PANW/ASM``.

``alert_domain`` is *not* a reliable identifier: findings on this tenant carry
``DOMAIN_SECURITY``, not the ``DOMAIN_POSTURE`` an earlier version of this
docstring claimed. Filter on ``alert_source`` — that is what
:data:`ASM_SOURCE_FILTER` does.

On ``rule_id`` and the half of history that has none
----------------------------------------------------
``rule_id`` is the only field joining an alert to the rule that raised it, and
the tenant did not start populating it until **January 2026**. Measured over a
365-day window: every month up to 2025-12 carries none, 2026-01 carries both,
and 2026-02 onward carries it throughout. On this tenant that left 16,702 of
32,400 alerts — 51.5% — with no ``rule_id`` at all.

Those alerts are not a different class of finding; they are the same issue
types, and the issue type is still recoverable from ``alert_name``, which reads
``"<issue type> at <host>:<port>"``. :func:`join_rules` will therefore fall back
to matching on that name when asked, and :data:`ISSUE_TYPE_EXPR` is the XQL that
extracts it.

The fallback is a *name* match and cannot be as sound as an id match, so it
never guesses: names are normalised for the mechanical differences only (case,
punctuation, a trailing "Header", a parenthesised version suffix), any
normalised name that two rules share is treated as ambiguous and left
unmatched, and every joined row records which path matched it in ``matched_by``
so an unmatched row is visible rather than absent.

On ``ENUM.`` and the empty result set
-------------------------------------
``alert_source`` and ``severity`` are enum columns. They *render* as strings —
``comp count() by alert_source`` prints ``ASM`` — but they do not *compare* as
strings::

    filter alert_source = "ASM"        -> 0 rows        (silently)
    filter alert_source ~= "ASM"       -> 0 rows        (silently)
    filter alert_source contains "ASM" -> 0 rows        (silently)
    filter alert_source = ENUM.ASM     -> every ASM alert

All three wrong forms are accepted by the tenant, cost quota, and return an
empty result that reads exactly like "you have no ASM alerts". That is why the
filters here are built by :func:`asm_filter` and :func:`severity_filter` rather
than written out at each call site, and why the tests assert on the ``ENUM.``
form specifically.

Not to be confused with ``f5_asm_raw``
--------------------------------------
The tenant also carries ``f5_asm_raw`` and ``f5_asm_v2_raw`` — F5 Application
Security Manager, a web application firewall, unrelated to Cortex ASM. On this
tenant they hold ~700M events across ~390GB, so a name-matched query that
wanders into them is both wrong and expensive. Nothing here queries by name.
"""

from __future__ import annotations

import re
from collections import Counter

from xsoar_dev.client import CortexClient
from xsoar_dev.xql import QueryResult, run_query

DATASET = "alerts"

# The identity of an ASM alert. See the module docstring on ENUM.
ASM_SOURCE_FILTER = "alert_source = ENUM.ASM"

# Enum, like alert_source — a string comparison here returns nothing, quietly.
SEVERITIES = ("INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL")

# Populated on an ASM alert, in the order a reader wants them. The full record
# carries ~146 columns of which ~31 are populated; the rest are endpoint and
# process fields that an internet-scan finding has no value for.
LIST_FIELDS = [
    "_time",
    "alert_id",
    "severity",
    "rule_id",
    "alert_name",
    "category",
    "resolution_status",
    "incident_id",
]

DEFAULT_DAYS = 365

# The issue type, recovered from the alert name for the alerts that predate
# `rule_id`. An ASM alert name reads "<issue type> at <host>:<port>"; anything
# before the first " at " is the part that corresponds to a rule name. Alerts
# whose name does not carry that separator yield the whole name, which simply
# fails to match a rule and is reported as unmatched.
ISSUE_TYPE_FIELD = "issue_type"
ISSUE_TYPE_EXPR = 'arrayindex(split(alert_name, " at "), 0)'

# Mechanical differences between an alert's issue type and a rule's name, seen
# on a live tenant. These are renderings of the same thing, not distinct rules:
#
#   "Missing X-Frame-Options"          vs  "Missing X-Frame-Options Header"
#   "Insecure OpenSSH (10.0p2)"        vs  "Insecure OpenSSH"
#   "VPN Device (Palo Alto ... )"      vs  "VPN Device"
#
# Anything beyond these is a genuine difference in wording — "Certificate with
# Wildcard Domain" against the rule "Wildcard Certificate" — and is deliberately
# left unmatched rather than guessed at.
_PARENTHESISED = re.compile(r"\s*\([^)]*\)")
_NON_ALNUM = re.compile(r"[^a-z0-9]+")


def asm_filter(
    *,
    severity: str | None = None,
    rule_id: str | None = None,
    name_contains: str | None = None,
    unresolved_only: bool = False,
) -> str:
    """Build the filter chain selecting ASM alerts, narrowed as asked.

    ``severity`` and ``rule_id`` compare against enum/keyword columns and are
    emitted in the form the tenant actually matches on; ``name_contains`` is a
    genuine substring search over the free-text alert name.
    """
    clauses = [ASM_SOURCE_FILTER]
    if severity:
        clauses.append(severity_filter(severity))
    if rule_id:
        clauses.append(f'rule_id = "{_escape(rule_id)}"')
    if name_contains:
        clauses.append(f'alert_name contains "{_escape(name_contains)}"')
    if unresolved_only:
        # RESOLVED_* covers every closed state the platform sets, including the
        # auto-resolution ASM performs when a rescan no longer sees the exposure.
        clauses.append('resolution_status not contains "RESOLVED"')
    return " | ".join(f"filter {clause}" for clause in clauses)


def severity_filter(severity: str) -> str:
    """``severity`` as an enum comparison, validated against the known set."""
    value = severity.strip().upper()
    if value not in SEVERITIES:
        raise ValueError(f"unknown severity {severity!r}; expected one of {', '.join(SEVERITIES)}")
    return f"severity = ENUM.{value}"


def list_query(where: str, *, limit: int, fields: list[str] | None = None) -> str:
    """Alerts themselves, newest first."""
    selected = ", ".join(fields or LIST_FIELDS)
    return f"dataset = {DATASET} | {where} | fields {selected} | sort desc _time | limit {limit}"


def summary_query(where: str, by: list[str], *, limit: int = 500) -> str:
    """Counts grouped by one or more columns, largest first.

    ``issue_type`` is not a column on the dataset — it is derived from
    ``alert_name`` by :data:`ISSUE_TYPE_EXPR`. Grouping by it therefore has to
    compute it first, which this does rather than making every caller remember
    to, because the failure mode otherwise is a query the tenant rejects only
    after it has been submitted.
    """
    grouping = ", ".join(by)
    derive = f"| alter {ISSUE_TYPE_FIELD} = {ISSUE_TYPE_EXPR} " if ISSUE_TYPE_FIELD in by else ""
    return (
        f"dataset = {DATASET} | {where} {derive}"
        f"| comp count() as alerts by {grouping} | sort desc alerts | limit {limit}"
    )


def grouping_truncated(rows: list[dict], limit: int) -> bool:
    """True when a summary came back exactly as large as its own ``limit``.

    :attr:`QueryResult.truncated` cannot catch this. It compares the rows
    fetched against the rows the tenant *matched*, and a ``limit`` inside the
    query caps both — so the tenant reports 500 matched, 500 fetched, and the
    result reads as complete while the tail of the grouping is missing.

    The cost is real: grouping by ``issue_type`` multiplies the number of groups
    (certificate findings name their subject, so they barely group at all), and
    a summary silently missing its tail under-counts every total derived from
    it. Landing exactly on the limit is not proof of truncation, but it is
    never a safe number to report without saying so.
    """
    return bool(rows) and len(rows) >= limit


def trend_query(where: str, *, bucket: str = "%Y-%m") -> str:
    """Volume over time, bucketed by a strftime pattern (month by default).

    Answers "is the exposure count going down over the pilot", which is the one
    number a remediation programme is actually judged on.
    """
    return (
        f"dataset = {DATASET} | {where} "
        f'| alter bucket = format_timestamp("{bucket}", _time) '
        f"| comp count() as alerts by bucket | sort asc bucket"
    )


def search_alerts(
    client: CortexClient,
    *,
    days: int = DEFAULT_DAYS,
    query: str,
    limit: int = 1000,
    wait: int = 600,
) -> QueryResult:
    """Run one built query over a window of ``days``, and hand back its rows.

    The window is in days because that is the unit the question is asked in;
    :func:`xsoar_dev.xql.run_query` takes minutes and reports what the scan cost.
    """
    return run_query(client, query, minutes=days * 1440, limit=limit, wait=wait)


def summarise_alerts(rows: list[dict]) -> dict:
    """Local counts over fetched alert rows, for the text report."""
    return {
        "alerts": len(rows),
        "severity": dict(Counter(r.get("severity") for r in rows).most_common()),
        "resolution_status": dict(Counter(r.get("resolution_status") for r in rows).most_common()),
        "top_rules": Counter(r.get("rule_id") for r in rows).most_common(20),
    }


def normalise_name(name: str | None) -> str:
    """A rule name reduced to what an alert's issue type can be compared against.

    Case, punctuation, a parenthesised version suffix and a trailing "Header"
    are rendering differences rather than different rules, so they are removed
    from both sides. Nothing else is: this is deliberately not a fuzzy match,
    because a wrong join here is indistinguishable from a right one downstream.
    """
    if not name:
        return ""
    text = _PARENTHESISED.sub("", name.lower())
    text = _NON_ALNUM.sub(" ", text).strip()
    if text.endswith(" header"):
        text = text[: -len(" header")]
    return text


def index_rules_by_name(rules: list[dict]) -> dict[str, dict]:
    """Rules keyed by :func:`normalise_name`, with ambiguous keys dropped.

    Normalisation can map two genuinely different rules onto one key. Picking
    either would attribute alerts to a rule that may not have raised them, so a
    colliding key is removed outright and its alerts stay unmatched — visibly,
    via ``matched_by``, rather than silently attached to the wrong rule.
    """
    index: dict[str, dict] = {}
    ambiguous: set[str] = set()
    for rule in rules:
        key = normalise_name(rule.get("attack_surface_rule_name"))
        if not key:
            continue
        if key in index and index[key] is not rule:
            ambiguous.add(key)
        index[key] = rule
    for key in ambiguous:
        index.pop(key, None)
    return index


def join_rules(counts: list[dict], rules: list[dict], *, by_name: bool = False) -> list[dict]:
    """Annotate per-rule alert counts with that rule's configuration.

    An alert's ``rule_id`` is a rule's ``attack_surface_rule_id``. Joining the
    two turns "which rules fired" into "which rules fired, at what priority, and
    are they still switched on" — and surfaces the rules that fired historically
    and have since been disabled.

    ``rule_id`` is absent on every alert raised before January 2026, which on
    this tenant is half of a 365-day window. ``by_name=True`` falls back to
    matching those rows on their ``issue_type`` (see the module docstring), so
    the pre-2026 half stops being invisible.

    Every row gains ``matched_by``: ``"rule_id"`` for an id match, ``"name"``
    for the fallback, and ``None`` for a row nothing matched. A caller that
    reports the split can say how much of its answer rests on the weaker join;
    one that ignores it is no worse off than before.
    """
    by_id = {r.get("attack_surface_rule_id"): r for r in rules}
    by_norm_name = index_rules_by_name(rules) if by_name else {}

    joined = []
    for row in counts:
        rule = by_id.get(row.get("rule_id")) if row.get("rule_id") else None
        matched_by = "rule_id" if rule else None

        if rule is None and by_name:
            rule = by_norm_name.get(normalise_name(row.get(ISSUE_TYPE_FIELD)))
            matched_by = "name" if rule else None

        rule = rule or {}
        joined.append(
            {
                **row,
                "rule_name": rule.get("attack_surface_rule_name"),
                "priority": rule.get("priority"),
                "enabled_status": rule.get("enabled_status"),
                "matched_by": matched_by,
            }
        )
    return joined


def alert_count(row: dict) -> int:
    """The ``alerts`` count off one summary row, as a number.

    A result set large enough to be streamed arrives with every scalar rendered
    as a string, so the same query returns ``12`` inline and ``"12"`` streamed —
    and a caller that sums the column raises ``TypeError`` only once the result
    is big enough to stream. Coercing here is safe in a way coercing in the
    transport is not: this is a column ``comp count() as alerts`` created, so it
    is a number by construction rather than by guess.
    """
    value = row.get("alerts")
    if value is None or value == "":
        return 0
    try:
        return int(value)
    except (TypeError, ValueError):
        return 0


def match_coverage(rows: list[dict]) -> dict[str, int]:
    """Alerts accounted for by each join path, for reporting the join's reach."""
    counts = {"rule_id": 0, "name": 0, "unmatched": 0}
    for row in rows:
        counts[row.get("matched_by") or "unmatched"] += alert_count(row)
    return counts


def _escape(value: str) -> str:
    """Neutralise quotes and backslashes so a value cannot end the literal."""
    return value.replace("\\", "\\\\").replace('"', '\\"')
