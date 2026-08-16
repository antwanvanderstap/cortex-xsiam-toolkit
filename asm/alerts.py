"""What ASM has actually found: its alerts, over XQL.

    from asm.alerts import search_alerts
    result = search_alerts(client, days=365)

ASM findings arrive in the ordinary ``alerts`` dataset rather than a dataset of
their own. They are identified by ``alert_source``, and carry
``alert_domain = "DOMAIN_POSTURE"`` and an ``original_tags`` entry of
``DS:PANW/ASM``.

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
    """Counts grouped by one or more columns, largest first."""
    grouping = ", ".join(by)
    return (
        f"dataset = {DATASET} | {where} "
        f"| comp count() as alerts by {grouping} | sort desc alerts | limit {limit}"
    )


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


def join_rules(counts: list[dict], rules: list[dict]) -> list[dict]:
    """Annotate per-rule alert counts with that rule's configuration.

    An alert's ``rule_id`` is a rule's ``attack_surface_rule_id``. Joining the
    two turns "which rules fired" into "which rules fired, at what priority, and
    are they still switched on" — and surfaces the rules that fired historically
    and have since been disabled.
    """
    by_id = {r.get("attack_surface_rule_id"): r for r in rules}
    joined = []
    for row in counts:
        rule = by_id.get(row.get("rule_id")) or {}
        joined.append(
            {
                **row,
                "rule_name": rule.get("attack_surface_rule_name"),
                "priority": rule.get("priority"),
                "enabled_status": rule.get("enabled_status"),
            }
        )
    return joined


def _escape(value: str) -> str:
    """Neutralise quotes and backslashes so a value cannot end the literal."""
    return value.replace("\\", "\\\\").replace('"', '\\"')
