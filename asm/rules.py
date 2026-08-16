"""The tenant's attack surface rules: what ASM is configured to look for.

    from asm.rules import fetch_rules, summarise_rules
    rules = fetch_rules(client)
    print(summarise_rules(rules))

One endpoint, ``/public_api/v1/get_attack_surface_rules/``, paged with
``search_from``/``search_to``.

On the mandatory sort
---------------------
The endpoint has **no stable default ordering**. Paging it without an explicit
sort returns overlapping windows: measured against a live tenant, page 1 and
page 2 of a 1,281-rule catalogue shared 60 of their 100 rows. The pull still
ends at ``total_count`` records and still looks complete, but it holds
duplicates in place of rules it never fetched — 1,281 records covering 681
distinct rules.

That is the worst shape a bug can take here, because every count computed from
it is wrong and nothing about the output says so. :data:`SORT` is therefore not
optional and not a parameter; :func:`fetch_rules` additionally asserts that it
got as many distinct rule ids as it got records, so a future change in the
endpoint's paging behaviour fails loudly instead of quietly under-reporting.
"""

from __future__ import annotations

from collections import Counter
from typing import Any

from xsoar_dev.client import CortexClient

RULES_ENDPOINT = "/public_api/v1/get_attack_surface_rules/"

# Any total ordering will do; the id is the only field guaranteed present and
# distinct on every rule, which is what makes the paging windows disjoint.
SORT = {"field": "attack_surface_rule_id", "keyword": "asc"}

PAGE_SIZE = 100

# The rule identity used everywhere, including the join to an alert's rule_id.
RULE_ID = "attack_surface_rule_id"

# Fields worth a CSV column, in the order a reader wants them. `description`
# and `remediation_guidance` are paragraphs and are deliberately last.
CSV_COLUMNS = [
    RULE_ID,
    "attack_surface_rule_name",
    "enabled_status",
    "priority",
    "category",
    "asm_alert_categories",
    "modified_by",
    "created",
    "modified",
    "knowledge_base_link",
    "description",
    "remediation_guidance",
]


class RulePagingError(RuntimeError):
    """The endpoint returned overlapping or short pages — the pull is not trustworthy."""


def fetch_rules(
    client: CortexClient,
    *,
    page_size: int = PAGE_SIZE,
    progress: Any = None,
) -> list[dict]:
    """Fetch every attack surface rule, in one stably-ordered pass.

    Args:
        client: an authenticated :class:`CortexClient`.
        page_size: rules per request.
        progress: optional callable taking ``(fetched, total)`` for a progress line.

    Raises:
        RulePagingError: if the pages overlapped, i.e. fewer distinct rule ids
            came back than records. See the module docstring.
    """
    rules: list[dict] = []
    start = 0
    total = 0
    while True:
        reply = client.post(
            RULES_ENDPOINT,
            {"search_from": start, "search_to": start + page_size, "sort": SORT},
        )["reply"]
        batch = reply.get("attack_surface_rules") or []
        rules.extend(batch)
        total = int(reply.get("total_count") or 0)
        if progress:
            progress(len(rules), total)
        if not batch or len(rules) >= total:
            break
        start += page_size

    distinct = len({rule.get(RULE_ID) for rule in rules})
    if distinct != len(rules):
        raise RulePagingError(
            f"fetched {len(rules)} records covering only {distinct} distinct rules — "
            "the endpoint returned overlapping pages despite an explicit sort. "
            "Counts from this pull would be wrong; not returning it."
        )
    return rules


def summarise_rules(rules: list[dict]) -> dict:
    """Counts worth putting in front of someone, from a fetched rule list."""
    return {
        "total": len(rules),
        "enabled_status": dict(Counter(r.get("enabled_status") for r in rules).most_common()),
        "priority": dict(Counter(r.get("priority") for r in rules).most_common()),
        "category": dict(Counter(r.get("category") for r in rules).most_common()),
        "customised": len([r for r in rules if r.get("modified_by")]),
        "high_disabled": sorted(
            r.get("attack_surface_rule_name", "")
            for r in rules
            if r.get("priority") == "High" and r.get("enabled_status") == "Off"
        ),
    }


def diff_rules(old: list[dict], new: list[dict]) -> dict:
    """What changed between two snapshots, keyed by rule id.

    Reports rules added, removed, and — the reason this exists — the ones whose
    ``enabled_status`` or ``priority`` moved. Palo Alto ships rule content
    updates continuously, so "did our posture change, and did we change it?" is
    a question only two snapshots can answer.
    """
    old_by_id = {r.get(RULE_ID): r for r in old}
    new_by_id = {r.get(RULE_ID): r for r in new}

    changed = []
    for rule_id in sorted(set(old_by_id) & set(new_by_id), key=lambda x: str(x)):
        before, after = old_by_id[rule_id], new_by_id[rule_id]
        deltas = {
            field: (before.get(field), after.get(field))
            for field in ("enabled_status", "priority", "category")
            if before.get(field) != after.get(field)
        }
        if deltas:
            changed.append(
                {
                    "rule_id": rule_id,
                    "name": after.get("attack_surface_rule_name"),
                    "changes": deltas,
                }
            )

    def _named(ids: set) -> list[dict]:
        source = {**old_by_id, **new_by_id}
        return sorted(
            (
                {
                    "rule_id": i,
                    "name": source[i].get("attack_surface_rule_name"),
                    "priority": source[i].get("priority"),
                    "enabled_status": source[i].get("enabled_status"),
                }
                for i in ids
            ),
            key=lambda r: str(r["name"]),
        )

    return {
        "added": _named(set(new_by_id) - set(old_by_id)),
        "removed": _named(set(old_by_id) - set(new_by_id)),
        "changed": changed,
    }
