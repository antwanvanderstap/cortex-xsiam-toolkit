"""Compare the correlation rules on two tenants — PROD and DEV — and write a page.

    python scripts/compare_correlation.py                       # PROD vs xsiam_dev
    python scripts/compare_correlation.py --html ~/xsiam/output/rule-compare.html
    python scripts/compare_correlation.py --a default --b xsiam_dev --enabled

Each rule is listed once, with its id on each tenant and whether its query and
its alert-field mappings differ between them. The page (``--html``, default
``~/xsiam/output/rule-compare.html``) looks like the review page: one card per
rule, filters, and the query diff and field-by-field mapping difference when a
card is opened. Read-only on both tenants; spends no XQL quota.

Which rule is which
-------------------
A rule is the same rule on both tenants by its **name**, as in
``sync_correlation.py``: ids are assigned per tenant. Where a name is held more
than once (PROD holds 38 enabled names twice), the copies that hold identical
content are paired first and the rest in id order, so a pair that differs is
reported as differing rather than silently mismatched.

What counts as a difference
---------------------------
* **Query** — compared after trimming. A query that differs only in spacing or
  line breaks is shown as *whitespace only*, not as a change, and opens to the
  same diff so you can see it.
* **Alert fields** — the ``alert_fields`` mapping, key by key. A key mapped to
  null or an empty string counts as not mapped: the review treats it that way,
  and so does the tenant.
* **Enabled** is shown on both sides and flagged when it differs, because a rule
  identical in content but switched off in one tenant is still a difference
  worth seeing. Nothing else (schedule, severity, ATT&CK tags) is compared.

Who changed it last
-------------------
Each side also shows the most recent change to the rule on that tenant — who,
when, and whether it was an edit, an enable, a disable or the rule's creation —
from the management audit log (``audits/management_logs``, no quota). The log
is read for ``RULES`` events of those four kinds, and a single-rule event names
the rule's id in its description (``Correlations rule edited - name: …, id:
1787``), which is how it is matched. Two gaps, both reported on the page:

* A kind with more than ``AUDIT_MAX`` events is not read. On PROD that is
  ``Create``, which holds every IOC created (15M rows); so a PROD rule's
  creation is never its "last change", and a rule untouched since it was
  created shows none.
* A bulk action (``Enabled 73 correlation rules``) names no rule and cannot be
  attributed. The tenant keeps about a year of log; older changes are gone.

``--no-audit`` skips all of it.

The page holds rule names, queries and the tenants' URLs — tenant data — so it
is refused inside the repository and written ``0600``.
"""

from __future__ import annotations

import argparse
import difflib
import json
import re
import sys
import time
from collections import defaultdict
from datetime import datetime
from itertools import zip_longest
from pathlib import Path

import requests

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from update_correlation import DEV_PROFILE, OUTPUT_DIR, fetch_rules  # noqa: E402

from xsoar_dev.client import CortexApiError, CortexClient  # noqa: E402
from xsoar_dev.config import load_profile  # noqa: E402

TEMPLATE = Path(__file__).resolve().parent / "templates" / "rule_compare.html"
TOKEN = "__COMPARE_DATA__"
DEFAULT_HTML = OUTPUT_DIR / "rule-compare.html"

AUDIT_ENDPOINT = "/public_api/v1/audits/management_logs"
AUDIT_PAGE = 100  # the audit API refuses a larger page
# The RULES sub-types that change one correlation rule, and what to call each.
AUDIT_ACTIONS = {
    "Change": "edited",
    "Enable": "enabled",
    "Disable": "disabled",
    "Create": "created",
}
# A sub-type holding more events than this is IOC traffic, not rule edits:
# PROD's Create holds 15M IOC creations, a day's paging for nothing.
AUDIT_MAX = 5000
# "Correlations rule edited - name: X, id: 1787, …" and
# "Correlation rule #21 (Proofpoint …) has been disabled". BIOC and IOC events
# share the RULES entity and never start this way.
RULE_REF = re.compile(r"^Correlations? rule\b.*?(?:\bid: |#)(\d+)", re.I)


def unique_rules(rules: list[dict]) -> list[dict]:
    """One object per rule_id — get returns some rules twice."""
    seen: dict = {}
    for rule in rules:
        seen.setdefault(rule.get("rule_id"), rule)
    return list(seen.values())


def name_of(rule: dict) -> str:
    return (rule.get("name") or "").strip()


def query_of(rule: dict) -> str:
    return (rule.get("xql_query") or "").strip()


def fields_of(rule: dict) -> dict[str, str]:
    """The rule's mappings; a key mapped to null or "" is not a mapping."""
    return {k: v for k, v in (rule.get("alert_fields") or {}).items() if v not in (None, "")}


def same_content(a: dict, b: dict) -> bool:
    return query_of(a) == query_of(b) and fields_of(a) == fields_of(b)


def _id(rule: dict) -> int:
    try:
        return int(rule.get("rule_id"))
    except (TypeError, ValueError):
        return 0


def pair_rules(a_rules: list[dict], b_rules: list[dict]) -> list[tuple[dict | None, dict | None]]:
    """``(a, b)`` per rule, by name; either side None where a tenant lacks it.

    Within a name held more than once, identical copies are paired first and
    the rest in id order.
    """
    by_name: dict[str, tuple[list, list]] = defaultdict(lambda: ([], []))
    for rule in unique_rules(a_rules):
        by_name[name_of(rule)][0].append(rule)
    for rule in unique_rules(b_rules):
        by_name[name_of(rule)][1].append(rule)

    pairs: list[tuple[dict | None, dict | None]] = []
    for name in sorted(by_name, key=str.casefold):
        a_left, b_left = (sorted(side, key=_id) for side in by_name[name])
        for rule in list(a_left):
            twin = next((t for t in b_left if same_content(rule, t)), None)
            if twin is not None:
                pairs.append((rule, twin))
                a_left.remove(rule)
                b_left.remove(twin)
        pairs.extend(zip_longest(a_left, b_left))
    return pairs


def query_change(a: dict, b: dict) -> str:
    """``"same"``, ``"whitespace"`` or ``"differs"``."""
    qa, qb = query_of(a), query_of(b)
    if qa == qb:
        return "same"
    return "whitespace" if qa.split() == qb.split() else "differs"


def query_diff(a: dict, b: dict, a_label: str, b_label: str) -> list[str]:
    return list(
        difflib.unified_diff(
            query_of(a).splitlines(),
            query_of(b).splitlines(),
            fromfile=a_label,
            tofile=b_label,
            n=2,
            lineterm="",
        )
    )


def field_changes(a: dict, b: dict) -> list[dict]:
    """Every alert field mapped differently, as ``{field, a, b, change}``."""
    fa, fb = fields_of(a), fields_of(b)
    out = []
    for field in sorted(set(fa) | set(fb), key=str.casefold):
        if fa.get(field) == fb.get(field):
            continue
        change = "only_a" if field not in fb else "only_b" if field not in fa else "changed"
        out.append({"field": field, "a": fa.get(field), "b": fb.get(field), "change": change})
    return out


def audit_event(row: dict) -> tuple[int, dict] | None:
    """``(rule_id, change)`` for an audit row about one correlation rule, else None."""
    match = RULE_REF.match(row.get("AUDIT_DESCRIPTION") or "")
    if not match:
        return None
    millis = int(row.get("AUDIT_INSERT_TIME") or 0)
    email = row.get("AUDIT_OWNER_EMAIL")
    return int(match.group(1)), {
        "by": row.get("AUDIT_OWNER_NAME") or "(unknown)",
        "email": email if email and email != "N/A" else "",
        "when": datetime.fromtimestamp(millis / 1000).strftime("%Y-%m-%d %H:%M"),
        "millis": millis,
        "action": AUDIT_ACTIONS.get(row.get("AUDIT_ENTITY_SUBTYPE"), "changed"),
    }


def latest_changes(events: list[dict]) -> dict[int, dict]:
    """The most recent change per rule id, from audit rows in any order."""
    latest: dict[int, dict] = {}
    for row in events:
        found = audit_event(row)
        if found and found[1]["millis"] > latest.get(found[0], {}).get("millis", -1):
            latest[found[0]] = found[1]
    return latest


def post_retrying(client: CortexClient, endpoint: str, request: dict, tries: int = 3) -> dict:
    """POST, trying again on a dropped connection or a timeout — the audit API
    drops the odd request under load, and one lost page would cost the whole
    tenant's attribution."""
    for attempt in range(1, tries + 1):
        try:
            return client.post(endpoint, request)
        except requests.RequestException:
            if attempt == tries:
                raise
            time.sleep(2 * attempt)
    raise AssertionError("unreachable")


def read_audit(client: CortexClient) -> tuple[list[dict], dict]:
    """Every RULES audit row of the kinds in AUDIT_ACTIONS, and what was read.

    Each kind is asked for separately, newest first, so its total says up front
    whether it is worth paging; a kind over AUDIT_MAX is skipped and named.
    """
    rows: list[dict] = []
    coverage: dict = {"skipped": [], "oldest": None}
    for sub_type in AUDIT_ACTIONS:
        filters = [
            {"field": "type", "operator": "in", "value": ["RULES"]},
            {"field": "sub_type", "operator": "in", "value": [sub_type]},
        ]
        start = 0
        while True:
            request = {
                "search_from": start,
                "search_to": start + AUDIT_PAGE,
                "filters": filters,
                "sort": {"field": "timestamp", "keyword": "desc"},
            }
            reply = post_retrying(client, AUDIT_ENDPOINT, request).get("reply", {})
            total = int(reply.get("total_count") or 0)
            if total > AUDIT_MAX:
                coverage["skipped"].append(f"{sub_type} ({total:,} events)")
                break
            page = reply.get("data") or []
            rows.extend(page)
            start += len(page)
            if len(page) < AUDIT_PAGE or start >= total:
                break
    times = [int(r["AUDIT_INSERT_TIME"]) for r in rows if r.get("AUDIT_INSERT_TIME")]
    if times:
        coverage["oldest"] = datetime.fromtimestamp(min(times) / 1000).strftime("%Y-%m-%d")
    return rows, coverage


def side(rule: dict | None, changes: dict[int, dict] | None = None) -> dict | None:
    if rule is None:
        return None
    out = {"id": rule.get("rule_id"), "enabled": bool(rule.get("is_enabled"))}
    last = (changes or {}).get(_id(rule))
    if last:
        out["last"] = {k: v for k, v in last.items() if k != "millis"}
    return out


def compare(
    a_rules: list[dict],
    b_rules: list[dict],
    a_label: str = "PROD",
    b_label: str = "DEV",
    a_changes: dict[int, dict] | None = None,
    b_changes: dict[int, dict] | None = None,
) -> list[dict]:
    """One row per rule: ids on each side, who changed it last, and what differs."""
    rows = []
    for a, b in pair_rules(a_rules, b_rules):
        row = {"name": name_of(a or b), "a": side(a, a_changes), "b": side(b, b_changes)}
        if a is None or b is None:
            row["status"] = "only_b" if a is None else "only_a"
            row.update(query=None, diff=[], fields=[], mapped=len(fields_of(a or b)))
        else:
            row["query"] = query_change(a, b)
            row["diff"] = query_diff(a, b, a_label, b_label) if row["query"] != "same" else []
            row["fields"] = field_changes(a, b)
            row["mapped"] = len(set(fields_of(a)) | set(fields_of(b)))
            row["enabled_differs"] = bool(a.get("is_enabled")) != bool(b.get("is_enabled"))
            differs = row["query"] == "differs" or row["fields"] or row["enabled_differs"]
            row["status"] = "differs" if differs else "same"
        rows.append(row)
    return rows


def tally(rows: list[dict]) -> dict[str, int]:
    both = [r for r in rows if r["a"] and r["b"]]
    return {
        "rules": len(rows),
        "on both": len(both),
        "identical": sum(r["status"] == "same" for r in both),
        "query differs": sum(r["query"] == "differs" for r in both),
        "alert fields differ": sum(bool(r["fields"]) for r in both),
        "conflicting mapping": sum(
            any(f["change"] == "changed" for f in r["fields"]) for r in both
        ),
        "enabled differs": sum(r.get("enabled_differs", False) for r in both),
        "only a": sum(r["status"] == "only_a" for r in rows),
        "only b": sum(r["status"] == "only_b" for r in rows),
    }


def safe_html_path(raw: Path) -> Path:
    """Resolve --html, refusing anywhere inside this repository."""
    out = raw.expanduser().resolve()
    repo = Path(__file__).resolve().parent.parent
    if out == repo or repo in out.parents:
        raise SystemExit(
            f"refusing to write tenant data inside the repository ({out}).\n"
            f"Rule names and queries are tenant data — write under {OUTPUT_DIR}"
        )
    out.parent.mkdir(parents=True, exist_ok=True)
    return out


def write_page(path: Path, data: dict, template: Path = TEMPLATE, token: str = TOKEN) -> None:
    """Fill the template's one token with ``data``; ``</`` cannot close the script."""
    page = template.read_text(encoding="utf-8")
    if page.count(token) != 1:
        raise SystemExit(f"{template}: expected {token} exactly once")
    payload = json.dumps(data, default=str, ensure_ascii=False)
    payload = payload.replace("</", "<\\/").replace("<!--", "<\\!--")
    payload = payload.replace("\u2028", "\\u2028").replace("\u2029", "\\u2029")
    path.write_text(page.replace(token, payload), encoding="utf-8")
    path.chmod(0o600)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        prog="compare_correlation",
        description="Compare correlation rules on two tenants by name: ids, query, alert fields.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    ap.add_argument("--a", default=None, help="first profile, shown as PROD (default: default)")
    ap.add_argument(
        "--b", default=DEV_PROFILE, help=f"second profile, shown as DEV (default: {DEV_PROFILE})"
    )
    ap.add_argument("--a-label", default="PROD", help="what to call the first tenant")
    ap.add_argument("--b-label", default="DEV", help="what to call the second tenant")
    ap.add_argument(
        "--enabled", action="store_true", help="only rules enabled on at least one tenant"
    )
    ap.add_argument(
        "--html",
        type=Path,
        default=DEFAULT_HTML,
        metavar="PATH",
        help=f"where to write the page (default: {DEFAULT_HTML}); refused inside the repo",
    )
    ap.add_argument(
        "--no-audit", action="store_true", help="skip who-changed-it-last (the audit log)"
    )
    ap.add_argument("--timeout", type=int, default=90, help="seconds per tenant request")
    args = ap.parse_args(argv)

    path = safe_html_path(args.html)
    a_profile, b_profile = load_profile(args.a), load_profile(args.b)
    if a_profile.public_api_url == b_profile.public_api_url:
        raise SystemExit(f"--a and --b are the same tenant ({a_profile.public_api_url})")
    print(f"{args.a_label:<5}: {a_profile.public_api_url}  ({a_profile.name})")
    print(f"{args.b_label:<5}: {b_profile.public_api_url}  ({b_profile.name})")
    a_client = CortexClient(a_profile, timeout=args.timeout)
    b_client = CortexClient(b_profile, timeout=args.timeout)
    a_rules, b_rules = fetch_rules(a_client), fetch_rules(b_client)
    print(f"read {len(unique_rules(a_rules))} rules and {len(unique_rules(b_rules))} rules")

    changes: list[dict | None] = [None, None]
    audit: dict = {}
    for i, (label, client) in enumerate(((args.a_label, a_client), (args.b_label, b_client))):
        if args.no_audit:
            break
        try:
            events, coverage = read_audit(client)
        except (CortexApiError, requests.RequestException) as exc:
            # Attribution is extra; a page without it beats no page.
            reason = getattr(exc, "status", None) or type(exc).__name__
            print(f"  {label}: audit log not read ({reason}); no who-changed-it-last")
            audit[label] = {"error": f"audit log not read ({reason})"}
            continue
        changes[i] = latest_changes(events)
        audit[label] = coverage
        skipped = f"; skipped {', '.join(coverage['skipped'])}" if coverage["skipped"] else ""
        print(
            f"  {label}: {len(events)} rule events since {coverage['oldest']}, "
            f"{len(changes[i])} rules named{skipped}"
        )
    print()

    rows = compare(a_rules, b_rules, args.a_label, args.b_label, *changes)
    if args.enabled:
        rows = [r for r in rows if any(s and s["enabled"] for s in (r["a"], r["b"]))]
    counts = tally(rows)
    named = {"only a": f"only on {args.a_label}", "only b": f"only on {args.b_label}"}
    for key, value in counts.items():
        print(f"  {value:5d}  {named.get(key, key)}")

    write_page(
        path,
        {
            "meta": {
                "generated": datetime.now().strftime("%Y-%m-%d %H:%M"),
                "a": {"label": args.a_label, "profile": a_profile.name},
                "b": {"label": args.b_label, "profile": b_profile.name},
                "enabled_only": args.enabled,
                "audit": audit,
            },
            "rules": rows,
        },
    )
    print(f"\nwrote {path} (0600, outside the repo)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
