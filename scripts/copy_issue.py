"""Recreate an issue from one tenant on another, through the create-issue route.

    # what would be created on PROD from DEV issue 6056 — a dry run, the default
    python scripts/copy_issue.py --from xsiam_dev --to default --issue 6056

    # send it; a production-looking target asks for the issue id to be typed
    python scripts/copy_issue.py --from xsiam_dev --to default --issue 6056 --commit

    # several at once, renamed, with a field left behind
    python scripts/copy_issue.py --from xsiam_dev --to default --issue 6056 --issue 6057 \\
        --prefix "[replay] " --drop xdm.source.identity.username --commit

An issue is read from the source tenant with ``issue/search`` and created on
the target with ``POST /public_api/v1/issue``, the route the platform added
for exactly this; it makes a genuine issue that carries ``normalized_fields``
and ``custom_fields``, so neither of the older detours (alert ingestion, which
keeps ten fields, or an XSOAR incident, which makes a case) is needed. The two
tenants are two credential profiles, read and written from here, so no
integration instance has to know the other tenant and the source is never
mistaken for the target.

What crosses, and what does not
-------------------------------
* **Issue fields.** The create route takes a fixed set: name, description,
  observation_time, issue_domain, category and severity are required, and
  extended_description, impact, remediation, mitre_tactics and
  mitre_techniques may come along. Everything else on the source record is
  the platform's own (its id, its assignee, its status, its assets, its
  detection rule) and is left behind; the new issue gets its own.
* **Normalized fields** cross by name where the target's issue schema knows
  them; ``xdm.*`` names are the same on every tenant.
* **Custom fields** are the trap. The source record keys them by machine name
  (``parsebenign``) and the target's schema lists them by the name the console
  shows (``Parse Benign``), so each is translated through the target's field
  catalog. A field the target does not have is dropped and named; create it
  first (``create_alert_fields.py``, or ``sync_correlation.py
  --create-fields``) and run again. ``--custom-keys machine`` sends the
  machine names instead, for a tenant that turns out to want them.
* **Provenance.** The description gains a first line saying which tenant and
  issue it came from, and ``--prefix`` can mark the name; ``--no-provenance``
  keeps the description verbatim. ``--drop NAME`` leaves a field behind by any
  of its names, at any depth. ``--set KEY=VALUE`` overrides an issue field.

The guards
----------
* **Dry run by default.** The payload is printed and nothing is sent until
  ``--commit``.
* **Source and target must differ.** Two profiles for one tenant would
  duplicate a live issue into its own queue.
* **Confirmed on a production-looking target**, by typing the source issue
  id. A created issue is a real issue: the playbooks attached to its domain
  and category run on it, and analysts see it.
* **Recorded and verified.** What was sent and what came back go to
  ``~/xsiam/output``. The target is then searched for the new issue by the
  external id it returned, and the fields that landed are compared with the
  fields sent. 0 only when the issue is found and nothing sent went missing.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import time
from datetime import datetime
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from xsoar_dev.alert_fields import Catalog  # noqa: E402
from xsoar_dev.client import CortexApiError, CortexClient  # noqa: E402
from xsoar_dev.config import load_profile  # noqa: E402

SEARCH_URI = "/public_api/v1/issue/search"
SCHEMA_URI = "/public_api/v1/issue/schema/"
CREATE_URI = "/public_api/v1/issue"

OUTPUT_DIR = Path.home() / "xsiam" / "output"

# Profile names that read as a non-production tenant. Only used to decide
# whether a commit is confirmed by hand — never to permit anything.
TEST_PROFILE = re.compile(r"dev|test|stag|sandbox|lab|qa|uat", re.I)

# What the create route takes on the issue object. The rest of a search
# record is the platform's own and is left behind.
REQUIRED = ("name", "description", "observation_time", "issue_domain", "category", "severity")
OPTIONAL = ("extended_description", "impact", "remediation", "mitre_tactics", "mitre_techniques")
SEVERITIES = ("INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL")

# The search record says "domain"; the create route says "issue_domain".
RENAMES = {"domain": "issue_domain"}

# Normalized fields the platform keeps for itself on each issue. The target's
# schema lists them, and a copy would carry a timer that ran somewhere else.
PLATFORM_FIELDS = frozenset({"xdm.resolution_timer"})

# How long to wait for a 202 to become a searchable issue.
VERIFY_TRIES = 8
VERIFY_PAUSE = 5.0


class Refused(RuntimeError):  # noqa: N818
    """A guard stopped the run. The message is for the operator."""


# --------------------------------------------------------------------------
# reading


def reply_data(reply: Any) -> list[dict]:
    body = reply.get("reply", reply) if isinstance(reply, dict) else reply
    rows = body.get("DATA") if isinstance(body, dict) else None
    return [r for r in rows or [] if isinstance(r, dict)]


def fetch_issue(client: CortexClient, issue_id: str) -> dict:
    """One issue, with its normalized and custom fields."""
    body = {
        "request_data": {
            "filters": [{"field": "id", "operator": "in", "value": [int(issue_id)]}],
            "search_from": 0,
            "search_to": 1,
            "include_fields": ["normalized_fields", "custom_fields"],
        }
    }
    rows = reply_data(client.post(SEARCH_URI, body))
    if not rows:
        raise Refused(f"no issue {issue_id} on the source tenant")
    return rows[0]


def fetch_schema(client: CortexClient) -> set[str]:
    """The field names the target's issue schema declares."""
    names = {
        str(r.get("field_name"))
        for r in reply_data(client.post(SCHEMA_URI, {}))
        if r.get("field_name")
    }
    if not names:
        raise Refused(f"{SCHEMA_URI} on the target answered with no fields")
    return names


def find_by_external_id(client: CortexClient, external_id: str) -> dict | None:
    body = {
        "request_data": {
            "filters": [{"field": "external_id", "operator": "in", "value": [external_id]}],
            "search_from": 0,
            "search_to": 1,
            "include_fields": ["normalized_fields", "custom_fields"],
        }
    }
    rows = reply_data(client.post(SEARCH_URI, body))
    return rows[0] if rows else None


# --------------------------------------------------------------------------
# building


class Plan:
    """What will be sent, and what was left behind and why."""

    def __init__(self) -> None:
        self.issue: dict[str, Any] = {}
        self.normalized: dict[str, Any] = {}
        self.custom: dict[str, Any] = {}
        self.translated: dict[str, str] = {}
        self.dropped: list[tuple[str, str]] = []

    def payload(self) -> dict:
        issue = dict(self.issue)
        if self.normalized:
            issue["normalized_fields"] = dict(self.normalized)
        if self.custom:
            issue["custom_fields"] = dict(self.custom)
        return {"request_data": {"issue": issue}}


def empty(value: Any) -> bool:
    return value is None or (isinstance(value, (str, list, tuple, dict, set)) and not value)


def build_plan(
    record: dict,
    schema: set[str],
    catalog: Catalog,
    *,
    source_name: str,
    drop: set[str] = frozenset(),
    overrides: dict[str, Any] | None = None,
    prefix: str = "",
    provenance: bool = True,
    custom_keys: str = "console",
) -> Plan:
    """The create payload for ``record`` on a target with this schema and catalog."""
    plan = Plan()
    dropped_names = {d.lower() for d in drop}

    def gone(name: str) -> bool:
        return name.lower() in dropped_names

    flat = {RENAMES.get(k, k): v for k, v in record.items()}
    for key in REQUIRED + OPTIONAL:
        value = flat.get(key)
        if gone(key):
            plan.dropped.append((key, "dropped by --drop"))
            continue
        if empty(value):
            continue
        if f"xdm.issue.{key}" not in schema:
            plan.dropped.append((key, "not in the target's issue schema"))
            continue
        plan.issue[key] = value

    for key, value in (record.get("normalized_fields") or {}).items():
        if gone(key):
            plan.dropped.append((key, "dropped by --drop"))
        elif empty(value):
            continue
        elif key in PLATFORM_FIELDS:
            plan.dropped.append((key, "the platform's own"))
        elif key not in schema:
            plan.dropped.append((key, "not in the target's issue schema"))
        else:
            plan.normalized[key] = value

    for key, value in (record.get("custom_fields") or {}).items():
        field = catalog.fields.get(key) or catalog.named(key)
        label = field.name if field else ""
        if gone(key) or (label and gone(label)):
            plan.dropped.append((key, "dropped by --drop"))
        elif empty(value):
            continue
        elif field is None:
            plan.dropped.append((key, "no such alert field on the target; create it first"))
        elif label not in schema and key not in schema:
            plan.dropped.append((key, f"{label!r} is not in the target's issue schema"))
        elif custom_keys == "machine":
            plan.custom[key] = value
        else:
            plan.custom[label] = value
            if label != key:
                plan.translated[key] = label

    for key, value in (overrides or {}).items():
        plan.issue[key] = value

    if "observation_time" in plan.issue:
        try:
            plan.issue["observation_time"] = int(plan.issue["observation_time"])
        except (TypeError, ValueError) as exc:
            raise Refused(
                f"observation_time {plan.issue['observation_time']!r} is not epoch ms"
            ) from exc
    if "severity" in plan.issue:
        severity = str(plan.issue["severity"]).upper()
        if severity not in SEVERITIES:
            raise Refused(
                f"severity {plan.issue['severity']!r} is not one of {', '.join(SEVERITIES)}"
            )
        plan.issue["severity"] = severity
    if prefix:
        plan.issue["name"] = prefix + str(plan.issue.get("name", ""))
    if provenance:
        stamp = datetime.now().astimezone().strftime("%Y-%m-%d %H:%M %Z")
        line = f"Recreated from {source_name} issue {record.get('id')} on {stamp}."
        plan.issue["description"] = f"{line}\n\n{plan.issue.get('description', '')}".rstrip()

    missing = [k for k in REQUIRED if empty(plan.issue.get(k))]
    if missing:
        raise Refused(
            f"the new issue would lack {', '.join(missing)}; supply each with --set KEY=VALUE"
        )
    return plan


def parse_sets(pairs: list[str]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for pair in pairs:
        key, sep, value = pair.partition("=")
        if not sep or not key.strip():
            raise Refused(f"--set takes KEY=VALUE, got {pair!r}")
        try:
            out[key.strip()] = json.loads(value)
        except json.JSONDecodeError:
            out[key.strip()] = value
    return out


# --------------------------------------------------------------------------
# showing, sending, verifying


def show_plan(issue_id: str, plan: Plan) -> None:
    print(f"\nissue {issue_id}")
    for key, value in plan.issue.items():
        shown = json.dumps(value, default=str)
        print(f"  {key:22} {shown[:100]}{'…' if len(shown) > 100 else ''}")
    normalized = ", ".join(sorted(plan.normalized)) or "-"
    custom = ", ".join(sorted(plan.custom)) or "-"
    print(f"  normalized_fields      {len(plan.normalized)} field(s): {normalized}")
    print(f"  custom_fields          {len(plan.custom)} field(s): {custom}")
    for key, label in sorted(plan.translated.items()):
        print(f"    {key} is written as {label!r}, the name the target's schema uses")
    for key, why in plan.dropped:
        print(f"  - {key}: {why}")


def confirm_destination(target_name: str, base_url: str, issue_ids: list[str]) -> None:
    if TEST_PROFILE.search(target_name):
        return
    print(
        f"\n  Profile '{target_name}' does not look like a test tenant.\n"
        f"  This will create {len(issue_ids)} issue(s) on {base_url}\n"
        "  A created issue is a real issue: the playbooks attached to its domain and\n"
        "  category will run on it, and analysts will see it in the queue.\n"
    )
    token = issue_ids[0] if len(issue_ids) == 1 else str(len(issue_ids))
    what = (
        f"the source issue id ({token})"
        if len(issue_ids) == 1
        else f"the number of issues ({token})"
    )
    typed = input(f"  Type {what} to continue, anything else to stop: ")
    if typed.strip() != token:
        raise Refused("Not confirmed. Nothing was sent.")


def record_run(target_name: str, sent: list[dict], replies: list[Any]) -> Path:
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    os.chmod(OUTPUT_DIR, 0o700)
    stamp = datetime.now().strftime("%Y%m%dT%H%M%S")
    path = OUTPUT_DIR / f"issue_copy_{target_name}_{stamp}.json"
    path.write_text(json.dumps({"sent": sent, "replies": replies}, indent=2, default=str))
    os.chmod(path, 0o600)
    return path


def external_id_of(reply: Any) -> str:
    body = reply.get("reply", reply) if isinstance(reply, dict) else {}
    return str(body.get("external_id") or "") if isinstance(body, dict) else ""


def verify(client: CortexClient, external_id: str, plan: Plan) -> bool:
    """Find the new issue on the target and compare what landed with what was sent."""
    found = None
    for attempt in range(VERIFY_TRIES):
        found = find_by_external_id(client, external_id)
        if found:
            break
        if attempt < VERIFY_TRIES - 1:
            time.sleep(VERIFY_PAUSE)
    if not found:
        print(f"  ✗ no issue with external id {external_id} on the target yet")
        return False
    print(f"  ✓ issue {found.get('id')} on the target (external id {external_id})")
    ok = True
    landed_n = found.get("normalized_fields") or {}
    landed_c = found.get("custom_fields") or {}
    for key in plan.normalized:
        if key not in landed_n:
            print(f"    ✗ normalized field {key} was sent and did not land")
            ok = False
    for label in plan.custom:
        machine = next((k for k, v in plan.translated.items() if v == label), label)
        if label not in landed_c and machine not in landed_c:
            print(f"    ✗ custom field {label!r} was sent and did not land")
            ok = False
    if ok:
        n, c = len(plan.normalized), len(plan.custom)
        print(f"    every field sent landed ({n} normalized, {c} custom)")
    return ok


# --------------------------------------------------------------------------


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        description=__doc__.splitlines()[0],
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    ap.add_argument("--from", dest="source", required=True, help="profile the issue is read from")
    ap.add_argument("--to", dest="target", required=True, help="profile the issue is created on")
    ap.add_argument(
        "--issue", action="append", default=[], required=True, help="issue id; repeatable"
    )
    ap.add_argument("--prefix", default="", help="put in front of the new issue's name")
    ap.add_argument(
        "--set", action="append", default=[], metavar="KEY=VALUE", help="override an issue field"
    )
    ap.add_argument(
        "--drop", action="append", default=[], metavar="NAME", help="leave a field behind"
    )
    ap.add_argument(
        "--custom-keys",
        choices=("console", "machine"),
        default="console",
        help="how custom_fields are keyed on the way in (console: the schema's names)",
    )
    ap.add_argument("--no-provenance", action="store_true", help="keep the description verbatim")
    ap.add_argument("--commit", action="store_true", help="actually create the issue(s)")
    ap.add_argument("--timeout", type=int, default=60)
    return ap


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        source, target = load_profile(args.source), load_profile(args.target)
        if source.public_api_url.rstrip("/") == target.public_api_url.rstrip("/"):
            raise Refused(
                f"--from and --to are both {source.public_api_url}: a copy onto the tenant it "
                "came from would put a duplicate in its queue"
            )
        print(f"from : {source.name} ({source.public_api_url})")
        print(f"to   : {target.name} ({target.public_api_url})")
        src = CortexClient(source, timeout=args.timeout)
        dst = CortexClient(target, timeout=args.timeout)
        schema = fetch_schema(dst)
        catalog = Catalog.fetch(dst)
        overrides = parse_sets(args.set)

        plans: list[tuple[str, Plan]] = []
        for issue_id in args.issue:
            record = fetch_issue(src, issue_id)
            plan = build_plan(
                record,
                schema,
                catalog,
                source_name=source.name,
                drop=set(args.drop),
                overrides=overrides,
                prefix=args.prefix,
                provenance=not args.no_provenance,
                custom_keys=args.custom_keys,
            )
            show_plan(issue_id, plan)
            plans.append((issue_id, plan))

        if not args.commit:
            print("\ndry run — nothing was sent. The payload(s):\n")
            for _, plan in plans:
                print(json.dumps(plan.payload(), indent=2, default=str))
            print("\nRe-run with --commit to create.")
            return 0

        confirm_destination(target.name, target.public_api_url, [i for i, _ in plans])
        sent: list[dict] = []
        replies: list[Any] = []
        created: list[tuple[str, Plan, str]] = []
        try:
            for issue_id, plan in plans:
                body = plan.payload()
                try:
                    reply = dst.post(CREATE_URI, body)
                except CortexApiError as exc:
                    detail = (exc.body or "")[:600]
                    print(f"\n✗ HTTP {exc.status} creating a copy of {issue_id}: {detail}")
                    replies.append({"status": exc.status, "body": exc.body})
                    sent.append(body)
                    break
                sent.append(body)
                replies.append(reply)
                external_id = external_id_of(reply)
                answered = external_id or "(none)"
                print(f"\n→ sent a copy of {issue_id}; the target answered external id {answered}")
                created.append((issue_id, plan, external_id))
        finally:
            if sent:
                print(f"\n  record: {record_run(target.name, sent, replies)}")

        ok = len(created) == len(plans)
        for issue_id, plan, external_id in created:
            print(f"\nverifying the copy of {issue_id}:")
            if not external_id or not verify(dst, external_id, plan):
                ok = False
        return 0 if ok else 1
    except Refused as exc:
        print(f"✗ {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
