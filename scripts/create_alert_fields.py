"""Create the alert fields the convention requires and the tenant does not have.

    # what is missing, and the definition that would be sent for each — a dry run
    python scripts/create_alert_fields.py --convention config/correlation_convention.yaml

    # the same command, sending
    python scripts/create_alert_fields.py --convention config/correlation_convention.yaml --commit

    # one field that is in no convention
    python scripts/create_alert_fields.py --field "Vault Name" --description "..." --commit

The audit (``audit_correlation_mappings.py``) holds rules to a list of mandatory
alert fields, and warns when one of them is not a field on the tenant: every
rule is flagged for it and no mapping can fix that, because a mapping onto a
field that does not exist is accepted and the value goes nowhere. This is the
write path for that warning.

What is created
---------------
``mandatory:`` entries are resolved the way the audit resolves them — by
machine name, then by the name the console shows — and the ones that match
nothing are the ones created. The machine name is the display name with case
and punctuation removed (``Local Host`` -> ``localhost``), which is what the
console derives and what the audit is already looking for, so the next audit
finds the field without the convention changing.

An entry may carry two keys the audit ignores::

    - field: Vault Name
      type: shortText          # the default; any type one column can fill
      description: ...         # shown in the console's field list

The definition is the shape of the fields this tenant made in the console:
``shortText``, associated to every alert type, searchable, not required. Tied
to some alert types, a field is silently empty on the alerts of every other.

The guards
----------
A field definition is tenant-wide content, and its machine name cannot be
changed once it exists:

* **Dry run by default.** The definitions are printed and nothing is sent
  until ``--commit``.
* **Only ever new.** A name that is any alert field's machine name or display
  name is skipped — hidden and vendor-pack fields included. ``version: -1`` is
  sent, which the server reads as a create; nothing here can modify a field.
* **Near names are shown.** ``Targeted User`` beside an existing ``Target
  User`` is a reason to stop and use that one instead. They are printed with
  the dry run, not decided here.
* **Confirmed on a production-looking profile**, by the number of fields.
* **Verified after.** The catalog is re-read and each field checked by machine
  name, display name and type. A 200 means the tenant accepted the request.
* **A record.** What was sent and what came back are written to
  ``~/xsiam/output``, with the ids a removal in the console would need.

``403`` is the key's role lacking write on alert fields, and ``404``/``405`` or
a "waitress" body is the route not existing on this tenant. Both are reported
as that, and the run stops at the first so a role problem is not sent N times.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from datetime import datetime
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

import yaml  # noqa: E402

from xsoar_dev.alert_fields import (  # noqa: E402
    SAVE_ENDPOINT,
    Catalog,
    create,
    definition,
    is_native,
)
from xsoar_dev.client import CortexApiError, CortexClient  # noqa: E402
from xsoar_dev.config import load_profile  # noqa: E402

OUTPUT_DIR = Path.home() / "xsiam" / "output"

# Profile names that read as a non-production tenant. Only used to decide
# whether a commit is confirmed by hand — never to permit anything.
TEST_PROFILE = re.compile(r"dev|test|stag|sandbox|lab|qa|uat", re.I)

NO_SUCH_ROUTE = re.compile(r"waitress", re.I)


class Refused(RuntimeError):  # noqa: N818
    """A guard stopped the run. The message is for the operator."""


def wanted_fields(args: argparse.Namespace) -> list[dict[str, str]]:
    """``{field, type, description}`` for everything asked for, once each."""
    asked: list[dict[str, str]] = []
    if args.convention:
        data = yaml.safe_load(args.convention.read_text(encoding="utf-8")) or {}
        listed = data.get("mandatory") or [] if isinstance(data, dict) else []
        if not isinstance(listed, list):
            raise Refused(f"{args.convention}: expected 'mandatory:' to be a list of fields")
        for entry in listed:
            spec = {"field": entry} if isinstance(entry, str) else dict(entry)
            asked.append(
                {
                    "field": str(spec.get("field") or "").strip(),
                    "type": str(spec.get("type") or args.type),
                    "description": str(spec.get("description") or args.description),
                }
            )
    for label in args.field:
        asked.append({"field": label.strip(), "type": args.type, "description": args.description})
    seen: dict[str, dict[str, str]] = {}
    for spec in asked:
        if not spec["field"]:
            raise Refused("an entry without a field name")
        seen.setdefault(spec["field"].lower(), spec)
    return list(seen.values())


def missing(asked: list[dict[str, str]], catalog: Catalog) -> list[dict[str, Any]]:
    """The definitions to create: what was asked for and matches no field."""
    bodies = []
    for spec in asked:
        label = spec["field"]
        if is_native(label):
            print(f"  · {label}: a native column, not a field definition — nothing to create")
            continue
        hit = catalog.named(label)
        if hit:
            print(f"  ✓ {label}: exists as {hit.cli_name} ({hit.name or 'no display name'})")
            continue
        bodies.append(definition(label, type=spec["type"], description=spec["description"]))
    return bodies


def confirm_destination(profile_name: str, base_url: str, count: int) -> None:
    if TEST_PROFILE.search(profile_name):
        return
    print(
        f"\n  Profile '{profile_name}' does not look like a test tenant.\n"
        f"  This will create {count} alert field(s) on {base_url}\n"
        "  A field's machine name cannot be changed afterwards.\n"
    )
    typed = input(f"  Type the number of fields ({count}) to continue, anything else to stop: ")
    if typed.strip() != str(count):
        raise Refused("Not confirmed. Nothing was sent.")


def send(client: CortexClient, body: dict[str, Any]) -> Any:
    try:
        return create(client, body)
    except CortexApiError as exc:
        if exc.status == 403:
            raise Refused(
                f"403 from {SAVE_ENDPOINT}: this key's role may not write alert fields. "
                "That is a role change on the key, not something to retry."
            ) from exc
        if exc.status in (404, 405) or NO_SUCH_ROUTE.search(exc.body or ""):
            raise Refused(f"{exc.status}: no route {SAVE_ENDPOINT} on this tenant") from exc
        raise Refused(f"{exc.status} creating {body['cliName']}: {(exc.body or '')[:300]}") from exc


def record(profile_name: str, sent: list[dict], replies: list[Any]) -> Path:
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    os.chmod(OUTPUT_DIR, 0o700)
    stamp = datetime.now().strftime("%Y%m%dT%H%M%S")
    path = OUTPUT_DIR / f"alert_fields_created_{profile_name}_{stamp}.json"
    path.write_text(json.dumps({"sent": sent, "replies": replies}, indent=2, default=str))
    os.chmod(path, 0o600)
    return path


def verify(client: CortexClient, sent: list[dict[str, Any]]) -> bool:
    """Re-read the catalog: each field there, under the name and type sent."""
    fresh = Catalog.fetch(client)
    ok = True
    for body in sent:
        field = fresh.fields.get(body["cliName"])
        if field and field.name == body["name"] and field.type == body["type"]:
            print(f"  ✓ verified: {field.cli_name} ({field.name}, {field.type})")
            continue
        ok = False
        found = f"found {field.name!r}, {field.type}" if field else "it is not in the catalog"
        print(f"  ✗ the tenant accepted {body['cliName']} but {found}")
    return ok


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        description=__doc__.splitlines()[0],
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    ap.add_argument("--profile", default=None, help="credentials.yaml profile (default: default)")
    ap.add_argument("--convention", type=Path, help="create what its mandatory: list is missing")
    ap.add_argument(
        "--field",
        action="append",
        default=[],
        metavar="NAME",
        help="a field to create, by the name the console should show; repeatable",
    )
    ap.add_argument("--type", default="shortText", help="for fields that do not say (shortText)")
    ap.add_argument("--description", default="", help="for fields that do not say")
    ap.add_argument("--commit", action="store_true", help="actually send it")
    ap.add_argument("--timeout", type=int, default=60)
    return ap


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if not args.convention and not args.field:
        print("nothing asked for: pass --convention and/or --field", file=sys.stderr)
        return 2
    try:
        asked = wanted_fields(args)
        profile = load_profile(args.profile)
        print(f"tenant : {profile.public_api_url}")
        print(f"profile: {profile.name}\n")
        client = CortexClient(profile, timeout=args.timeout)
        catalog = Catalog.fetch(client)
        print(f"catalog: {len(catalog)} alert fields\n")

        bodies = missing(asked, catalog)
        if not bodies:
            print("\nnothing to create.")
            return 0
        print(f"\nto create ({len(bodies)}):")
        for body in bodies:
            print(f"\n  + {body['cliName']} ({body['name']}), {body['type']}")
            if body["description"]:
                print(f"    {body['description']}")
            near = catalog.close(body["cliName"], cutoff=0.8)
            if near:
                print(f"    ! similar fields already exist: {', '.join(near)} — use one instead?")
        if not args.commit:
            print("\ndry run — nothing was sent. The full definitions:\n")
            print(json.dumps(bodies, indent=2))
            print("\nRe-run with --commit to create them.")
            return 0

        confirm_destination(profile.name, profile.public_api_url, len(bodies))
        sent: list[dict] = []
        replies: list[Any] = []
        try:
            for body in bodies:
                replies.append(send(client, body))
                sent.append(body)
                print(f"  → sent {body['cliName']}")
        finally:
            if sent:
                print(f"\n  record: {record(profile.name, sent, replies)}")
        print()
        return 0 if verify(client, sent) else 1
    except Refused as exc:
        print(f"✗ {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
