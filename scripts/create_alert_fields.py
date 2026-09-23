"""Create the alert fields the convention requires and the tenant does not have.

    # what is missing, and the definition that would be sent for each — a dry run
    python scripts/create_alert_fields.py --convention config/correlation_convention.yaml

    # the same command, sending
    python scripts/create_alert_fields.py --convention config/correlation_convention.yaml --commit

    # one field that is in no convention
    python scripts/create_alert_fields.py --field "Vault Name" --description "..." --commit

    # change the name the console shows for a field; its machine name stays
    python scripts/create_alert_fields.py --rename "User name=User Name"
    python scripts/create_alert_fields.py --rename "User name=User Name" --commit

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

Renaming
--------
``--rename OLD=NEW`` changes the name the console shows for a field — the
one the review page and the field list carry — and nothing else. The field
is found by machine name or by its current display name; its definition is
read from the tenant whole, ``pretty_name`` (the name the console shows) and
``name`` are changed in it, and the whole definition goes back under its
current version, so nothing else about the field is lost. The machine name
is what rules map by and cannot change, so every mapping and every alert
keeps working. A field that came from a content pack (``username`` is Core
Alert Fields) is held by the tenant as modified content afterwards, and a
pack update may put the old name back; the dry run says so.

The two name keys differ on many definitions: ``name`` is the raw internal
name on the platform's own fields and empty on hundreds more, and the Core
pack's ``hostname`` carries ``Hostname`` in ``name`` and ``Host Name`` in
``pretty_name``. The catalog reads ``pretty_name``, so what this script, the
audit and the review page call a field is what the console calls it.

The guards
----------
A field definition is tenant-wide content, and its machine name cannot be
changed once it exists:

* **Dry run by default.** The definitions are printed and nothing is sent
  until ``--commit``.
* **Only ever new, or a display name.** A name that is any alert field's
  machine name or display name is skipped — hidden and vendor-pack fields
  included. ``version: -1`` is sent, which the server reads as a create.
  The one change to an existing field is ``--rename``, which changes its
  display name and is refused where the new name is already another field's.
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
    ENDPOINT,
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


def renames(pairs: list[str], raw: list[dict], catalog: Catalog) -> list[tuple[dict, dict]]:
    """(definition as the tenant holds it, the same with its display name changed).

    ``OLD`` is a machine name or the name the console shows. ``NEW`` is refused
    where it is blank, the name already, or another field's name: two fields
    called Host Name is a review nobody can read.
    """
    by_id = {str(d.get("id")): d for d in raw if isinstance(d, dict)}
    out = []
    for pair in pairs:
        old, sep, new = pair.partition("=")
        old, new = old.strip(), new.strip()
        if not sep or not old or not new:
            raise Refused(f"--rename takes OLD=NEW, got {pair!r}")
        hit = catalog.named(old)
        if hit is None:
            near = catalog.close(old, cutoff=0.8)
            hint = f"; did you mean {', '.join(near)}?" if near else ""
            raise Refused(f"no alert field named {old!r} on the tenant{hint}")
        if hit.name == new:
            raise Refused(f"{hit.cli_name} is already called {new!r}")
        taken = catalog.named(new)
        if taken and taken.cli_name != hit.cli_name:
            raise Refused(f"{new!r} is already the name of {taken.cli_name}")
        before = by_id.get(f"incident_{hit.cli_name}")
        if before is None:
            raise Refused(f"the definition of {hit.cli_name} could not be read whole")
        # pretty_name is what the console shows; name is kept in step with it.
        after = {**before, "name": new, "pretty_name": new}
        out.append((before, after))
    return out


def show_rename(before: dict, after: dict) -> None:
    print(f"\n  ~ {before['cliName']}: {before.get('name')!r} -> {after['name']!r}")
    if before.get("packID"):
        print(
            f"    ! from the {before.get('packName') or before['packID']} pack: the tenant will "
            "hold it as modified content, and a pack update may put the old name back"
        )
    if before.get("x2_fields"):
        print(f"    rules map it as {before['x2_fields']}; that does not change")


def confirm_destination(profile_name: str, base_url: str, count: int, what: str = "create") -> None:
    if TEST_PROFILE.search(profile_name):
        return
    print(
        f"\n  Profile '{profile_name}' does not look like a test tenant.\n"
        f"  This will {what} {count} alert field(s) on {base_url}\n"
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
    """Re-read the catalog: each field there, under the name and type sent.

    A renamed field is verified the same way: by machine name, and the name
    the catalog now holds is the one that was sent."""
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
    ap.add_argument(
        "--rename",
        action="append",
        default=[],
        metavar="OLD=NEW",
        help="change the name the console shows for a field, by machine or display name; "
        "repeatable",
    )
    ap.add_argument("--type", default="shortText", help="for fields that do not say (shortText)")
    ap.add_argument("--description", default="", help="for fields that do not say")
    ap.add_argument("--commit", action="store_true", help="actually send it")
    ap.add_argument("--timeout", type=int, default=60)
    return ap


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if not args.convention and not args.field and not args.rename:
        print("nothing asked for: pass --convention, --field and/or --rename", file=sys.stderr)
        return 2
    try:
        asked = wanted_fields(args)
        profile = load_profile(args.profile)
        print(f"tenant : {profile.public_api_url}")
        print(f"profile: {profile.name}\n")
        client = CortexClient(profile, timeout=args.timeout)
        raw = client.get(ENDPOINT)
        catalog = Catalog.from_reply(raw)
        print(f"catalog: {len(catalog)} alert fields\n")

        bodies = missing(asked, catalog) if asked else []
        renamed = renames(args.rename, raw, catalog)
        if not bodies and not renamed:
            print("\nnothing to create or rename.")
            return 0
        if bodies:
            print(f"\nto create ({len(bodies)}):")
        for body in bodies:
            print(f"\n  + {body['cliName']} ({body['name']}), {body['type']}")
            if body["description"]:
                print(f"    {body['description']}")
            near = catalog.close(body["cliName"], cutoff=0.8)
            if near:
                print(f"    ! similar fields already exist: {', '.join(near)} — use one instead?")
        if renamed:
            print(f"\nto rename ({len(renamed)}):")
        for before, after in renamed:
            show_rename(before, after)
        if not args.commit:
            print("\ndry run — nothing was sent.")
            if bodies:
                print("The full definitions to create:\n")
                print(json.dumps(bodies, indent=2))
            print("\nRe-run with --commit to send.")
            return 0

        what = "create" if not renamed else ("rename" if not bodies else "create or rename")
        confirm_destination(profile.name, profile.public_api_url, len(bodies) + len(renamed), what)
        sent: list[dict] = []
        replies: list[Any] = []
        try:
            for body in [*bodies, *(after for _, after in renamed)]:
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
