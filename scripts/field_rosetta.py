"""Every name an alert field goes by, side by side: the rosetta stone.

    # every field on the default profile -> ~/xsiam/output/field_rosetta.csv
    make field-rosetta

    # the same, with a column per extra tenant saying what it calls the field there
    make field-rosetta PROFILES="default xsiam_dev xsoar-prod"

    # one field, every name, on the terminal; by any of its names
    python scripts/field_rosetta.py --field "Host Name"
    python scripts/field_rosetta.py --field agent_hostname

    # offline, from a saved /xsoar/public/v1/incidentfields reply
    python scripts/field_rosetta.py --fields-file ~/xsiam/output/fields.json --csv out.csv

One alert field has up to five names, and each place uses a different one:

* **machine name** (``cliName``): ``hostname``. What the API, a playbook's
  context and an automation use, and what a rule's ``alert_fields`` is keyed
  by for a field the platform does not fill itself.
* **console name** (``pretty_name``): ``Host Name``. What the field list, the
  alert layout and the rule editor show. Where this toolkit says a field's
  name, it is this one.
* **name key** (``name``): ``Hostname``. A second display name the definition
  carries. It is the raw internal name on the platform's own fields
  (``closeNotes`` for Resolution Comment) and empty on hundreds more; shown
  here only where it differs from the console name, because it is what an
  older export or a content pack file calls the field.
* **rule key**: ``agent_hostname``. What the console writes in a correlation
  rule's ``alert_fields`` — the native column for the fields the platform
  fills from one, the machine name for the rest. A rule keyed by the machine
  name of a natively filled field shows the bare key in the editor.
* **aliases**: ``sourcehostname``, ``destinationhostname``. Other fields
  whose value lands on this one. An alias is a field of its own, with its
  own machine and console names, and a playbook reading either is reading
  the same value.

The convention's spelling (``Host Name``, column ``Host_Name``) is a sixth,
shown on the fields the convention requires. With more than one ``--profile``
the table says what each other tenant calls the field, or that it lacks it:
an alias on XSIAM can be a field of its own on XSOAR, and a tenant-made field
exists only where somebody made it.

Reads the catalog only. Nothing is written to a tenant. The CSV holds field
names, which the convention and the mapping ledger already hold in the
repository, so it may land anywhere; the default is outside.
"""

from __future__ import annotations

import argparse
import csv
import json
import os
import sys
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from xsoar_dev.alert_fields import ALERT_PREFIX, ENDPOINT, Catalog, is_native, norm  # noqa: E402
from xsoar_dev.client import CortexClient  # noqa: E402
from xsoar_dev.config import load_profile  # noqa: E402

DEFAULT_OUT = Path.home() / "xsiam" / "output" / "field_rosetta.csv"

# The base columns; one more per extra profile, named after it.
COLUMNS = [
    "machine_name",
    "console_name",
    "name_key",
    "rule_key",
    "native_column",
    "alias_of",
    "aliases",
    "type",
    "origin",
    "convention_field",
    "convention_column",
    "flags",
]


def alert_definitions(reply: Any) -> list[dict[str, Any]]:
    """The alert-field definitions in a catalog reply, as the tenant holds them."""
    if not isinstance(reply, list):
        raise SystemExit(f"expected a list of field definitions, got {type(reply).__name__}")
    return [
        d
        for d in reply
        if isinstance(d, dict)
        and str(d.get("id") or "").startswith(ALERT_PREFIX)
        and d.get("cliName")
    ]


def origin(raw: dict[str, Any]) -> str:
    if raw.get("packName") or raw.get("packID"):
        return str(raw.get("packName") or raw["packID"])
    if raw.get("system"):
        return "platform"
    return "tenant-made"


def flags(raw: dict[str, Any]) -> str:
    out = []
    if raw.get("hidden"):
        out.append("hidden")
    if raw.get("isReadOnly"):
        out.append("read-only")
    if not raw.get("associatedToAll"):
        out.append("some alert types only")
    return "; ".join(out)


def alias_map(definitions: list[dict[str, Any]]) -> dict[str, list[str]]:
    """Target machine name -> the machine names whose value lands on it, in both directions."""
    out: dict[str, list[str]] = {}
    for raw in definitions:
        for alias in raw.get("aliases") or []:
            name = alias.get("cliName") if isinstance(alias, dict) else alias
            if name:
                out.setdefault(raw["cliName"], []).append(str(name))
        if raw.get("aliasTo"):
            out.setdefault(str(raw["aliasTo"]), []).append(raw["cliName"])
    return {k: sorted(dict.fromkeys(v)) for k, v in out.items()}


def convention_names(path: Path | None, catalog: Catalog) -> dict[str, tuple[str, str]]:
    """Machine name -> (the convention's spelling, its column), for the mandatory fields."""
    if path is None:
        return {}
    from audit_correlation_mappings import default_column, load_convention

    out = {}
    for entry in load_convention(path).mandatory:
        spec = {"field": entry} if isinstance(entry, str) else dict(entry)
        asked = str(spec.get("field") or "").strip()
        if not asked:
            continue
        hit = catalog.named(asked)
        if hit is None and is_native(asked):
            hit = next((f for f in catalog.fields.values() if f.native == asked), None)
        key = hit.cli_name if hit else norm(asked)
        out[key] = (asked, str(spec.get("column") or default_column(asked)))
    return out


class Tenant:
    """One profile's catalog, raw and resolved."""

    def __init__(self, name: str, reply: Any):
        self.name = name
        self.definitions = alert_definitions(reply)
        self.raw = {d["cliName"]: d for d in self.definitions}
        self.catalog = Catalog.from_reply(reply)
        self.aliases = alias_map(self.definitions)

    def find(self, asked: str) -> str | None:
        """The machine name of a field asked for by any of its names."""
        hit = self.catalog.named(asked)
        if hit is None and is_native(asked):
            hit = next((f for f in self.catalog.fields.values() if f.native == asked), None)
        if hit is None:
            key = norm(asked)
            hit = next((f for f in self.catalog.fields.values() if norm(f.name) == key), None)
        return hit.cli_name if hit else None


def read_tenant(profile_name: str, timeout: int) -> Tenant:
    profile = load_profile(profile_name)
    print(f"reading {profile.name} ({profile.public_api_url}) …", file=sys.stderr)
    return Tenant(profile.name, CortexClient(profile, timeout=timeout).get(ENDPOINT))


def rows(base: Tenant, others: list[Tenant], convention: dict[str, tuple[str, str]]) -> list[dict]:
    """One row per field on the base tenant, then any a later tenant has and it lacks."""
    out = []
    for raw in sorted(base.definitions, key=lambda d: d["cliName"]):
        out.append(row(base, raw, others, convention))
    seen = set(base.raw)
    for other in others:
        for raw in sorted(other.definitions, key=lambda d: d["cliName"]):
            if raw["cliName"] in seen:
                continue
            seen.add(raw["cliName"])
            out.append(row(other, raw, [t for t in others if t is not other], convention, base))
    return out


def row(
    tenant: Tenant,
    raw: dict[str, Any],
    others: list[Tenant],
    convention: dict[str, tuple[str, str]],
    base: Tenant | None = None,
) -> dict[str, str]:
    cli = raw["cliName"]
    field = tenant.catalog.fields[cli]
    console = field.name
    name_key = str(raw.get("name") or "")
    spelled, column = convention.get(cli, ("", ""))
    out = {
        "machine_name": cli,
        "console_name": console,
        "name_key": name_key if name_key != console else "",
        "rule_key": field.rule_key,
        "native_column": field.native,
        "alias_of": field.alias_to,
        "aliases": "; ".join(tenant.aliases.get(cli, [])),
        "type": field.type,
        "origin": origin(raw),
        "convention_field": spelled,
        "convention_column": column,
        "flags": flags(raw),
    }
    if base is not None:
        out[base.name] = "—"
        out[tenant.name] = console
    for other in others:
        out[other.name] = elsewhere(other, cli)
    return out


def elsewhere(other: Tenant, cli: str) -> str:
    """What another tenant calls this field: its console name there, or that it lacks it."""
    field = other.catalog.fields.get(cli)
    if field is None:
        return "—"
    note = f" (alias of {field.alias_to})" if field.alias_to else ""
    return f"{field.name}{note}"


def write_csv(path: Path, table: list[dict], columns: list[str]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=columns, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(table)
    os.chmod(path, 0o600)


def show_field(tenants: list[Tenant], asked: str, convention: dict[str, tuple[str, str]]) -> int:
    """One field, every name, on every tenant."""
    found = False
    for tenant in tenants:
        cli = tenant.find(asked)
        print(f"\n{tenant.name}:")
        if cli is None:
            near = tenant.catalog.close(asked, cutoff=0.8)
            hint = f"; did you mean {', '.join(near)}?" if near else ""
            print(f"  no field named {asked!r}{hint}")
            continue
        found = True
        r = row(tenant, tenant.raw[cli], [], convention)
        native = " (native column)" if r["native_column"] else ""
        lines = [
            ("machine name", r["machine_name"]),
            ("console shows", r["console_name"]),
            ("name key", r["name_key"] or "(same)"),
            ("rule key", r["rule_key"] + native),
            ("alias of", r["alias_of"]),
            ("aliases", r["aliases"]),
            ("type", r["type"]),
            ("origin", r["origin"]),
            ("convention", f"{r['convention_field']} -> {r['convention_column']}"),
            ("flags", r["flags"]),
        ]
        for label, value in lines:
            if value and value != " -> ":
                print(f"  {label:14} {value}")
    return 0 if found else 1


def show_table(table: list[dict], columns: list[str], only: set[str] | None) -> None:
    picked = [r for r in table if only is None or r["machine_name"] in only]
    shown = ["machine_name", "console_name", "name_key", "rule_key", "aliases"] + [
        c for c in columns if c not in COLUMNS
    ]
    widths = {c: max(len(c), *(len(str(r.get(c, ""))) for r in picked)) for c in shown}
    print("  ".join(c.ljust(widths[c]) for c in shown))
    for r in picked:
        print("  ".join(str(r.get(c, "")).ljust(widths[c]) for c in shown))


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        description=__doc__.splitlines()[0],
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    ap.add_argument(
        "--profile",
        action="append",
        default=[],
        help="a tenant to read; repeatable. Rows come from the first, a column from each other",
    )
    ap.add_argument(
        "--fields-file",
        type=Path,
        metavar="JSON",
        help="a saved catalog reply for the first profile, instead of reading it",
    )
    ap.add_argument(
        "--convention",
        type=Path,
        default=Path(__file__).resolve().parent.parent / "config" / "correlation_convention.yaml",
        help="whose mandatory: list gives the convention's spelling (config/…/convention.yaml)",
    )
    ap.add_argument(
        "--field", action="append", default=[], help="one field, every name; repeatable"
    )
    ap.add_argument(
        "--csv",
        nargs="?",
        const=DEFAULT_OUT,
        type=Path,
        metavar="PATH",
        help=f"write every field (bare: {DEFAULT_OUT})",
    )
    ap.add_argument(
        "--all", action="store_true", help="print every field, not just the convention's"
    )
    ap.add_argument("--timeout", type=int, default=60, help="seconds per request (60)")
    return ap


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    profiles = list(dict.fromkeys(args.profile)) or ["default"]
    tenants: list[Tenant] = []
    for n, name in enumerate(profiles):
        if n == 0 and args.fields_file:
            reply = json.loads(args.fields_file.expanduser().read_text(encoding="utf-8"))
            tenants.append(Tenant(name, reply))
        else:
            tenants.append(read_tenant(name, args.timeout))
    base, others = tenants[0], tenants[1:]
    convention = convention_names(
        args.convention if args.convention.exists() else None, base.catalog
    )
    print(f"{base.name}: {len(base.definitions)} alert fields", file=sys.stderr)

    if args.field:
        return max(show_field(tenants, asked, convention) for asked in args.field)

    table = rows(base, others, convention)
    columns = COLUMNS + [t.name for t in tenants] if others else COLUMNS
    if args.csv:
        path = args.csv.expanduser().resolve()
        write_csv(path, table, columns)
        print(f"wrote {len(table)} fields to {path}")
        return 0
    show_table(table, columns, None if args.all else set(convention))
    if not args.all:
        print(f"\n{len(table)} fields in all; --all prints them, --csv writes them.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
