"""Which alert fields do playbooks and automations actually read — and does any rule fill them?

    # the XSIAM tenant: its rules, its playbooks, its automations
    python scripts/audit_field_consumers.py --convention config/correlation_convention.yaml

    # the same rules, and the content of the XSOAR tenant their alerts are mirrored to
    python scripts/audit_field_consumers.py --profile default --profile xsoar-prod \\
        --convention config/correlation_convention.yaml --csv

    # one field: who reads it, who sets it, which rules fill it
    python scripts/audit_field_consumers.py --profile default --field sourceaccount

``audit_correlation_mappings.py`` holds rules to a list of mandatory fields.
This asks whether it is the right list. A field is worth requiring of every
rule because something downstream reads it; a field nothing reads is a column
added to three hundred queries for nobody. And the reverse is the expensive
one: a playbook reading a field that a rule does not fill gets an empty string,
takes the branch for "no user", and looks exactly like a playbook working.

What is compared
----------------
* **Filled**: every enabled correlation rule's ``alert_fields``, from the first
  ``--profile``.
* **Consumed**: every tenant-made playbook and automation on each ``--profile``
  — what they read, and what they set themselves. How that is recognised, and
  what it cannot see, is in ``xsoar_dev.field_usage``. Content shipped by a
  pack is left out unless ``--include-packs``: it reads the pack's fields, and
  there are six hundred of them.

One value, several names
------------------------
Every name is resolved through the tenant's field catalog before anything is
counted. ``sourceip`` is an alias of ``localip``, and ``action_local_ip`` is
the native column ``localip`` is filled from: a rule mapping one and a playbook
reading another are talking about the same value, and counting them apart
reports a gap that is not there. The names actually used are kept and shown.

Aliases are per tenant. ``sourceip`` is an alias on XSIAM and a field of its
own on XSOAR, and each tenant's content is resolved against its own catalog.

Rows are headed by the field's label — ``Host Name``, not ``hostname`` — with
the machine name content reads beside it. A mandatory field is called what the
convention calls it; any other, what the tenant's definition does. ``--field``
takes either name.

What the sections mean
----------------------
* **read, and not a field** — the name matches nothing in that tenant's
  catalog. Either a platform property that is not a field definition, or a
  typo; the second is a playbook that has never once had a value.
* **read, and nothing here fills it** — no enabled rule maps it and no
  playbook or automation sets it. On XSIAM the platform fills some of these
  itself (marked ``native``). On XSOAR the remaining possibility is a mapper,
  which this key cannot read: that list is what to check in the console.
* **mandatory, against what is read** — each field the convention requires,
  with how many things read it. Zero is a requirement nobody has asked for.
* **filled by rules, read by nothing** — in the tenants that were looked at.
  An analyst reading the alert is a consumer this cannot see.

Reading one automation's code is one request, so a tenant with a few hundred
of them takes a minute or two. ``--save-dir`` keeps what was fetched and
``--from-dir`` runs from it; like every export here it is tenant content and
is refused a home inside the repository.
"""

from __future__ import annotations

import argparse
import csv
import json
import os
import sys
import urllib.parse
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

import yaml  # noqa: E402

from xsoar_dev.alert_fields import ENDPOINT as FIELDS_ENDPOINT  # noqa: E402
from xsoar_dev.alert_fields import Catalog, is_native  # noqa: E402
from xsoar_dev.client import CortexApiError, CortexClient  # noqa: E402
from xsoar_dev.field_usage import Usage, automation_usage, playbook_usage  # noqa: E402

DEFAULT_OUT = "~/xsiam/output"
RULES_ENDPOINT = "/public_api/v1/correlations/get"
PAGE = 100

# demisto-py appends "/xsoar" to the tenant URL when auth_id is set, so paths
# start below that. Duplicated from find_references.py rather than shared:
# scripts/ is documented as independently removable.
XSOAR_PREFIXES = ("", "/public/v1")


def progress(message: str) -> None:
    if sys.stderr.isatty():
        print(f"\r  … {message:<60}", end="", file=sys.stderr, flush=True)


def safe_dir(raw: str) -> Path:
    out = Path(raw).expanduser().resolve()
    repo = Path(__file__).resolve().parent.parent
    if out == repo or repo in out.parents:
        raise SystemExit(
            f"✗ refusing to write tenant content inside the repository ({out}).\n"
            f"  Playbooks and automations name real assets. Use {DEFAULT_OUT}"
        )
    out.mkdir(parents=True, exist_ok=True)
    out.chmod(0o700)
    return out


def write_private(path: Path, text: str) -> None:
    path.write_text(text, encoding="utf-8")
    os.chmod(path, 0o600)


# --------------------------------------------------------------------------
# Reading a tenant


class XsoarReader:
    """Playbooks and automations, through demisto-py."""

    def __init__(self, profile: str | None, timeout: int = 60) -> None:
        from xsoar_dev.client import xsoar_client

        self._client = xsoar_client(profile)
        self._prefix: str | None = None
        # demisto-py sets no timeout of its own, and one automation load in a
        # few hundred was seen never to answer: the run sat on it for good.
        self.timeout = timeout

    def call(self, path: str, body: dict) -> Any:
        from demisto_client.demisto_api.rest import ApiException  # type: ignore

        prefixes = (self._prefix,) if self._prefix is not None else XSOAR_PREFIXES
        last: Exception | None = None
        for prefix in prefixes:
            try:
                data, _status, _headers = self._request(f"{prefix}{path}", body)
            except ApiException as exc:
                last = RuntimeError(f"{exc.status} from {path}: {str(exc.body or '')[:160]}")
                if exc.status in (404, 405):
                    continue
                raise last from exc
            self._prefix = prefix
            if isinstance(data, str):
                try:
                    return json.loads(data)
                except json.JSONDecodeError:
                    return None
            return data
        raise last or RuntimeError(f"no spelling of {path} answered")

    def _request(self, path: str, body: dict) -> Any:
        """One POST, tried twice: a request that never answers usually does the second time."""
        from urllib3.exceptions import HTTPError

        for attempt in (1, 2):
            try:
                return self._client.generic_request(
                    path, "POST", body=body, response_type="object", _request_timeout=self.timeout
                )
            except (HTTPError, TimeoutError, OSError) as exc:
                if attempt == 2:
                    raise RuntimeError(f"no answer from {path}: {type(exc).__name__}") from exc
        raise AssertionError("unreachable")

    def search(self, path: str, key: str) -> list[dict]:
        """Every record, stopping when a page brings nothing new.

        ``/automation/search`` ignores ``size`` and answers every page with the
        full set, so a short page cannot be what ends the loop.
        """
        seen: dict[str, dict] = {}
        page = 0
        while True:
            reply = self.call(path, {"query": "", "page": page, "size": PAGE}) or {}
            rows = reply.get(key) if isinstance(reply, dict) else reply
            rows = [r for r in rows or [] if isinstance(r, dict)]
            before = len(seen)
            for row in rows:
                seen.setdefault(str(row.get("id") or json.dumps(row, sort_keys=True)), row)
            progress(f"{key} ({len(seen)})")
            if not rows or len(seen) == before or len(rows) < PAGE:
                return list(seen.values())
            page += 1

    def automation(self, automation_id: str) -> dict:
        quoted = urllib.parse.quote(automation_id, safe="")
        return self.call(f"/automation/load/{quoted}", {}) or {}


def tenant_made(item: dict) -> bool:
    return not item.get("system") and not item.get("packID")


def fetch_rules(client: CortexClient) -> list[dict]:
    rules: list[dict] = []
    while True:
        reply = client.post(
            RULES_ENDPOINT, {"search_from": len(rules), "search_to": len(rules) + PAGE}
        )
        page = (reply.get("reply") or reply).get("objects") or []
        rules.extend(page)
        progress(f"correlation rules ({len(rules)})")
        if len(page) < PAGE:
            return rules


@dataclass
class Tenant:
    """What one profile contributed."""

    profile: str
    catalog: Catalog
    playbooks: list[dict]
    automations: list[dict]
    rules: list[dict] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    raw_fields: list[dict] = field(default_factory=list)


def read_tenant(profile: str, *, with_rules: bool, include_packs: bool, timeout: int) -> Tenant:
    client = CortexClient.from_profile(profile, timeout=timeout)
    fields = client.get(FIELDS_ENDPOINT)
    notes: list[str] = []
    rules: list[dict] = []
    if with_rules:
        try:
            rules = fetch_rules(client)
        except CortexApiError as exc:
            notes.append(f"correlation rules could not be read ({exc.status}); nothing is 'filled'")
    reader = XsoarReader(profile, timeout)
    playbooks = reader.search("/playbook/search", "playbooks")
    listed = reader.search("/automation/search", "scripts")
    if not include_packs:
        playbooks = [p for p in playbooks if tenant_made(p)]
        listed = [a for a in listed if tenant_made(a)]
    automations = []
    for n, item in enumerate(listed, 1):
        progress(f"automation code ({n}/{len(listed)})")
        try:
            automations.append(reader.automation(str(item.get("id"))))
        except RuntimeError as exc:
            notes.append(f"automation {item.get('name')}: {exc}")
    progress("")
    print(file=sys.stderr)
    return Tenant(profile, Catalog.from_reply(fields), playbooks, automations, rules, notes, fields)


def save_tenant(tenant: Tenant, out: Path) -> None:
    for name, payload in (
        ("fields", tenant.raw_fields),
        ("playbooks", tenant.playbooks),
        ("automations", tenant.automations),
        ("rules", tenant.rules),
    ):
        write_private(out / f"{tenant.profile}_{name}.json", json.dumps(payload, default=str))


def load_tenant(profile: str, source: Path) -> Tenant:
    def part(name: str) -> Any:
        path = source / f"{profile}_{name}.json"
        return json.loads(path.read_text(encoding="utf-8")) if path.exists() else []

    return Tenant(
        profile,
        Catalog.from_reply(part("fields")),
        part("playbooks"),
        part("automations"),
        part("rules"),
    )


# --------------------------------------------------------------------------
# The comparison


@dataclass
class Row:
    """One value, under its canonical name, across every tenant looked at."""

    name: str
    # What the console calls it: "Host Name" for hostname. Empty for a name no
    # tenant has a field for.
    label: str = ""
    spellings: set[str] = field(default_factory=set)
    rules: int = 0
    readers: dict[str, list[str]] = field(default_factory=dict)  # profile -> content
    writers: dict[str, list[str]] = field(default_factory=dict)
    known_in: set[str] = field(default_factory=set)
    native_in: set[str] = field(default_factory=set)
    mandatory: bool = False
    platform: bool = False
    fillable: bool = False

    @property
    def shown(self) -> str:
        return self.label or self.name

    def read_count(self, profile: str | None = None) -> int:
        if profile:
            return len(self.readers.get(profile, []))
        return sum(len(v) for v in self.readers.values())

    def write_count(self) -> int:
        return sum(len(v) for v in self.writers.values())


# Keys of the incident or alert object itself. Real, always there, and not
# field definitions, so the catalog has never heard of them.
PLATFORM_PROPERTIES = frozenset(
    {
        "id", "version", "created", "modified", "investigationid", "isplayground", "account",
        "linkedincidents", "linkedcount", "rawjson", "attachment", "parent", "playbookid",
        "sourceinstance", "dbotmirrorid", "dbotmirrorinstance", "dbotmirrordirection",
    }
)  # fmt: skip


def is_enabled(rule: dict) -> bool:
    return str(rule.get("is_enabled")).lower() in ("true", "enabled")


def usages(tenant: Tenant) -> list[Usage]:
    found = [playbook_usage(p) for p in tenant.playbooks]
    found += [automation_usage(a) for a in tenant.automations]
    return [u for u in found if u]


def compare(tenants: list[Tenant], mandatory: list[str]) -> dict[str, Row]:
    """Rows by canonical name. Rules come from the first tenant that has any."""
    rows: dict[str, Row] = {}

    lead = tenants[0].catalog

    def row(catalog: Catalog, spelling: str) -> Row:
        # The rules' tenant decides what a name means where it knows the name:
        # that is where the value is put. Anything else is the reader's own.
        known_to_lead = is_native(spelling) or spelling.lower() in lead.fields
        name = (lead if known_to_lead else catalog).canonical(spelling)
        found = rows.setdefault(name, Row(name))
        found.spellings.add(spelling.lower() if not is_native(spelling) else spelling)
        return found

    source = next((t for t in tenants if t.rules), None)
    if source:
        for rule in filter(is_enabled, source.rules):
            for name in {source.catalog.canonical(f) for f in rule.get("alert_fields") or {}}:
                rows.setdefault(name, Row(name)).rules += 1
            for spelling in rule.get("alert_fields") or {}:
                row(source.catalog, spelling)

    for tenant in tenants:
        for usage in usages(tenant):
            label = f"{usage.kind}: {usage.name}"
            for spelling in usage.reads:
                row(tenant.catalog, spelling).readers.setdefault(tenant.profile, []).append(label)
            for spelling in usage.writes:
                row(tenant.catalog, spelling).writers.setdefault(tenant.profile, []).append(label)

    for asked in mandatory:
        hit = lead.named(asked)
        found = row(lead, hit.cli_name if hit else asked)
        found.mandatory = True
        # The convention's spelling is the one people here use: "Host Name",
        # where the tenant's own definition happens to say "Hostname".
        found.label = asked

    for found in rows.values():
        found.platform = found.name in PLATFORM_PROPERTIES
        for tenant in tenants:
            hit = tenant.catalog.fields.get(found.name)
            if hit or any(s in tenant.catalog.fields for s in found.spellings):
                found.known_in.add(tenant.profile)
            if hit and hit.native:
                found.native_in.add(tenant.profile)
            # Otherwise the first tenant to have a label names the row: the rules'
            # tenant where it knows the field, the reader's own where it does not.
            if hit and hit.name and not found.label:
                found.label = hit.name
        on_lead = lead.fields.get(found.name)
        found.fillable = bool(on_lead and not on_lead.system and not on_lead.read_only)
    return rows


def collisions(tenant: Tenant) -> list[tuple[dict, str, dict[str, str]]]:
    """Rules that map two names of one field to different columns.

    ``sourcehostname`` and ``destinationhostname`` are both aliases of
    ``hostname`` on XSIAM: one value, whatever the rule's author meant. Which
    column wins is the platform's business, and a reader of the other gets it.
    """
    found = []
    for rule in filter(is_enabled, tenant.rules):
        by_field: dict[str, dict[str, str]] = {}
        for spelling, column in (rule.get("alert_fields") or {}).items():
            if isinstance(column, str) and column:
                by_field.setdefault(tenant.catalog.canonical(spelling), {})[spelling] = column
        for name, mapped in by_field.items():
            if len(set(mapped.values())) > 1:
                found.append((rule, name, mapped))
    return found


def mandatory_names(path: Path | None) -> list[str]:
    if not path:
        return []
    data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    listed = data.get("mandatory") or [] if isinstance(data, dict) else []
    names = [e if isinstance(e, str) else str((e or {}).get("field") or "") for e in listed]
    return [n.strip() for n in names if n and n.strip()]


# --------------------------------------------------------------------------
# Reporting


def also(found: Row) -> str:
    """The machine name, and every other name the value was met under."""
    others = sorted(found.spellings - {found.name})
    return found.name + (f"  (as {', '.join(others)})" if others else "")


def table(rows: list[list[str]], headers: list[str]) -> None:
    widths = [max(len(str(r[i])) for r in [headers, *rows]) for i in range(len(headers))]
    for line in [headers, ["-" * w for w in widths], *rows]:
        print("  " + "  ".join(str(c).ljust(w) for c, w in zip(line, widths, strict=True)).rstrip())


def report(tenants: list[Tenant], rows: dict[str, Row], limit: int) -> None:
    profiles = [t.profile for t in tenants]
    total_rules = sum(1 for t in tenants[:1] for r in t.rules if is_enabled(r))
    for tenant in tenants:
        touching = len(usages(tenant))
        print(
            f"{tenant.profile}: {len(tenant.playbooks)} playbooks and "
            f"{len(tenant.automations)} automations read, {touching} touch a field"
            + (f"; {total_rules} enabled rules" if tenant is tenants[0] and total_rules else "")
        )
        for note in tenant.notes[:5]:
            print(f"  ! {note}")

    def cells(found: Row) -> list[str]:
        return [str(found.read_count(p)) for p in profiles]

    reads = [f"read: {p}" for p in profiles]
    read = sorted((r for r in rows.values() if r.read_count()), key=lambda r: -r.read_count())

    print(f"\n== most read (top {limit} of {len(read)}) — one row per value, aliases folded in\n")
    table(
        [
            [r.shown, also(r), *cells(r), str(r.write_count()), str(r.rules), "yes" * r.mandatory]
            for r in read[:limit]
        ],
        ["field", "cli name", *reads, "set by content", "rules", "mandatory"],
    )

    unknown = [r for r in read if not r.known_in and not r.platform]
    if unknown:
        print(f"\n== read, and not a field on any tenant looked at ({len(unknown)})\n")
        table(
            [[r.name, *cells(r), first_reader(r)] for r in unknown[:limit]],
            ["name", *reads, "for example"],
        )

    unfilled = [r for r in read if r.fillable and not r.rules and not r.write_count()]
    if unfilled:
        print(
            f"\n== read, a rule could fill it, and nothing here does ({len(unfilled)}) — "
            "native: the platform may\n"
        )
        table(
            [
                [r.shown, also(r), *cells(r), "native" if r.native_in else "", first_reader(r)]
                for r in unfilled[:limit]
            ],
            ["field", "cli name", *reads, "", "for example"],
        )

    required = [r for r in rows.values() if r.mandatory]
    if required:
        print("\n== mandatory, against what is read\n")
        table(
            [
                [r.shown, also(r), *cells(r), str(r.rules), ", ".join(sorted(r.known_in)) or "—"]
                for r in required
            ],
            ["field", "cli name", *reads, "rules", "a field on"],
        )

    clashes = collisions(tenants[0])
    if clashes:
        per_field: dict[str, int] = {}
        for _rule, name, _mapped in clashes:
            per_field[name] = per_field.get(name, 0) + 1
        print(
            f"\n== one field, two columns ({len(clashes)} rule/field pairs) — aliases of one "
            "field mapped to different columns; confirm on a real alert which one lands\n"
        )
        for name, count in sorted(per_field.items(), key=lambda kv: -kv[1]):
            rule, _name, mapped = next(c for c in clashes if c[1] == name)
            example = ", ".join(f"{k} <- {v}" for k, v in mapped.items())
            shown = f"{rows[name].shown} ({name})" if name in rows else name
            print(f"  {shown}: {count} rule(s), e.g. rule {rule.get('rule_id')}: {example}")

    unread = sorted(
        (r for r in rows.values() if r.rules and not r.read_count()), key=lambda r: -r.rules
    )
    if unread:
        print(f"\n== filled by rules, read by no playbook or automation ({len(unread)})\n")
        table(
            [[r.shown, also(r), str(r.rules)] for r in unread[:limit]],
            ["field", "cli name", "rules"],
        )


def first_reader(found: Row) -> str:
    for profile, labels in found.readers.items():
        if labels:
            return f"{labels[0]} [{profile}]"
    return ""


def show_field(tenants: list[Tenant], rows: dict[str, Row], asked: str) -> int:
    # By either name: "Host Name" is what the console shows, hostname what content reads.
    hits = ((t.catalog, t.catalog.named(asked)) for t in tenants)
    name = next((catalog.canonical(hit.cli_name) for catalog, hit in hits if hit), "")
    found = rows.get(name or asked.lower())
    if not found:
        print(f"{asked}: no rule fills it and nothing reads or sets it")
        return 1
    print(f"{found.shown}: {also(found)}" if found.label else also(found))
    print(f"  a field on : {', '.join(sorted(found.known_in)) or 'no tenant looked at'}")
    print(f"  mandatory  : {'yes' if found.mandatory else 'no'}")
    print(f"  filled by  : {found.rules} enabled rule(s)")
    for title, side in (("read by", found.readers), ("set by", found.writers)):
        for profile, labels in side.items():
            print(f"  {title} on {profile} ({len(labels)}):")
            for label in sorted(labels):
                print(f"    {label}")
    return 0


def write_csv(path: Path, tenants: list[Tenant], rows: dict[str, Row]) -> None:
    profiles = [t.profile for t in tenants]
    with path.open("w", newline="", encoding="utf-8") as handle:
        out = csv.writer(handle)
        out.writerow(
            ["field", "cli_name", "also_as", "mandatory", "rules_filling", "native"]
            + [f"readers_{p}" for p in profiles]
            + [f"setters_{p}" for p in profiles]
            + [f"is_field_{p}" for p in profiles]
            + ["read_by", "set_by"]
        )
        for found in sorted(rows.values(), key=lambda r: (-r.read_count(), -r.rules, r.name)):
            out.writerow(
                [
                    found.shown,
                    found.name,
                    " ".join(sorted(found.spellings - {found.name})),
                    "yes" if found.mandatory else "",
                    found.rules,
                    "yes" if found.native_in else "",
                    *[found.read_count(p) for p in profiles],
                    *[len(found.writers.get(p, [])) for p in profiles],
                    *["yes" if p in found.known_in else "" for p in profiles],
                    "; ".join(
                        f"{who} [{p}]" for p, ls in found.readers.items() for who in sorted(ls)
                    ),
                    "; ".join(
                        f"{who} [{p}]" for p, ls in found.writers.items() for who in sorted(ls)
                    ),
                ]
            )
    os.chmod(path, 0o600)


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
        help="a tenant to read; repeatable. Rules are taken from the first",
    )
    ap.add_argument(
        "--convention", type=Path, help="its mandatory: list is held against what is read"
    )
    ap.add_argument("--field", help="show one field in full")
    ap.add_argument("--limit", type=int, default=30, help="rows per section (30)")
    ap.add_argument("--include-packs", action="store_true", help="also read pack content")
    ap.add_argument(
        "--csv",
        nargs="?",
        const=DEFAULT_OUT,
        metavar="DIR",
        help=f"write every field, with who reads and sets it (bare: {DEFAULT_OUT})",
    )
    ap.add_argument("--save-dir", metavar="DIR", help="keep what was fetched, for --from-dir")
    ap.add_argument("--from-dir", type=Path, metavar="DIR", help="run from a --save-dir, offline")
    ap.add_argument("--timeout", type=int, default=30, help="seconds per request (30)")
    return ap


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    profiles = list(dict.fromkeys(args.profile)) or ["default"]
    tenants = []
    for n, profile in enumerate(profiles):
        if args.from_dir:
            tenants.append(load_tenant(profile, args.from_dir))
            continue
        print(f"reading {profile} …", file=sys.stderr)
        tenant = read_tenant(
            profile, with_rules=n == 0, include_packs=args.include_packs, timeout=args.timeout
        )
        if args.save_dir:
            save_tenant(tenant, safe_dir(args.save_dir))
        tenants.append(tenant)

    rows = compare(tenants, mandatory_names(args.convention))
    if args.field:
        return show_field(tenants, rows, args.field)
    report(tenants, rows, args.limit)
    if args.csv:
        stamp = datetime.now().strftime("%Y%m%dT%H%M%S")
        path = safe_dir(args.csv) / f"field_consumers_{stamp}.csv"
        write_csv(path, tenants, rows)
        print(f"\ncsv: {path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
