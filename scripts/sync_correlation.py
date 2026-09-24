"""Copy correlation rules from one tenant into another, so a change is made in DEV first.

    # which enabled rules the reviewed CSV changes, and which of them DEV has already
    python scripts/sync_correlation.py --csv ~/xsiam/output/mappings.csv

    # copy them — a dry run shows each rule as it would be written; --commit writes
    python scripts/sync_correlation.py --csv ~/xsiam/output/mappings.csv --commit

    # named rules instead of a CSV, and the profiles spelled out
    python scripts/sync_correlation.py --rule 1766 --rule 227 --from default --to xsiam_dev

    # every enabled rule PROD has, so the review itself can be run against DEV
    python scripts/sync_correlation.py --all --create-fields --commit

    # then make the mapping changes in DEV, and only later on PROD
    python scripts/update_correlation.py --profile xsiam_dev --csv ~/xsiam/output/mappings.csv

The workflow this is one step of
--------------------------------
A mapping change is reviewed against PROD (``audit_correlation_mappings.py``
reads PROD's rules and writes the CSV), made in DEV, and promoted to PROD once
it has been seen working. DEV holds almost none of PROD's rules, so the step
between review and change is this: copy the rules the CSV touches — the
enabled ones; a disabled rule is not running anywhere and is left out unless
``--include-disabled`` — from ``--from`` (PROD, the default profile) into
``--to`` (``xsiam_dev``). ``audit_correlation_mappings.py --check-csv`` prints
the three commands in order.

A rule is the same rule on both tenants by its **name**, not its ``rule_id``:
ids are assigned per tenant, and PROD's 1766 is whatever DEV gave it. A rule
that is not on the target is inserted without a ``rule_id``, so the target
assigns one; a rule already there under the same name is updated in place,
under the target's id, after the target's copy is backed up to
``~/xsiam/output``. ``update_correlation.py --csv`` then finds each rule by
the name the CSV carries, so the CSV written against PROD applies in DEV
unchanged.

A name is not always held once. PROD has 38 enabled names on two rules each
(``RQ-SM-003954-11 - IP-KVM Device Detected`` is 1379 and 1592, one over
processes and one over files), and ``--all`` copies both, so DEV holds them
twice as well. Where a name is held more than once on either tenant the
copies are told apart by content — query, mappings and the verified keys:
the target's copy that holds what a source rule holds is that rule's, and is
updated in place; a copy no source rule of the name holds is not picked for
any of them. A rule whose copy cannot be told that way is skipped and named,
and the rest are copied.

``--all`` takes every rule the source has instead of the ones a CSV names, so
that DEV holds PROD's rule set and the review (``audit_correlation_mappings.py
--profile xsiam_dev``) can be run and applied there without PROD in the loop.
Rules the target has that the source does not are left as they are.

What is copied is the rule as PROD holds it: query, mappings, schedule,
severity, ATT&CK tags, ``is_enabled`` — everything ``correlations/get``
returns, so the rule in DEV is the rule in PROD and a change made there is
made to the real thing. ``--disabled`` writes them switched off, for a DEV that
should not fire on them; ``--drop-field`` strips a key the target's write
route rejects.

Guards
------
* **Dry run by default.** ``--commit`` is the only thing that sends.
* **The target has to look like a test tenant.** Its profile name must read as
  dev, test, staging, sandbox, lab, QA or UAT, and it must not be the source.
  Nothing here copies into PROD: promoting a change is
  ``update_correlation.py --csv`` on the PROD profile, which shows the diff
  and asks for the count of rules to be typed back. A whole-rule copy in that
  direction is a different, bigger thing, and not offered.
* **Backup, then verify.** A rule updated in place is written to
  ``~/xsiam/output`` as the target held it first. After each write the target
  is re-read and the rule found by id — the target's id for an update, and
  for an insert the one id the target did not have before — and compared
  against what was sent; the first that fails or does not verify stops the
  run, and the output says which rules were copied and which were not
  attempted.
* **DEV may lack the fields.** A rule's mappings name alert fields by key,
  and a key the target has no definition for shows in its rule editor as the
  bare machine name — ``sourceaccount`` where PROD shows Source Account.
  Every copy's keys are checked against the target's catalog and the missing
  fields listed; ``--create-fields`` creates them on the target from the
  source's own definitions (name, type, description and the rest), tenant-made
  fields only — a field a content pack ships is the pack's to install. The
  fields go first, so the rules land on a tenant that can show them.
* **DEV may lack the dataset.** A rule reading a dataset the target does not
  have is copied all the same — the rule is what is being edited, and the
  events it needs come from ``clone_dataset.py`` — but the target may refuse
  the write, and that is reported as the failure it is.

Endpoints used: ``/public_api/v1/correlations/get`` on both tenants, and the
write route ``update_correlation.py`` uses — ``/public_api/v1/correlations/insert``
by default, the route that rewrote rule 1766 on PROD on 2026-09-21.
"""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import dataclass
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from update_correlation import (  # noqa: E402
    DEV_PROFILE,
    TEST_PROFILE,
    VERIFIED_KEYS,
    WRITE_CANDIDATES,
    Refused,
    approved_rows,
    backup,
    fetch_rules,
    find_rule,
    show_change,
    write_body,
)

from xsoar_dev.alert_fields import ENDPOINT as FIELDS_ENDPOINT  # noqa: E402
from xsoar_dev.alert_fields import Catalog, copy_definition, create, is_native  # noqa: E402
from xsoar_dev.client import CortexApiError, CortexClient  # noqa: E402
from xsoar_dev.config import load_profile  # noqa: E402


@dataclass(frozen=True)
class Copy:
    """One rule as it will be written to the target."""

    source: dict
    twin: dict | None
    body: dict

    @property
    def action(self) -> str:
        return f"update rule {self.twin.get('rule_id')} (same name)" if self.twin else "insert"


def csv_rule_ids(rows: list[dict]) -> list[int]:
    """The rules a CSV approves something for, in the CSV's order."""
    return list(dict.fromkeys(int(row["rule_id"]) for row in rows))


def all_rule_ids(rules: list[dict]) -> list[int]:
    """Every rule the source has, once each, in the order it lists them."""
    return [int(r["rule_id"]) for r in unique_rules(rules) if r.get("rule_id") is not None]


def unique_rules(rules: list[dict]) -> list[dict]:
    """One object per rule_id — get returns some rules twice."""
    seen: dict = {}
    for rule in rules:
        seen.setdefault(rule.get("rule_id"), rule)
    return list(seen.values())


def select_rules(
    rules: list[dict], ids: list[int], include_disabled: bool = False
) -> tuple[list[dict], list[dict], list[int]]:
    """(rules to copy, rules left out as disabled, ids the source does not have)."""
    chosen, left_out, missing = [], [], []
    for rule_id in ids:
        try:
            rule = find_rule(rules, rule_id)
        except Refused:
            missing.append(rule_id)
            continue
        if rule.get("is_enabled") or include_disabled:
            chosen.append(rule)
        else:
            left_out.append(rule)
    return chosen, left_out, missing


def same(fresh: dict, sent: dict) -> bool:
    """Does one hold what the other holds? The id is each tenant's business."""
    return (
        (fresh.get("xql_query") or "").strip() == (sent.get("xql_query") or "").strip()
        and (fresh.get("alert_fields") or {}) == (sent.get("alert_fields") or {})
        and all(fresh.get(key) == sent.get(key) for key in VERIFIED_KEYS)
    )


def _ids(rules: list[dict]) -> str:
    return ", ".join(str(r.get("rule_id")) for r in rules)


def twin_of(target_rules: list[dict], rule: dict, siblings: list[dict] = ()) -> dict | None:
    """The target's rule that is this rule, or None where the target has none.

    By name, where both tenants hold the name once. Where either holds it
    more than once — ``siblings`` are the source's other rules of the name,
    shaped as they would be sent — by name and content: the target's copy
    that holds what the rule holds is the rule's; one a sibling holds is the
    sibling's; and with no copy left the rule is inserted. A copy that no
    rule of the name holds is not picked for any of them.
    """
    name = (rule.get("name") or "").strip()
    twins = [r for r in unique_rules(target_rules) if (r.get("name") or "").strip() == name]
    if len(twins) <= 1 and not siblings:
        return twins[0] if twins else None
    mine = [t for t in twins if same(t, rule)]
    if len(mine) == 1:
        return mine[0]
    if len(mine) > 1:
        raise Refused(
            f"{len(mine)} rules on the target are named {name!r} and hold the same "
            f"content ({_ids(mine)}); which?"
        )
    if not siblings:
        raise Refused(
            f"{len(twins)} rules on the target are named {name!r} ({_ids(twins)}) and "
            "neither holds what the source's rule holds; which?"
        )
    free = [t for t in twins if not any(same(t, s) for s in siblings)]
    if not free:
        return None
    raise Refused(
        f"the source holds {name!r} {len(siblings) + 1} times ({rule.get('rule_id')}, "
        f"{_ids(siblings)}) and the target holds a copy ({_ids(free)}) that matches none "
        "of them by content; which is it?"
    )


def copy_of(
    rule: dict, twin: dict | None, disabled: bool = False, drop: tuple[str, ...] = ()
) -> dict:
    """The rule as it goes to the target: the source's content under the target's id."""
    body = dict(rule)
    if twin:
        body["rule_id"] = twin.get("rule_id")
    else:
        body.pop("rule_id", None)
    if disabled:
        body["is_enabled"] = False
    for key in drop:
        body.pop(key, None)
    return body


def plan(
    source_rules: list[dict],
    target_rules: list[dict],
    ids: list[int],
    include_disabled: bool = False,
    disabled: bool = False,
    drop: tuple[str, ...] = (),
) -> tuple[list[Copy], list[dict], list[int], list[tuple[dict, str]]]:
    """Every copy, built before any is sent.

    (copies, rules left out as disabled, ids the source does not have, rules
    whose name the target holds more than once, with why). An ambiguous name
    is one rule's problem, not the run's: it is skipped and said, and the
    rest go.
    """
    chosen, left_out, missing = select_rules(source_rules, ids, include_disabled)
    # Matched by content where a name is not unique: as they would be sent,
    # so --disabled and --drop-field do not make every copy a stranger.
    shapes = [
        {**copy_of(rule, None, disabled, drop), "rule_id": rule.get("rule_id")} for rule in chosen
    ]
    copies, ambiguous = [], []
    for rule, shape in zip(chosen, shapes, strict=True):
        siblings = [
            s
            for s in shapes
            if s is not shape and (s.get("name") or "").strip() == (shape.get("name") or "").strip()
        ]
        try:
            twin = twin_of(target_rules, shape, siblings)
        except Refused as exc:
            ambiguous.append((rule, str(exc)))
            continue
        copies.append(Copy(rule, twin, copy_of(rule, twin, disabled, drop)))
    return copies, left_out, missing, ambiguous


def missing_fields(copies: list[Copy], target: Catalog) -> dict[str, list[int]]:
    """``{key: [source rule ids]}`` for mapped fields the target has no definition for."""
    found: dict[str, list[int]] = {}
    for copy in copies:
        for key in copy.body.get("alert_fields") or {}:
            if is_native(key) or key in target:
                continue
            found.setdefault(key, []).append(copy.source.get("rule_id"))
    return dict(sorted(found.items()))


def field_bodies(keys: list[str], source_raw: list[dict]) -> tuple[list[dict], dict[str, str]]:
    """(definitions to create on the target, keys that cannot be copied and why)."""
    by_cli = {str(d.get("cliName")): d for d in source_raw if isinstance(d, dict)}
    bodies, refused = [], {}
    for key in keys:
        raw = by_cli.get(key)
        if raw is None or not str(raw.get("id") or "").startswith("incident_"):
            refused[key] = (
                "not an alert field on the source either; the mapping is broken there too"
            )
            continue
        try:
            bodies.append(copy_definition(raw))
        except ValueError as exc:
            refused[key] = str(exc)
    return bodies, refused


def create_fields(client: CortexClient, bodies: list[dict]) -> list[str]:
    """Create each definition on the target; the keys that then exist there."""
    for body in bodies:
        create(client, body)
        print(f"  created field {body['cliName']} ({body.get('name')}, {body.get('type')})")
    fresh = Catalog.fetch(client)
    return [b["cliName"] for b in bodies if b["cliName"] in fresh]


def check_tenants(source, target) -> None:
    """Refuse a copy onto the source, or onto anything that does not read as a test tenant."""
    if source.name == target.name or source.public_api_url == target.public_api_url:
        raise Refused(f"--from and --to are the same tenant ({target.public_api_url}).")
    if not TEST_PROFILE.search(target.name):
        raise Refused(
            f"--to {target.name!r} does not look like a test tenant. This copies whole rules, "
            "and only into a tenant you may break; a change goes to PROD through "
            "update_correlation.py --csv on the PROD profile, which shows the diff."
        )


def verify_copy(client: CortexClient, sent: dict, before: set) -> dict | None:
    """The target's rule that was just written, if it now carries what was sent.

    Found by id, never by name: the id it was sent under for an update, and
    for an insert the one id the target did not hold ``before`` — a name the
    target holds twice would find both.
    """
    rules = unique_rules(fetch_rules(client))
    if sent.get("rule_id") is not None:
        hits = [r for r in rules if str(r.get("rule_id")) == str(sent["rule_id"])]
    else:
        hits = [r for r in rules if r.get("rule_id") not in before]
        if len(hits) > 1:  # someone else inserted meanwhile; the name tells ours
            name = (sent.get("name") or "").strip()
            hits = [r for r in hits if (r.get("name") or "").strip() == name]
    if len(hits) != 1:
        return None
    return hits[0] if same(hits[0], sent) else None


def show(copy: Copy, endpoint: str) -> None:
    rule = copy.source
    print(f"---------- rule {rule.get('rule_id')}: {rule.get('name')}")
    print(f"{copy.action}; enabled: {copy.body.get('is_enabled')}\n")
    if copy.twin:
        show_change(copy.twin, copy.body, endpoint, None, payload=False)
        if all(copy.twin.get(k) == copy.body.get(k) for k in ("xql_query", "alert_fields")):
            print("query and mappings are the same on both tenants.\n")
    else:
        fields = copy.body.get("alert_fields") or {}
        print(f"query: {len((copy.body.get('xql_query') or '').splitlines())} line(s)")
        print(f"alert_fields: {json.dumps(fields)}\n")


def send(
    client: CortexClient, profile_name: str, copy: Copy, endpoint: str, before: set | None = None
) -> dict | None:
    """Back up the target's copy if there is one, write, re-read. The target's rule, or None.

    ``before`` is the set of rule ids the target held before this write, by
    which an inserted rule is found; read from the target when not given.
    """
    if before is None and not copy.twin:
        before = {r.get("rule_id") for r in fetch_rules(client)}
    if copy.twin:
        saved = backup(copy.twin, profile_name)
        print(f"backed up the target's rule → {saved}")
        print(
            f"  put it back with: update_correlation.py --profile {profile_name} --restore {saved}"
        )
    try:
        client.post(endpoint, write_body(copy.body))
    except CortexApiError as exc:
        print(f"\nHTTP {exc.status}")
        print((exc.body or "")[:2000])
        return None
    fresh = verify_copy(client, copy.body, before or set())
    if fresh is None:
        print(
            f"\nNOT VERIFIED: the target accepted the request but does not hold "
            f"{copy.source.get('name')!r} as sent. Check it in the console."
        )
        return None
    print(
        f"verified: rule {copy.source.get('rule_id')} is rule {fresh.get('rule_id')} on the target"
    )
    return fresh


def main() -> int:
    ap = argparse.ArgumentParser(
        prog="sync_correlation",
        description="Copy correlation rules from one tenant into DEV, to change them there.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    ap.add_argument("--from", dest="source", default=None, help="source profile (default: default)")
    ap.add_argument(
        "--to", dest="target", default=DEV_PROFILE, help=f"target profile (default: {DEV_PROFILE})"
    )
    which = ap.add_argument_group("which rules")
    which.add_argument(
        "--csv",
        type=Path,
        metavar="PATH",
        help="the reviewed CSV: every rule it approves a change for",
    )
    which.add_argument(
        "--rule", type=int, action="append", default=[], help="a rule_id on the source; repeatable"
    )
    which.add_argument(
        "--all",
        action="store_true",
        help="every rule on the source (enabled ones; --include-disabled for the rest)",
    )
    which.add_argument(
        "--include-disabled",
        action="store_true",
        help="copy rules that are disabled on the source too",
    )
    how = ap.add_argument_group("how they are written")
    how.add_argument(
        "--disabled", action="store_true", help="write every copy with is_enabled false"
    )
    how.add_argument(
        "--drop-field",
        action="append",
        default=[],
        metavar="KEY",
        help="strip a key before sending; repeatable",
    )
    how.add_argument(
        "--endpoint",
        default=WRITE_CANDIDATES[0],
        help=f"write route (default: {WRITE_CANDIDATES[0]})",
    )
    how.add_argument(
        "--create-fields",
        action="store_true",
        help="create on the target, from the source's definitions, the alert fields the copied "
        "rules map and the target lacks; tenant-made fields only",
    )
    how.add_argument("--commit", action="store_true", help="actually send it")
    ap.add_argument(
        "--timeout", type=int, default=90, help="seconds to wait on each tenant request"
    )
    args = ap.parse_args()

    if args.all and (args.csv or args.rule):
        ap.error("--all is every rule on the source; it does not combine with --csv or --rule")
    if not args.all and not args.csv and not args.rule:
        ap.error("name the rules: --csv PATH, --rule ID, or --all")
    ids = list(
        dict.fromkeys([*(csv_rule_ids(approved_rows(args.csv)) if args.csv else []), *args.rule])
    )
    if not ids and not args.all:
        print("Nothing is approved in the CSV; nothing to copy.")
        return 0

    source = load_profile(args.source)
    target = load_profile(args.target)
    print(f"from : {source.public_api_url}  ({source.name})")
    print(f"to   : {target.public_api_url}  ({target.name})\n")
    check_tenants(source, target)

    src = CortexClient(source, timeout=args.timeout)
    dst = CortexClient(target, timeout=args.timeout)
    source_rules = fetch_rules(src)
    if args.all:
        ids = all_rule_ids(source_rules)
        print(f"--all: {len(ids)} rule(s) on {source.name}\n")
    target_rules = fetch_rules(dst)
    copies, left_out, missing, ambiguous = plan(
        source_rules,
        target_rules,
        ids,
        args.include_disabled,
        args.disabled,
        tuple(args.drop_field),
    )
    for rule in left_out:
        print(f"skipped rule {rule.get('rule_id')}: {rule.get('name')} — disabled on {source.name}")
    for rule_id in missing:
        print(f"skipped rule {rule_id}: not on {source.name}")
    for rule, why in ambiguous:
        print(f"skipped rule {rule.get('rule_id')}: {why}")
    if ambiguous:
        print(
            f"  {len(ambiguous)} rule(s) skipped: a name held more than once is told apart by "
            f"content, and these could not be. Delete the copy on {target.name} that is no "
            "rule's, or bring it back into line with the source, then --rule them."
        )
    if left_out or missing or ambiguous:
        print()
    for copy in copies:
        show(copy, args.endpoint)
    if not copies:
        print("Nothing to copy.")
        return 0
    inserts = sum(1 for c in copies if not c.twin)
    print(
        f"{len(copies)} rule(s): {inserts} to insert, {len(copies) - inserts} to update in place."
    )

    # A key the target has no field for shows as the bare machine name in its
    # rule editor. Say which, and create them first when asked.
    target_raw = dst.get(FIELDS_ENDPOINT)
    lacking = missing_fields(copies, Catalog.from_reply(target_raw))
    bodies: list[dict] = []
    if lacking:
        print(f"\n{target.name} has no definition for {len(lacking)} mapped field(s):")
        for key, rule_ids in lacking.items():
            print(f"  {key:28} mapped by rule(s) {', '.join(str(i) for i in rule_ids)}")
        bodies, refused = field_bodies(list(lacking), src.get(FIELDS_ENDPOINT))
        for key, why in refused.items():
            print(f"  ! {key}: {why}")
        if args.create_fields:
            print(f"--create-fields: {len(bodies)} field(s) will be created on {target.name} first")
        else:
            print(
                "  until they exist there the rule editor shows the bare key; "
                "--create-fields copies them from the source"
            )
    if not args.commit:
        print("\nDry run. Nothing was sent; --commit copies them.")
        return 0

    if args.create_fields and bodies:
        made = create_fields(dst, bodies)
        if len(made) != len(bodies):
            raise Refused("not every field was found on the target after creating it; stopped")
        print(f"{len(made)} field(s) created and verified on {target.name}\n")

    done = []
    held = {r.get("rule_id") for r in target_rules}
    for n, copy in enumerate(copies):
        fresh = send(dst, target.name, copy, args.endpoint, held)
        if fresh is None:
            left = [c.source.get("rule_id") for c in copies[n + 1 :]]
            print(f"\nStopped. Copied: {done or 'none'}. Not attempted: {left or 'none'}.")
            return 1
        held.add(fresh.get("rule_id"))
        done.append(copy.source.get("rule_id"))
    if ambiguous:
        skipped = ", ".join(str(r.get("rule_id")) for r, _ in ambiguous)
        print(f"\nSkipped as ambiguous on {target.name}: {skipped}")
    if args.all:
        print(f"\n{len(done)} rule(s) copied and verified on {target.name}. Now review them there:")
        print(f'  make review-page ARGS="--profile {target.name}"')
        return 0
    print(f"\n{len(done)} rule(s) copied and verified on {target.name}. Now change them there:")
    csv = args.csv or "<the CSV>"
    print(f"  python scripts/update_correlation.py --profile {target.name} --csv {csv}")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Refused as exc:
        print(f"\nrefused: {exc}", file=sys.stderr)
        raise SystemExit(2) from None
