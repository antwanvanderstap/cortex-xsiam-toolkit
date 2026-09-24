"""Copy playbooks and automations from one tenant into DEV, by id, so DEV runs what PROD runs.

    # the playbooks and automations a demand audit saw running, PROD -> DEV: a dry run
    python scripts/sync_content.py --from-demand ~/xsiam/output/demand-2026-09-23

    # named items; --commit writes
    python scripts/sync_content.py --playbook 77652d51-f21b-4144-89ff-bf8d667facad --commit
    python scripts/sync_content.py --automation 81af8fbc-1697-4ad7-9c76-0f37ae7f8b4a --commit

    # DEV's copy was edited after PROD's: say so, and overwrite it on purpose
    python scripts/sync_content.py --playbook <id> --overwrite-newer --commit

Why by id
---------
DEV and PROD were seeded from the same content: thirteen of the fifteen
playbooks that ran on PROD's issues in the last 30 days exist on DEV under the
same id, as do three of the four automations they call. A playbook names its
sub-playbooks and automations by id, so a copy that keeps the id keeps the
tree wired. What has drifted is the *version*: DEV's Generic Incident Handling
is v2 with 13 tasks, PROD's is v13 with 19; and DEV has been edited on its own
since — its Generic Tuning is v9 modified 2026-09-18, after PROD's v11.

What is compared, before anything is sent
-----------------------------------------
Each item is read from both tenants by id and compared with what the server
stamps removed — ``version``, ``modified``, owner and sharing, sizes, sequence
numbers, and each task's own inner id, which is minted per tenant. Two copies
of one playbook seeded onto two tenants differ in all of those and in
nothing that runs. One of:

* **absent** — the target has no item of this id; it is created.
* **same** — nothing to send.
* **source newer** — the target's copy differs and was modified before the
  source's; it is overwritten, after a backup.
* **target newer** — the target's copy differs and was modified *after* the
  source's. Somebody worked on DEV. Refused unless ``--overwrite-newer``.
* **unread** — the source would not give it (a 403 for a playbook the key's
  role may not read); skipped and said.

A playbook's sub-playbooks and automations are checked on the target and
named where missing; what is in the batch goes first, dependencies before
dependants. What is not in the batch is not fetched for you: name it.

Guards
------
* Dry run by default; ``--commit`` is the only thing that sends.
* The target must read as a test tenant and cannot be the source, as
  ``sync_correlation.py`` insists. Nothing here writes into PROD.
* The target's copy is written to ``~/xsiam/output`` before it is replaced;
  ``--restore FILE`` imports such a backup back onto ``--to``.
* After each write the target is re-read by id and compared with what was
  sent; the first that does not verify stops the run. The save is
  optimistically locked, so it carries the version the target holds now.

The write. An automation goes to ``POST /automation`` inside ``{"script":
...}``, the console's own save: keyed by id, optimistically locked, so it
carries the version the target holds. Not ``/automation/import``: that
matches by *name*, and on 2026-09-24 it made a second ``Key-CDA-SetAlertsJSON``
on DEV beside the one under PROD's id, which DEV had renamed. A playbook has
no JSON save route the API answers (``/playbook`` and ``/playbook/save``
redirect to the console's 404 page, and the object posted as a file is
"body required"); what works is the pair the console uses: ``GET
/playbook/<id>/yaml`` on the source, and that text to ``POST
/playbook/save/yaml`` on the target, which replaces the playbook of that id.
After each write the target is searched by name, and a second item of the
name is a failed verification, to be deleted in the console.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import urllib.parse
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import requests  # noqa: E402
from audit_field_demand import ContentReader, one_line, script_refs  # noqa: E402
from sync_correlation import check_tenants  # noqa: E402
from update_correlation import DEV_PROFILE, OUTPUT_DIR, Refused  # noqa: E402

from xsoar_dev.client import auth_headers  # noqa: E402
from xsoar_dev.config import load_profile  # noqa: E402

PLAYBOOK, AUTOMATION = "playbook", "automation"
KINDS = (AUTOMATION, PLAYBOOK)  # automations first: playbooks call them

# What the server stamps on an item at any depth, and what a copy must not
# carry over: versions, dates, owner and sharing, sizes, sequence numbers.
VOLATILE = frozenset(
    {
        "version", "modified", "created", "modifiedBy", "sortValues", "commitMessage",
        "shouldCommit", "vcShouldIgnore", "vcShouldKeepItemLegacyProdMachine", "itemVersion",
        "locked", "cacheVersn", "highlight", "propagationLabels", "prevName", "dbotCreatedBy",
        "primaryTerm", "sequenceNumber", "definitionId", "numberOfTasks", "user", "prevType",
        "syncHash", "hasRole", "roles", "previousRoles", "previousAllRead", "previousAllReadWrite",
        "xsoarReadOnlyRoles", "previousXsoarReadOnlyRoles", "allRead", "allReadWrite",
        "OWNER", "RELATIONS", "sizeInBytes", "dirtyInputs", "taskIds", "taskId", "brands",
        "inputSections", "outputSections", "scriptIds",
    }
)  # fmt: skip

# A task's inner definition carries an id minted per tenant; the task's own
# key and outer id are the playbook's and stay.
TASK_INNER = "task"

ABSENT, SAME, SOURCE_NEWER, TARGET_NEWER, UNREAD = (
    "absent",
    "same",
    "source newer",
    "target newer",
    "unread",
)


@dataclass
class Item:
    kind: str
    item_id: str
    source: dict | None = None
    target: dict | None = None
    unread: str = ""  # why the source would not give it
    missing: list[str] = field(default_factory=list)  # dependencies the target lacks

    @property
    def name(self) -> str:
        return str((self.source or self.target or {}).get("name") or self.item_id)

    @property
    def state(self) -> str:
        if self.unread:
            return UNREAD
        if self.target is None:
            return ABSENT
        if shape(self.source) == shape(self.target):
            return SAME
        return TARGET_NEWER if stamp(self.target) > stamp(self.source) else SOURCE_NEWER

    def goes(self, overwrite_newer: bool) -> bool:
        return self.state in (ABSENT, SOURCE_NEWER) or (
            self.state == TARGET_NEWER and overwrite_newer
        )


def normal(value, parent: str = ""):
    """The value without what the server stamps, at any depth; empties dropped."""
    if isinstance(value, dict):
        out = {}
        for key, inner in value.items():
            if key in VOLATILE or (key == "id" and parent == TASK_INNER):
                continue
            kept = normal(inner, key)
            if kept not in (None, "", [], {}):
                out[key] = kept
        return out
    if isinstance(value, list):
        return [normal(v, parent) for v in value]
    return value


def shape(obj: dict | None) -> str:
    """The item as what runs, for comparing and verifying."""
    return json.dumps(normal(obj), sort_keys=True, default=str) if obj is not None else ""


def body_of(obj: dict) -> dict:
    """What is sent: the item without the top-level stamps. Task ids inside stay as they are."""
    return {k: v for k, v in obj.items() if k not in VOLATILE}


def stamp(obj: dict | None) -> str:
    """When the item was last modified, as the server says it; blank where it does not."""
    return str((obj or {}).get("modified") or "")


def dependencies(playbook: dict) -> tuple[set[str], set[str]]:
    """(sub-playbook ids, automation refs) a playbook's tasks name."""
    subs: set[str] = set()
    tasks = playbook.get("tasks") or {}
    for task in tasks.values() if isinstance(tasks, dict) else tasks:
        inner = (task.get("task") or {}) if isinstance(task, dict) else {}
        if inner.get("playbookId"):
            subs.add(str(inner["playbookId"]))
    return subs, script_refs(playbook)


# --------------------------------------------------------------------------
# reading


class Tenant(ContentReader):
    """One tenant: the JSON surface the reader gives, and the playbook YAML pair."""

    def __init__(self, name: str | None, timeout: int = 60) -> None:
        super().__init__(name, timeout)
        self.profile = load_profile(name)
        self.session = requests.Session()
        self.session.verify = self.profile.verify
        if self.profile.proxy:
            self.session.proxies = {"http": self.profile.proxy, "https": self.profile.proxy}

    def _yaml(self, method: str, path: str, **kwargs) -> requests.Response:
        url = f"{self.profile.public_api_url}/xsoar{path}"
        headers = {"Accept": "application/json", **auth_headers(self.profile)}
        reply = self.session.request(method, url, headers=headers, timeout=self.timeout, **kwargs)
        if not reply.ok:
            raise RuntimeError(f"{reply.status_code} from {path}: {reply.text[:300]}")
        return reply

    def export_yaml(self, playbook_id: str) -> str:
        """The playbook as the console exports it: what the import route takes back."""
        return self._yaml("GET", f"/playbook/{urllib.parse.quote(playbook_id, safe='')}/yaml").text

    def import_yaml(self, text: str) -> None:
        """Replace the playbook of the id the text carries."""
        files = {"file": ("playbook.yml", text, "application/x-yaml")}
        self._yaml("POST", "/playbook/save/yaml", files=files)


def read(reader: ContentReader, kind: str, item_id: str) -> dict:
    return reader.playbook(item_id) if kind == PLAYBOOK else reader.automation(item_id)


def plan(source: ContentReader, target: ContentReader, wanted: dict[str, list[str]]) -> list[Item]:
    """Every item read from both sides, dependencies before dependants, nothing sent."""
    items: list[Item] = []
    for kind in KINDS:
        for item_id in dict.fromkeys(wanted.get(kind, [])):
            item = Item(kind, item_id)
            try:
                item.source = read(source, kind, item_id) or None
            except Exception as exc:  # noqa: BLE001 — one unreadable item is a line, not the end
                item.unread = one_line(exc)
            if item.source is None and not item.unread:
                item.unread = "the source has no such item"
            try:
                item.target = read(target, kind, item_id) or None
            except Exception:  # noqa: BLE001 — absent, or not readable: treated as absent
                item.target = None
            items.append(item)
    on_target = {(i.kind, i.item_id) for i in items if i.target is not None}
    in_batch = {(i.kind, i.item_id) for i in items if i.source is not None}
    for item in items:
        if item.kind != PLAYBOOK or item.source is None:
            continue
        subs, scripts = dependencies(item.source)
        for kind, refs in ((PLAYBOOK, subs), (AUTOMATION, scripts)):
            for ref in sorted(refs):
                if (kind, ref) in on_target or (kind, ref) in in_batch:
                    continue
                if _exists(target, kind, ref):
                    continue
                item.missing.append(f"{kind} {ref}")
    return order(items)


def _exists(reader: ContentReader, kind: str, item_id: str) -> bool:
    try:
        return bool(read(reader, kind, item_id))
    except Exception:  # noqa: BLE001
        return False


def order(items: list[Item]) -> list[Item]:
    """Automations, then playbooks with each sub-playbook before its parent."""
    automations = [i for i in items if i.kind == AUTOMATION]
    playbooks = {i.item_id: i for i in items if i.kind == PLAYBOOK}
    done: list[Item] = []
    seen: set[str] = set()

    def visit(item: Item) -> None:
        if item.item_id in seen:
            return
        seen.add(item.item_id)
        if item.source:
            for sub in sorted(dependencies(item.source)[0]):
                if sub in playbooks:
                    visit(playbooks[sub])
        done.append(item)

    for item in playbooks.values():
        visit(item)
    return automations + done


def from_demand(source: Path) -> dict[str, list[str]]:
    """The playbooks and automations a demand audit saved as having run."""
    path = source.expanduser() / "demand.json"
    if not path.is_file():
        raise Refused(f"{path}: not found; audit_field_demand.py --save-dir writes it")
    data = json.loads(path.read_text(encoding="utf-8"))
    playbooks = list(dict.fromkeys(p["playbook_id"] for p in data.get("pairs") or []))
    automations = list(data.get("automations") or {})
    return {PLAYBOOK: playbooks, AUTOMATION: automations}


# --------------------------------------------------------------------------
# saying and sending


def describe(obj: dict | None) -> str:
    if obj is None:
        return "-"
    return f"v{obj.get('version', '?')} {stamp(obj)[:10] or 'undated'}"


def show(items: list[Item], source_name: str, target_name: str) -> None:
    width = max((len(i.name) for i in items), default=10)
    print(f"{'kind':10} {'name':{width}} {'state':13} {source_name:>18} {target_name:>18}")
    for item in items:
        print(
            f"{item.kind:10} {item.name:{width}} {item.state:13} "
            f"{describe(item.source):>18} {describe(item.target):>18}"
        )
        if item.unread:
            print(f"{'':10}   {item.unread}")
        for missing in item.missing:
            print(f"{'':10}   depends on {missing}, which {target_name} lacks")


SEARCH_ROUTE = {
    PLAYBOOK: ("/playbook/search", "playbooks"),
    AUTOMATION: ("/automation/search", "scripts"),
}


def backup(item: Item, target: Tenant, profile_name: str) -> Path:
    """The target's copy as it stands, in the form that puts it back."""
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    os.chmod(OUTPUT_DIR, 0o700)
    when = datetime.now().strftime("%Y%m%dT%H%M%S")
    if item.kind == PLAYBOOK:
        path = OUTPUT_DIR / f"{item.kind}_{item.item_id}_{profile_name}_{when}.yml"
        path.write_text(target.export_yaml(item.item_id), encoding="utf-8")
    else:
        path = OUTPUT_DIR / f"{item.kind}_{item.item_id}_{profile_name}_{when}.json"
        path.write_text(json.dumps(item.target, indent=2, default=str), encoding="utf-8")
    os.chmod(path, 0o600)
    return path


def send(source: Tenant, target: Tenant, profile_name: str, item: Item) -> bool:
    """Back up the target's copy if there is one, write, re-read by id. Verified?"""
    if item.target is not None:
        saved = backup(item, target, profile_name)
        print(f"  backed up {profile_name}'s copy → {saved}")
    if item.kind == PLAYBOOK:
        try:
            text = source.export_yaml(item.item_id)
        except Exception as exc:  # noqa: BLE001
            print(f"  {source.profile.name} would not export it: {one_line(exc)}")
            return False
        return put_yaml(target, profile_name, text, item.source or {})
    return put_script(target, profile_name, body_of(item.source or {}))


def put_yaml(target: Tenant, profile_name: str, text: str, expected: dict) -> bool:
    """Import a playbook's YAML onto the target and re-read it by id. Verified?"""
    try:
        target.import_yaml(text)
    except Exception as exc:  # noqa: BLE001
        print(f"  refused by {profile_name}: {one_line(exc)}")
        return False
    return verify(target, profile_name, PLAYBOOK, expected)


def put_script(target: Tenant, profile_name: str, body: dict) -> bool:
    """Save an automation onto the target under its id and re-read it. Verified?"""
    # The save is optimistically locked: an update must carry the version the
    # target holds now, not the source's and not a backup's.
    try:
        current = read(target, AUTOMATION, str(body.get("id")))
    except Exception:  # noqa: BLE001 — absent: an insert, no lock to satisfy
        current = None
    if current:
        body = {**body, "version": current.get("version")}
    try:
        target.call("/automation", {"script": body})
    except Exception as exc:  # noqa: BLE001
        print(f"  refused by {profile_name}: {one_line(exc)}")
        return False
    return verify(target, profile_name, AUTOMATION, body)


def verify(target: Tenant, profile_name: str, kind: str, expected: dict) -> bool:
    """Does the target hold, under the id, what was sent — and nothing else of the name?"""
    item_id, name = str(expected.get("id")), str(expected.get("name") or "")
    try:
        fresh = read(target, kind, item_id)
    except Exception as exc:  # noqa: BLE001
        print(
            f"  NOT VERIFIED: {profile_name} accepted the write and does not answer for the id: "
            f"{one_line(exc)}"
        )
        return False
    if shape(fresh) != shape(expected):
        print(
            f"  NOT VERIFIED: {profile_name} accepted the write and holds something else under "
            f"the id; compare the backup and the tenant"
        )
        return False
    others = namesakes(target, kind, name, item_id)
    if others:
        print(
            f"  NOT VERIFIED: {profile_name} now holds {len(others) + 1} items named {name!r}: "
            f"the id, and {', '.join(others)}. Delete the extra in the console"
        )
        return False
    print(f"  verified: {kind} {name!r} is {describe(fresh)} on {profile_name}")
    return True


def namesakes(target: ContentReader, kind: str, name: str, item_id: str) -> list[str]:
    """Ids of other items of this name on the target — what a write by name leaves behind."""
    path, key = SEARCH_ROUTE[kind]
    quoted = name.replace('"', '\\"')
    try:
        reply = target.call(path, {"query": f'name:"{quoted}"', "page": 0, "size": 50}) or {}
    except Exception:  # noqa: BLE001 — the search is a second opinion, not the verification
        return []
    rows = reply.get(key) if isinstance(reply, dict) else reply
    return [
        str(r.get("id"))
        for r in rows or []
        if isinstance(r, dict)
        and str(r.get("name") or "").strip() == name.strip()
        and str(r.get("id")) != item_id
    ]


def restore(target: Tenant, profile_name: str, path: Path) -> bool:
    """Put a backup this script wrote back onto the target it was taken from."""
    name = path.name
    kind = next((k for k in KINDS if name.startswith(k)), "")
    if not kind or f"_{profile_name}_" not in name:
        raise Refused(f"{path} is not a backup this script wrote for {profile_name}")
    print(f"---------- restore {kind} from {path.name}")
    if kind == PLAYBOOK:
        item_id = name.split("_")[1]
        try:
            target.import_yaml(path.read_text(encoding="utf-8"))
        except Exception as exc:  # noqa: BLE001
            print(f"  refused by {profile_name}: {one_line(exc)}")
            return False
        fresh = read(target, PLAYBOOK, item_id)
        print(f"  {profile_name} holds {fresh.get('name')!r} as {describe(fresh)}")
        return True
    saved = json.loads(path.read_text(encoding="utf-8"))
    return put_script(target, profile_name, body_of(saved))


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        prog="sync_content",
        description="Copy playbooks and automations from one tenant into DEV, by id.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    ap.add_argument("--from", dest="source", default=None, help="source profile (default: default)")
    ap.add_argument(
        "--to", dest="target", default=DEV_PROFILE, help=f"target profile (default: {DEV_PROFILE})"
    )
    ap.add_argument(
        "--playbook",
        action="append",
        default=[],
        metavar="ID",
        help="a playbook, by id; repeatable",
    )
    ap.add_argument(
        "--automation",
        action="append",
        default=[],
        metavar="ID",
        help="an automation, by id; repeatable",
    )
    ap.add_argument(
        "--restore",
        type=Path,
        metavar="FILE",
        help="put a backup this script wrote back onto --to; needs --commit",
    )
    ap.add_argument(
        "--from-demand",
        type=Path,
        metavar="DIR",
        help="every playbook and automation an audit_field_demand.py --save-dir saw running",
    )
    ap.add_argument(
        "--overwrite-newer",
        action="store_true",
        help="replace a target copy modified after the source's; otherwise it is refused",
    )
    ap.add_argument("--commit", action="store_true", help="actually send; otherwise a dry run")
    ap.add_argument("--timeout", type=int, default=60)
    return ap


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    source, target = load_profile(args.source), load_profile(args.target)
    check_tenants(source, target)
    if args.restore:
        if not args.commit:
            raise Refused("--restore writes; say --commit")
        print(f"to   : {target.public_api_url}  ({target.name})\n")
        return 0 if restore(Tenant(target.name, args.timeout), target.name, args.restore) else 1

    wanted = from_demand(args.from_demand) if args.from_demand else {PLAYBOOK: [], AUTOMATION: []}
    wanted[PLAYBOOK] += args.playbook
    wanted[AUTOMATION] += args.automation
    if not wanted[PLAYBOOK] and not wanted[AUTOMATION]:
        raise Refused("nothing to copy: give --playbook, --automation or --from-demand")
    print(f"from : {source.public_api_url}  ({source.name})")
    print(f"to   : {target.public_api_url}  ({target.name})\n")

    reader, writer = Tenant(source.name, args.timeout), Tenant(target.name, args.timeout)
    items = plan(reader, writer, wanted)
    show(items, source.name, target.name)
    going = [i for i in items if i.goes(args.overwrite_newer)]
    held = [i for i in items if i.state == TARGET_NEWER and not args.overwrite_newer]
    same = sum(1 for i in items if i.state == SAME)
    unread = sum(1 for i in items if i.state == UNREAD)
    print(
        f"\n{len(going)} to send; {same} same; {len(held)} held as newer on {target.name}; "
        f"{unread} unread on {source.name}."
    )
    if held:
        print(
            f"  --overwrite-newer replaces what {target.name} changed since; "
            "the copy is backed up first."
        )
    if not going:
        return 0
    if not args.commit:
        print("\nDry run. Nothing was sent; --commit copies them.")
        return 0

    done: list[str] = []
    for n, item in enumerate(going):
        print(f"\n---------- {item.kind} {item.name} ({item.state})")
        if not send(reader, writer, target.name, item):
            left = [i.name for i in going[n + 1 :]]
            print(f"\nStopped. Copied: {done or 'none'}. Not attempted: {left or 'none'}.")
            return 1
        done.append(item.name)
    print(f"\n{len(done)} item(s) copied and verified on {target.name}.")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Refused as exc:
        print(f"\nrefused: {exc}", file=sys.stderr)
        raise SystemExit(2) from None
