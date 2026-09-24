"""Which alert fields do the playbooks on each rule's issues read — and does the rule map them?

    # the last 30 days of issues on the default profile, one line per rule
    python scripts/audit_field_demand.py

    # the review CSV, in the shape audit_correlation_mappings.py writes and checks
    python scripts/audit_field_demand.py --csv ~/xsiam/output/demand.csv

    # keep what the tenant answered; run again from it without the tenant
    python scripts/audit_field_demand.py --days 30 --save-dir ~/xsiam/output/demand-2026-09-23
    python scripts/audit_field_demand.py --from-dir ~/xsiam/output/demand-2026-09-23 --rule 290

Why this and not the mandatory list
-----------------------------------
``audit_correlation_mappings.py`` holds every rule to one list of mandatory
fields. That list is a floor: what any playbook might want of any alert. What
a playbook *does* want is specific — the one that runs on a rule's issues
reads ``alert.username`` and ``alert.hostname`` and nothing else — and a rule
that maps neither hands it two empty strings, on every issue, and the
playbook takes the "no user" branch and looks like it worked.

So this asks the tenant what actually happened. ``playbook_runs`` holds one
row per (issue, playbook) — sub-playbooks included, each on its own row — and
``alerts`` carries the correlation ``rule_id`` behind each issue. Joined on
the tenant and counted, that is the table: which playbooks ran on which
rule's issues, how often, over ``--days``. Each playbook that ran is read by
id (the listing route caps what it returns; the id route does not), and what
it reads — ``${alert.x}``, complex values, the automations its tasks call —
is what ``xsoar_dev.field_usage`` recognises and what it cannot see. A field
read is folded through the tenant's catalog, so a playbook reading
``sourceip`` and a rule mapping ``action_local_ip`` are not reported apart.

Each rule is then held to the fields its own playbooks read, by the same
audit that holds it to the mandatory list: mapped, or proposed from a column
the query already ends with, or missing with a reason — and never a query
change. Management's rule stands: where the query provides no column for a
field, the row says so and is left for whoever owns the query.

What is not seen
----------------
* A rule whose issues had no playbook in the window. It is not here, and the
  mandatory list is still what holds it.
* A playbook the API key's role may not read. The tenant answers 403 for it,
  and on PROD that is nine of the fifteen that ran — the enrichment
  sub-playbooks among them. They are counted, named, and marked unread; what
  they read is not known here until the role is allowed to see them.
* A field name built at run time, or read by a pack automation on the
  playbook's behalf (``--include-packs`` reads pack automations too).
* An automation that reads fields wholesale — ``Key-CDA-SetAlertsJSON`` reads
  every field of its whitelist to serialise the alert — is a serialiser, not a
  demand on any one rule. One reading more than ``--bulk-reads`` fields is
  named once and held against no rule.
* A field the platform fills from the rule itself — the alert's name,
  description, severity, category, type and source — is read often and is
  never a mapping. Those are shown as filled by the platform, not as gaps.
* A read that is optional to the playbook. Every read is reported; the
  reviewer decides, on the CSV, as with the mandatory audit.
* A field the playbook sets itself before reading it back. Those are said —
  ``also set by`` — not dropped: the order of tasks is not known here.

The CSV
-------
The same columns as ``audit_correlation_mappings.py --csv``, one row per
(rule, field a playbook reads): ``mapped``, ``proposed`` (a column to confirm
in ``xql_column``), ``missing`` (no column without a query change) or
``broken``. ``reason`` names the playbooks and the issue counts. Mark
``apply`` and hand it to the same three commands: ``--check-csv``,
``sync_correlation.py --csv``, ``update_correlation.py --csv`` on DEV first.

Cost: one XQL query for the table (a tenth of a unit for 30 days), one
request per playbook that ran and one per automation they call.
"""

from __future__ import annotations

import argparse
import collections
import json
import os
import sys
import urllib.parse
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import audit_correlation_mappings as acm  # noqa: E402
from audit_field_consumers import PLATFORM_PROPERTIES, XsoarReader, tenant_made  # noqa: E402
from update_correlation import fetch_rules  # noqa: E402

from xsoar_dev.alert_fields import ENDPOINT as FIELDS_ENDPOINT  # noqa: E402
from xsoar_dev.alert_fields import Catalog, is_native  # noqa: E402
from xsoar_dev.client import CortexApiError, CortexClient  # noqa: E402
from xsoar_dev.config import load_profile  # noqa: E402
from xsoar_dev.field_usage import Usage, automation_usage, playbook_usage  # noqa: E402
from xsoar_dev.xql import run_query  # noqa: E402

DEFAULT_OUT = "~/xsiam/output"
DEFAULT_CONVENTION = (
    Path(__file__).resolve().parent.parent / "config" / "correlation_convention.yaml"
)

# One row per (rule, playbook) with how many of the rule's issues the playbook
# ran on. Deduplicated per (issue, playbook) first: a playbook that ran twice
# on one issue is one issue's demand. Sub-playbook runs are rows of their own,
# so the tree a parent calls is counted without walking it.
PAIRS_XQL = (
    "dataset = playbook_runs | sort desc _time | dedup entity_id, playbook_id "
    "| alter alert_id = to_integer(entity_id) | fields alert_id, playbook_id, playbook_name "
    '| join type = inner (dataset = alerts | filter alert_source = "CORRELATION" '
    "| fields alert_id, rule_id) as a a.alert_id = alert_id "
    "| comp count_distinct(alert_id) as issues by rule_id, playbook_id, playbook_name"
)
PAIRS_LIMIT = 20000

# Readers named on one CSV row before the rest are counted.
NAMED_READERS = 3

# Native columns the platform fills from the rule or the alert's own record,
# not from a mapping: a field backed by one of these is read, and never missing.
RULE_FILLED = frozenset(
    {
        "alert_name", "alert_description", "severity", "alert_category", "alert_type",
        "alert_source", "mitre_tactic_id_and_name", "mitre_technique_id_and_name",
        "source_insert_ts", "matching_service_rule_id", "starred", "is_whitelisted",
        "sourceInstance", "alert_action_status",
    }
)  # fmt: skip

# What the tenant says of a playbook the key's role may not read.
FORBIDDEN = "not permitted to this API key's role (403)"

# An automation reading more fields than this reads them wholesale.
BULK_READS = 25


def progress(message: str) -> None:
    if sys.stderr.isatty():
        print(f"  … {message}", file=sys.stderr, flush=True)


# --------------------------------------------------------------------------
# what the tenant answered


@dataclass
class Evidence:
    """Enough to rerun the audit without the tenant."""

    tenant: str
    days: int
    read_at: str
    pairs: list[dict]  # rule_id, playbook_id, playbook_name, issues
    rules: list[dict]
    raw_fields: list[dict]
    playbooks: dict[str, dict]  # playbook id -> the playbook, tasks and all
    automations: dict[str, dict]  # automation name (lowercased) -> the automation, code and all
    notes: list[str] = field(default_factory=list)
    cost: float = 0.0

    def to_json(self) -> dict:
        return {
            "tenant": self.tenant,
            "days": self.days,
            "read_at": self.read_at,
            "pairs": self.pairs,
            "rules": self.rules,
            "fields": self.raw_fields,
            "playbooks": self.playbooks,
            "automations": self.automations,
            "notes": self.notes,
            "cost": self.cost,
        }

    @classmethod
    def from_json(cls, data: dict) -> Evidence:
        return cls(
            tenant=str(data.get("tenant") or ""),
            days=int(data.get("days") or 0),
            read_at=str(data.get("read_at") or ""),
            pairs=list(data.get("pairs") or []),
            rules=list(data.get("rules") or []),
            raw_fields=list(data.get("fields") or []),
            playbooks=dict(data.get("playbooks") or {}),
            automations=dict(data.get("automations") or {}),
            notes=list(data.get("notes") or []),
            cost=float(data.get("cost") or 0),
        )


class ContentReader(XsoarReader):
    """The XSOAR surface, with a playbook read by id.

    ``/playbook/search`` with an empty query answers 91 playbooks on a tenant
    with more; ``GET /playbook/<id>`` answers the one asked for, tasks and all.
    """

    def get(self, path: str) -> dict:
        data, _status, _headers = self._client.generic_request(
            path, "GET", response_type="object", _request_timeout=self.timeout
        )
        if isinstance(data, str):
            data = json.loads(data)
        return data if isinstance(data, dict) else {}

    def playbook(self, playbook_id: str) -> dict:
        return self.get(f"/playbook/{urllib.parse.quote(playbook_id, safe='')}")


def script_refs(playbook: dict) -> set[str]:
    """The automations a playbook's tasks call, as the tasks name them.

    A tenant-made automation is referenced by its id (a UUID), a system one
    by its name; both load by that string. ``Builtin|||x`` and
    ``integration|||command`` are not automations and are left out.
    """
    refs: set[str] = set()
    tasks = playbook.get("tasks") or {}
    for task in tasks.values() if isinstance(tasks, dict) else tasks:
        if not isinstance(task, dict):
            continue
        inner = task.get("task") or {}
        ref = str(inner.get("scriptId") or inner.get("scriptName") or inner.get("script") or "")
        if ref.strip() and "|||" not in ref:
            refs.add(ref.strip())
    return refs


def one_line(exc: BaseException) -> str:
    """The first line of what went wrong, and for a 403 what it means here."""
    text = " ".join(str(exc).split())
    if "403" in text and "not permitted" in text:
        return FORBIDDEN
    if "400" in text and ("createPlaybookErr" in text or "findAutomationErr" in text):
        return "the tenant has no such content any more (400)"
    return text.split("HTTP response body:")[0].strip()[:160]


def read_tenant(profile_name: str | None, days: int, include_packs: bool, timeout: int) -> Evidence:
    profile = load_profile(profile_name)
    print(f"tenant : {profile.public_api_url}", file=sys.stderr)
    print(f"profile: {profile.name}\n", file=sys.stderr)
    client = CortexClient(profile, timeout=timeout)
    notes: list[str] = []

    progress(f"playbooks per rule's issues, last {days} day(s)")
    result = run_query(client, PAIRS_XQL, minutes=days * 1440, limit=PAIRS_LIMIT, wait=300)
    pairs = [
        {
            "rule_id": str(row.get("rule_id") or ""),
            "playbook_id": str(row.get("playbook_id") or ""),
            "playbook_name": str(row.get("playbook_name") or ""),
            "issues": int(row.get("issues") or 0),
        }
        for row in result.rows
        if row.get("rule_id") and row.get("playbook_id")
    ]
    if result.truncated:
        notes.append(
            f"{result.matched} (rule, playbook) pairs matched and {len(result.rows)} were read; "
            "the table is partial"
        )

    progress("correlation rules")
    rules = fetch_rules(client)
    progress("alert-field catalog")
    raw_fields = client.get(FIELDS_ENDPOINT)

    reader = ContentReader(profile.name, timeout)
    playbooks: dict[str, dict] = {}
    wanted = dict.fromkeys(p["playbook_id"] for p in pairs)
    for n, playbook_id in enumerate(wanted, 1):
        progress(f"playbook {n}/{len(wanted)}")
        try:
            playbooks[playbook_id] = reader.playbook(playbook_id)
        except Exception as exc:  # noqa: BLE001 — one unreadable playbook is a note, not the end
            name = next(p["playbook_name"] for p in pairs if p["playbook_id"] == playbook_id)
            notes.append(f"playbook {name!r} could not be read: {one_line(exc)}")

    called = set().union(*(script_refs(p) for p in playbooks.values())) if playbooks else set()
    automations: dict[str, dict] = {}
    for n, ref in enumerate(sorted(called), 1):
        progress(f"automation {n}/{len(called)}")
        try:
            loaded = reader.automation(ref)
        except Exception as exc:  # noqa: BLE001
            notes.append(f"automation {ref!r} could not be read: {one_line(exc)}")
            continue
        if not loaded or not loaded.get("name"):
            notes.append(f"automation {ref!r} is called by a playbook and does not exist")
        elif include_packs or tenant_made(loaded):
            automations[ref] = loaded
    print(file=sys.stderr)
    return Evidence(
        tenant=profile.public_api_url,
        days=days,
        read_at=datetime.now(UTC).isoformat(timespec="seconds"),
        pairs=pairs,
        rules=rules,
        raw_fields=raw_fields if isinstance(raw_fields, list) else [],
        playbooks=playbooks,
        automations=automations,
        notes=notes,
        cost=result.cost,
    )


def safe_dir(raw: str) -> Path:
    out = Path(raw).expanduser().resolve()
    repo = Path(__file__).resolve().parent.parent
    if out == repo or repo in out.parents:
        raise SystemExit(
            f"refusing to write tenant content inside the repository ({out}).\n"
            f"  Playbooks and rules name real assets. Use {DEFAULT_OUT}"
        )
    out.mkdir(parents=True, exist_ok=True)
    out.chmod(0o700)
    return out


def save(evidence: Evidence, out: Path) -> Path:
    path = out / "demand.json"
    path.write_text(json.dumps(evidence.to_json(), indent=1, default=str), encoding="utf-8")
    os.chmod(path, 0o600)
    return path


def load(source: Path) -> Evidence:
    path = source.expanduser() / "demand.json"
    if not path.is_file():
        raise SystemExit(f"{path}: not found; --save-dir writes it")
    return Evidence.from_json(json.loads(path.read_text(encoding="utf-8")))


# --------------------------------------------------------------------------
# what each rule's playbooks read


@dataclass
class Reader:
    """One playbook that ran on a rule's issues."""

    playbook_id: str
    name: str
    issues: int


@dataclass
class Demand:
    """One field, as read by the playbooks that ran on one rule's issues."""

    name: str  # canonical machine name
    readers: dict[str, int] = field(default_factory=dict)  # playbook name -> issues
    writers: set[str] = field(default_factory=set)  # content that sets it

    @property
    def issues(self) -> int:
        return max(self.readers.values(), default=0)

    def text(self) -> str:
        """``read by A (12 issues), B (3) and 2 more; also set by C``."""
        ordered = sorted(self.readers.items(), key=lambda kv: (-kv[1], kv[0]))
        named = [
            f"{name} ({issues} issue{'s' if issues != 1 else ''})"
            for name, issues in ordered[:NAMED_READERS]
        ]
        more = len(ordered) - NAMED_READERS
        text = "read by " + ", ".join(named) + (f" and {more} more" if more > 0 else "")
        if self.writers:
            text += "; also set by " + ", ".join(sorted(self.writers))
        return text


@dataclass
class RuleDemand:
    rule: dict
    readers: list[Reader]
    fields: dict[str, Demand]  # canonical name -> demand
    platform: dict[str, Demand]  # read, and filled by the platform from the rule itself
    unknown: dict[str, Demand]  # read, and not a field of this tenant
    unread: list[Reader]  # ran, and could not be read

    @property
    def issues(self) -> int:
        return max((r.issues for r in self.readers), default=0)


def bulk_readers(evidence: Evidence, bulk: int = BULK_READS) -> dict[str, int]:
    """Automations that read fields wholesale: name -> how many."""
    found = {}
    for automation in evidence.automations.values():
        usage = automation_usage(automation)
        if len(usage.reads) > bulk:
            found[usage.name] = len(usage.reads)
    return found


def usage_of(evidence: Evidence, bulk: int = BULK_READS) -> dict[str, tuple[Usage, list[Usage]]]:
    """Per playbook id: what it reads and sets, and the same for the automations it calls.

    An automation reading more than ``bulk`` fields serialises the alert
    rather than using a field, and is left out: see ``bulk_readers``.
    """
    found: dict[str, tuple[Usage, list[Usage]]] = {}
    scripts = {ref: automation_usage(a) for ref, a in evidence.automations.items()}
    for playbook_id, playbook in evidence.playbooks.items():
        called = [scripts[r] for r in sorted(script_refs(playbook)) if r in scripts]
        found[playbook_id] = (
            playbook_usage(playbook),
            [u for u in called if u and len(u.reads) <= bulk],
        )
    return found


def where_filled(catalog: Catalog, name: str) -> str:
    """``field`` / ``platform`` / ``unknown`` for a canonical name a playbook reads."""
    hit = catalog.fields.get(name)
    if hit is None:
        return "unknown"
    return "platform" if hit.native in RULE_FILLED else "field"


def demand(
    evidence: Evidence,
    catalog: Catalog,
    min_issues: int = 1,
    only: set[str] | None = None,
    bulk: int = BULK_READS,
) -> list[RuleDemand]:
    """What each rule's issues had read of them, most-run rule first."""
    by_rule: dict[str, dict[str, Reader]] = collections.defaultdict(dict)
    for pair in evidence.pairs:
        if pair["issues"] < min_issues or (only and pair["rule_id"] not in only):
            continue
        reader = by_rule[pair["rule_id"]].setdefault(
            pair["playbook_id"], Reader(pair["playbook_id"], pair["playbook_name"], 0)
        )
        reader.issues = max(reader.issues, pair["issues"])
    rules = {str(r.get("rule_id")): r for r in acm.alert_rules(evidence.rules)}
    usage = usage_of(evidence, bulk)

    out: list[RuleDemand] = []
    for rule_id, readers in by_rule.items():
        rule = rules.get(rule_id)
        if rule is None:
            continue
        buckets: dict[str, dict[str, Demand]] = {"field": {}, "platform": {}, "unknown": {}}
        unread: list[Reader] = []
        for reader in readers.values():
            if reader.playbook_id not in usage:
                unread.append(reader)
                continue
            own, called = usage[reader.playbook_id]
            for use in (own, *called):
                label = reader.name if use is own else f"{reader.name} → {use.name}"
                for spelling in use.reads:
                    name = catalog.canonical(spelling)
                    if name in PLATFORM_PROPERTIES or is_native(name):
                        continue
                    found = buckets[where_filled(catalog, name)].setdefault(name, Demand(name))
                    found.readers[label] = max(found.readers.get(label, 0), reader.issues)
                for spelling in use.writes:
                    name = catalog.canonical(spelling)
                    if name in buckets["field"]:
                        buckets["field"][name].writers.add(label)
        out.append(
            RuleDemand(
                rule,
                sorted(readers.values(), key=lambda r: -r.issues),
                buckets["field"],
                buckets["platform"],
                buckets["unknown"],
                sorted(unread, key=lambda r: -r.issues),
            )
        )
    return sorted(out, key=lambda d: (-d.issues, str(d.rule.get("rule_id"))))


# --------------------------------------------------------------------------
# holding each rule to what is read of it


@dataclass
class Audit:
    """The mapping audit's own machinery, primed on the tenant's rules once."""

    catalog: Catalog
    decided: dict
    undecided: dict
    fields: set[str]
    learned: dict
    families: list[dict]

    @classmethod
    def prime(cls, rules: list[dict], catalog: Catalog, convention: Path | None) -> Audit:
        overrides, _, _, families = (
            acm.load_convention(convention) if convention else (None, [], [], [])
        )
        scoped = acm.alert_rules(rules)
        votes, fields = acm.tally(scoped)
        decided, undecided = acm.decide(votes, 5, 0.8, overrides)
        fields |= {f for f, _ in decided.values()}
        return cls(catalog, decided, undecided, fields, acm.learn_expressions(scoped), families)

    def rows(self, wanted: RuleDemand) -> list[dict]:
        """CSV rows for the fields read of this rule, in the mapping audit's shape."""
        needs = acm.mandatory_fields(sorted(wanted.fields), self.catalog)
        result = acm.audit_rule(
            wanted.rule,
            self.decided,
            self.undecided,
            self.fields,
            self.catalog,
            mandatory=needs,
            learned=self.learned,
            families=self.families,
        )
        # The key a rule maps a field under: the console's, or the machine name.
        keys = {key: need for need in needs for key in (need.field, *need.also)}
        rows = []
        for row in acm.csv_rows([result], [wanted.rule]):
            need = keys.get(row["alert_field"])
            if need is None:
                continue
            asked = self.catalog.canonical(need.field if not need.also else need.also[0])
            why = wanted.fields[asked].text() if asked in wanted.fields else "read by a playbook"
            reason = row["reason"].removeprefix("mandatory; ").strip()
            row["reason"] = f"{why}; {reason}" if reason else why
            rows.append(row)
        return rows


# --------------------------------------------------------------------------
# saying it


def readers_text(readers: list[Reader], unread: set[str]) -> str:
    named = [
        f"{r.name} ({r.issues}){' [unread]' if r.playbook_id in unread else ''}"
        for r in readers[:NAMED_READERS]
    ]
    more = len(readers) - NAMED_READERS
    return ", ".join(named) + (f" and {more} more" if more > 0 else "")


def print_report(
    evidence: Evidence, demands: list[RuleDemand], rows: list[dict], bulk: int = BULK_READS
) -> None:
    by_rule: dict[str, list[dict]] = collections.defaultdict(list)
    for row in rows:
        by_rule[str(row["rule_id"])].append(row)
    seen = len({p["rule_id"] for p in evidence.pairs})
    ran = {p["playbook_id"]: p["playbook_name"] for p in evidence.pairs}
    unread = {i for i in ran if i not in evidence.playbooks}
    print(f"{evidence.days} day(s) to {evidence.read_at}: {seen} rule(s) had a playbook run")
    print(
        f"{len(ran)} playbook(s) ran; {len(evidence.playbooks)} read, calling "
        f"{len(evidence.automations)} automation(s)"
    )
    if unread:
        print(f"{len(unread)} playbook(s) could not be read; what they read is not known here:")
        for playbook_id in sorted(unread, key=lambda i: ran[i]):
            print(f"  {ran[playbook_id]}")
    for name, count in sorted(bulk_readers(evidence, bulk).items()):
        print(
            f"{name} reads {count} fields wholesale and is held against no rule "
            f"(--bulk-reads {bulk})"
        )
    print()
    gaps = 0
    unknown: dict[str, set[str]] = collections.defaultdict(set)
    for wanted in demands:
        rule = wanted.rule
        mine = by_rule.get(str(rule.get("rule_id")), [])
        status = collections.Counter(r["status"] for r in mine)
        open_ = [r for r in mine if r["status"] != "mapped"]
        gaps += bool(open_)
        for name, found in wanted.unknown.items():
            unknown[name].update(found.readers)
        print(
            f"---------- rule {rule.get('rule_id')}: {rule.get('name')} — {wanted.issues} issue(s)"
        )
        print(f"  playbooks: {readers_text(wanted.readers, unread)}")
        if wanted.platform:
            print(f"  filled by the platform: {', '.join(sorted(wanted.platform))}")
        if not wanted.fields:
            print("  reads no alert field a rule maps\n")
            continue
        summary = ", ".join(f"{n} {s}" for s, n in sorted(status.items()))
        print(f"  reads {len(wanted.fields)} field(s) a rule maps: {summary or 'none held'}")
        for row in open_:
            column = row["xql_column"] or row["recommended"]
            arrow = f" ← {column}" if column else ""
            print(f"    {row['status']:8} {row['alert_field']}{arrow}")
            print(f"             {row['reason']}")
        print()
    print(
        f"{len(demands)} rule(s) held to what their playbooks read; {gaps} with a field not mapped."
    )
    if unknown:
        print(
            "\nRead, and not a field on this tenant — a platform property, or a name nothing fills:"
        )
        for name, readers in sorted(unknown.items()):
            print(f"  {name:28} {', '.join(sorted(readers))}")
    for note in evidence.notes:
        print(f"note: {note}")


def next_steps(csv_path: Path, profile: str | None) -> None:
    where = f" --profile {profile}" if profile else ""
    print("\nMark apply on the rows to make, then in this order:")
    print(f"  python scripts/audit_correlation_mappings.py{where} --check-csv {csv_path}")
    print(f"  python scripts/sync_correlation.py --csv {csv_path} --commit")
    print(f"  python scripts/update_correlation.py --profile {acm.DEV_PROFILE} --csv {csv_path}")


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        prog="audit_field_demand",
        description="Hold each rule to the alert fields the playbooks on its issues read.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    ap.add_argument("-p", "--profile", default=None, help="tenant profile (default: default)")
    ap.add_argument("--days", type=int, default=30, help="how far back to look (default 30)")
    ap.add_argument(
        "--rule", action="append", default=[], metavar="ID", help="only this rule; repeatable"
    )
    ap.add_argument(
        "--min-issues",
        type=int,
        default=1,
        help="ignore a playbook that ran on fewer of a rule's issues than this (default 1)",
    )
    ap.add_argument(
        "--bulk-reads",
        type=int,
        default=BULK_READS,
        metavar="N",
        help=f"an automation reading more than N fields serialises the alert; not a demand "
        f"(default {BULK_READS})",
    )
    ap.add_argument(
        "--include-packs",
        action="store_true",
        help="read the automations content packs ship too, where a playbook calls them",
    )
    ap.add_argument(
        "--convention",
        type=Path,
        default=DEFAULT_CONVENTION if DEFAULT_CONVENTION.is_file() else None,
        help="column decisions and known sources, for the recommended column",
    )
    ap.add_argument("--csv", type=Path, help="the review CSV; outside the repository")
    ap.add_argument("--save-dir", metavar="DIR", help="keep what the tenant answered")
    ap.add_argument("--from-dir", metavar="DIR", help="run from a saved directory, no tenant")
    ap.add_argument("--json", action="store_true", help="the rows as JSON instead of text")
    ap.add_argument("--timeout", type=int, default=60)
    return ap


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    csv_path = acm.safe_csv_path(args.csv) if args.csv else None
    save_dir = safe_dir(args.save_dir) if args.save_dir else None

    if args.from_dir:
        evidence = load(Path(args.from_dir))
        print(
            f"from   : {args.from_dir} ({evidence.tenant}, read {evidence.read_at})\n",
            file=sys.stderr,
        )
    else:
        try:
            evidence = read_tenant(args.profile, args.days, args.include_packs, args.timeout)
        except CortexApiError as exc:
            print(f"error: HTTP {exc.status}: {(exc.body or '')[:300]}", file=sys.stderr)
            return 1
        if save_dir:
            print(f"saved: {save(evidence, save_dir)}", file=sys.stderr)

    catalog = Catalog.from_reply(evidence.raw_fields)
    demands = demand(evidence, catalog, args.min_issues, set(args.rule) or None, args.bulk_reads)
    audit = Audit.prime(evidence.rules, catalog, args.convention)
    rows = [row for wanted in demands for row in audit.rows(wanted)]

    if args.json:
        print(json.dumps(rows, indent=1))
    else:
        print_report(evidence, demands, rows, args.bulk_reads)
    if csv_path:
        acm.write_csv(csv_path, rows)
        print(f"\nCSV: {csv_path} ({len(rows)} row(s))")
        next_steps(csv_path, args.profile)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
