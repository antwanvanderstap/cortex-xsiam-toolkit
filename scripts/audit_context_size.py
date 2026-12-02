"""How big is the context each playbook builds on XSIAM, and what is it made of?

    # every issue that ran a playbook in the last three days, default profile
    python scripts/audit_context_size.py

    # a week, a random 500 of the issues, eight reads at a time
    python scripts/audit_context_size.py --days 7 --sample 500 --workers 8

    # one issue, with where its bulk sits
    python scripts/audit_context_size.py --issue 205498891

    # one row per issue for a spreadsheet; keep the measurements and rerun offline
    python scripts/audit_context_size.py --csv ~/xsiam/output/context-size.csv
    python scripts/audit_context_size.py --save-dir ~/xsiam/output/context-2026-12-02
    python scripts/audit_context_size.py --from-dir ~/xsiam/output/context-2026-12-02

Why
---
Every task output a playbook keeps lands in the issue's context, and the
context travels with the investigation: it is loaded for each task, each
script that asks for it and each analyst who opens the issue. A playbook that
keeps a whole query result, or enriches eight hundred domains and keeps every
Whois record, builds megabytes where its neighbours build kilobytes. Nothing in
the console shows this; the size has to be measured.

What it reads
-------------
* ``playbook_runs`` by XQL (a little quota) — the issues that had a top-level
  playbook run in the window, with that playbook's name and final status. The
  window is read in six-hour slices, and a slice that matches more rows than a
  fetch brings is halved until it fits, so no issue is dropped.
* ``POST /investigation/<issue id>/context`` with ``{"query": "${.}"}`` — the
  whole context of one issue, one request per issue, ``--workers`` at a time.
  Read-only and no quota, but it is one request per issue against the tenant:
  a week on PROD is about ten thousand. ``--sample`` reads a random subset.

What it measures
----------------
Size is the context serialised as compact JSON, in bytes. That is not the
tenant's own storage figure, which is not exposed, but it ranks issues and
keys the same way. For each issue: the total, every top-level key's size, and
the nested paths that hold at least a tenth of the total (so
``subplaybook-40.PaloAltoNetworksXQL.GenericQuery`` rather than only
``subplaybook-40``). The context itself is not kept, only sizes and key names.

What it shows
-------------
The distribution; the largest issues; playbooks ranked by median size with the
keys that weigh most in each; the heaviest keys over everything; and where the
bulk sits inside the largest issues. ``subplaybook-N`` is a sub-playbook's
private context, numbered by task within its parent, so the same number under
two playbooks is two different things.

An issue's context is whatever every playbook and analyst command on it has
left there; it is attributed to the top-level playbook that ran. Nothing here
decides what is too big: the tables are the evidence.

Outputs hold playbook and context key names, so ``--csv`` and ``--save-dir``
are refused inside the repository and written owner-only. Nothing is written
to the tenant.
"""

from __future__ import annotations

import argparse
import collections
import csv
import json
import os
import random
import statistics
import sys
import threading
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from xsoar_dev.client import CortexClient, xsoar_client  # noqa: E402
from xsoar_dev.config import load_profile  # noqa: E402
from xsoar_dev.xql import XqlError, run_query  # noqa: E402

DEFAULT_OUT = "~/xsiam/output"
SAVED = "context_size.json"

HOUR = 3_600_000

# The window is listed in slices of this many hours; a slice that does not fit
# in one fetch is halved, down to MIN_SLICE.
SLICE_HOURS = 6
MIN_SLICE = 60_000

# Rows one listing query fetches.
LIMIT = 1000

# A nested path is reported when it holds at least this share of the issue's
# context, and is followed this many levels down.
HEAVY_SHARE = 0.10
HEAVY_DEPTH = 5

# List items examined per list when looking for heavy paths.
LIST_ITEMS = 50

# Size bands of the distribution, upper bounds in bytes.
BANDS = (
    (3, "empty"),
    (10_000, "under 10 KB"),
    (50_000, "10-50 KB"),
    (100_000, "50-100 KB"),
    (500_000, "100-500 KB"),
    (1_000_000, "500 KB-1 MB"),
    (10_000_000, "1-10 MB"),
    (float("inf"), "over 10 MB"),
)

# Keys named per playbook and per issue in the tables.
TOP_KEYS = 3

# Playbooks with fewer measured issues than this are left out of the ranking.
MIN_ISSUES = 3


@dataclass
class Measured:
    """One issue's context, as sizes: the total, its keys, and where the bulk sits."""

    issue: str
    playbook: str
    status: str
    size: int = 0
    keys: list[tuple[str, int]] = field(default_factory=list)  # top-level key, bytes
    heavy: list[tuple[str, int, str]] = field(default_factory=list)  # path, bytes, shape
    error: str = ""

    def to_json(self) -> dict:
        return {
            "issue": self.issue,
            "playbook": self.playbook,
            "status": self.status,
            "size": self.size,
            "keys": [list(k) for k in self.keys],
            "heavy": [list(h) for h in self.heavy],
            "error": self.error,
        }

    @classmethod
    def from_json(cls, data: dict) -> Measured:
        return cls(
            issue=str(data.get("issue") or ""),
            playbook=str(data.get("playbook") or ""),
            status=str(data.get("status") or ""),
            size=int(data.get("size") or 0),
            keys=[(str(k), int(s)) for k, s in data.get("keys") or []],
            heavy=[(str(p), int(s), str(shape)) for p, s, shape in data.get("heavy") or []],
            error=str(data.get("error") or ""),
        )


@dataclass
class Evidence:
    """What was measured, enough to rerun the analysis without the tenant."""

    tenant: str
    days: int
    read_at: str
    listed: int  # issues with a top-level run in the window
    issues: list[Measured]
    cost: float = 0.0

    @property
    def measured(self) -> list[Measured]:
        return [m for m in self.issues if not m.error]

    @property
    def failed(self) -> list[Measured]:
        return [m for m in self.issues if m.error]

    def to_json(self) -> dict:
        return {
            "tenant": self.tenant,
            "days": self.days,
            "read_at": self.read_at,
            "listed": self.listed,
            "issues": [m.to_json() for m in self.issues],
            "cost": self.cost,
        }

    @classmethod
    def from_json(cls, data: dict) -> Evidence:
        return cls(
            tenant=str(data.get("tenant") or ""),
            days=int(data.get("days") or 0),
            read_at=str(data.get("read_at") or ""),
            listed=int(data.get("listed") or 0),
            issues=[Measured.from_json(m) for m in data.get("issues") or []],
            cost=float(data.get("cost") or 0.0),
        )


# --------------------------------------------------------------------------
# measuring


def size_of(value: object) -> int:
    """Bytes of ``value`` as compact JSON: the yardstick every figure here uses."""
    return len(json.dumps(value, separators=(",", ":"), ensure_ascii=False).encode("utf-8"))


def shape_of(value: object) -> str:
    if isinstance(value, dict):
        return f"dict[{len(value)}]"
    if isinstance(value, list):
        return f"list[{len(value)}]"
    return type(value).__name__


def heavy_paths(context: object, total: int) -> list[tuple[str, int, str]]:
    """The nested paths holding at least HEAVY_SHARE of ``total``, largest first.

    A dict is followed key by key. A list is reported as one path, and its
    items are followed as ``path[]`` only when a single item is heavy on its
    own; otherwise the list is heavy by count, which its shape already says.
    """
    floor = max(1, int(total * HEAVY_SHARE))
    found: list[tuple[str, int, str]] = []

    def walk(value: object, path: str, depth: int) -> None:
        if depth > HEAVY_DEPTH:
            return
        if isinstance(value, dict):
            children = [
                (f"{path}.{key}" if path else str(key), child) for key, child in value.items()
            ]
        elif isinstance(value, list):
            children = [(f"{path}[{i}]", child) for i, child in enumerate(value[:LIST_ITEMS])]
        else:
            return
        for child_path, child in children:
            if not isinstance(child, (dict, list, str)):
                continue
            size = size_of(child)
            if size < floor:
                continue
            found.append((child_path, size, shape_of(child)))
            walk(child, child_path, depth + 1)

    walk(context, "", 1)
    return sorted(found, key=lambda item: (-item[1], item[0]))


def measure(issue: str, playbook: str, status: str, context: object) -> Measured:
    """Turn one issue's context into its sizes; the context is not kept."""
    measured = Measured(issue=issue, playbook=playbook, status=status)
    measured.size = size_of(context)
    if isinstance(context, dict):
        measured.keys = sorted(
            ((str(key), size_of(value)) for key, value in context.items()),
            key=lambda item: (-item[1], item[0]),
        )
        measured.heavy = heavy_paths(context, measured.size)
    return measured


# --------------------------------------------------------------------------
# reading


def progress(message: str) -> None:
    if sys.stderr.isatty():
        print(f"  … {message}", file=sys.stderr, flush=True)


Lister = Callable[[int, int], tuple[list[dict], bool]]


def list_issues(lister: Lister, start: int, end: int) -> dict[str, dict]:
    """Every issue with a top-level run between ``start`` and ``end`` (epoch ms).

    ``lister(lo, hi)`` answers the rows of one slice and whether the tenant
    matched more than it returned. A slice that did not fit is halved; one that
    still does not fit at MIN_SLICE is taken as it came, with a warning.
    """
    issues: dict[str, dict] = {}
    todo = [(lo, min(lo + SLICE_HOURS * HOUR, end)) for lo in range(start, end, SLICE_HOURS * HOUR)]
    while todo:
        lo, hi = todo.pop()
        rows, truncated = lister(lo, hi)
        if truncated and hi - lo > MIN_SLICE:
            mid = (lo + hi) // 2
            todo += [(lo, mid), (mid, hi)]
            continue
        if truncated:
            print(
                f"warning: more than {LIMIT} issues ran a playbook within one minute; "
                "some are not listed.",
                file=sys.stderr,
            )
        for row in rows:
            issues.setdefault(str(row.get("entity_id")), row)
    return issues


def tenant_lister(client: CortexClient, spent: list[float]) -> Lister:
    def lister(lo: int, hi: int) -> tuple[list[dict], bool]:
        result = run_query(
            client,
            "dataset = playbook_runs | filter is_sub_playbook = false "
            "| sort desc _time | dedup entity_id "
            "| fields entity_id, playbook_name, playbook_status",
            minutes=0,
            limit=LIMIT,
            wait=300,
            window=(lo, hi),
        )
        spent.append(result.cost)
        return result.rows, result.truncated

    return lister


def context_reader(profile_name: str | None, timeout: int) -> Callable[[str], object]:
    """A function reading one issue's whole context; one client per thread."""
    local = threading.local()

    def read(issue: str) -> object:
        if not hasattr(local, "client"):
            local.client = xsoar_client(profile_name)
        reply = local.client.generic_request(
            f"/investigation/{issue}/context",
            "POST",
            body={"query": "${.}"},
            response_type="object",
            _request_timeout=timeout,
        )
        return reply[0] if isinstance(reply, tuple) else reply

    return read


def measure_all(
    issues: dict[str, dict], read: Callable[[str], object], workers: int
) -> list[Measured]:
    """Read and measure each issue; a read that fails twice is recorded, not raised."""
    lock = threading.Lock()
    done = [0]

    def one(item: tuple[str, dict]) -> Measured:
        issue, row = item
        playbook = str(row.get("playbook_name") or "")
        status = str(row.get("playbook_status") or "")
        result = Measured(issue=issue, playbook=playbook, status=status)
        for attempt in (1, 2):
            try:
                result = measure(issue, playbook, status, read(issue) or {})
                break
            except Exception as exc:  # noqa: BLE001 - one unreadable issue must not end the audit
                body = getattr(exc, "body", None) or str(exc)
                result.error = " ".join(f"{getattr(exc, 'status', '')} {body}".split())[:200]
                if attempt == 1:
                    time.sleep(1)
        with lock:
            done[0] += 1
            if done[0] % 100 == 0:
                progress(f"{done[0]} of {len(issues)} contexts")
        return result

    with ThreadPoolExecutor(max(1, workers)) as pool:
        return list(pool.map(one, issues.items()))


def read_tenant(args: argparse.Namespace) -> Evidence:
    profile = load_profile(args.profile)
    print(f"tenant : {profile.public_api_url}", file=sys.stderr)
    print(f"profile: {profile.name}\n", file=sys.stderr)
    spent: list[float] = []
    if args.issue:
        issues = {str(i): {"playbook_name": "", "playbook_status": ""} for i in args.issue}
        listed = len(issues)
    else:
        client = CortexClient(profile, timeout=args.timeout)
        end = int(time.time() * 1000)
        progress(f"issues with a top-level playbook run in {args.days} day(s)")
        issues = list_issues(tenant_lister(client, spent), end - args.days * 24 * HOUR, end)
        listed = len(issues)
        if args.sample and args.sample < listed:
            chosen = random.Random(args.seed).sample(sorted(issues), args.sample)
            issues = {issue: issues[issue] for issue in chosen}
    print(f"reading {len(issues)} of {listed} contexts, {args.workers} at a time", file=sys.stderr)
    measured = measure_all(issues, context_reader(args.profile, args.timeout), args.workers)
    return Evidence(
        tenant=profile.public_api_url,
        days=0 if args.issue else args.days,
        read_at=datetime.now(UTC).isoformat(timespec="seconds"),
        listed=listed,
        issues=measured,
        cost=round(sum(spent), 4),
    )


# --------------------------------------------------------------------------
# the analysis, offline


def human(size: float) -> str:
    if size >= 1_000_000:
        return f"{size / 1_000_000:.1f} MB"
    if size >= 1_000:
        return f"{size / 1_000:.0f} KB"
    return f"{size:.0f} B"


def percentile(sizes: list[int], share: float) -> int:
    """The value at ``share`` of a sorted list (nearest rank); 0 for none."""
    if not sizes:
        return 0
    return sizes[min(len(sizes) - 1, int(share * len(sizes)))]


def distribution(measured: list[Measured]) -> list[tuple[str, int, int]]:
    """Per size band: its label, how many issues, and the bytes they hold."""
    rows = []
    floor = 0.0
    for ceiling, label in BANDS:
        inside = [m.size for m in measured if floor <= m.size < ceiling]
        rows.append((label, len(inside), sum(inside)))
        floor = ceiling
    return rows


def key_weights(measured: list[Measured]) -> list[tuple[str, int, int]]:
    """Each top-level key: total bytes and how many issues carry it, heaviest first."""
    total: collections.Counter = collections.Counter()
    seen: collections.Counter = collections.Counter()
    for item in measured:
        for key, size in item.keys:
            total[key] += size
            seen[key] += 1
    return [(key, size, seen[key]) for key, size in total.most_common()]


@dataclass
class PlaybookSize:
    playbook: str
    issues: int
    median: int
    p90: int
    largest: int
    total: int
    keys: list[tuple[str, int, int]]


def by_playbook(measured: list[Measured]) -> list[PlaybookSize]:
    """Playbooks by median context size, largest first."""
    groups: dict[str, list[Measured]] = collections.defaultdict(list)
    for item in measured:
        groups[item.playbook or "(none)"].append(item)
    rows = []
    for playbook, items in groups.items():
        sizes = sorted(m.size for m in items)
        rows.append(
            PlaybookSize(
                playbook=playbook,
                issues=len(items),
                median=int(statistics.median(sizes)),
                p90=percentile(sizes, 0.9),
                largest=sizes[-1],
                total=sum(sizes),
                keys=key_weights(items)[:TOP_KEYS],
            )
        )
    return sorted(rows, key=lambda row: (-row.median, row.playbook))


def bulk_path(item: Measured) -> str:
    """The deepest heavy path under the issue's largest key: where its bulk ends up."""
    if not item.heavy:
        return ""
    top = item.heavy[0][0]
    under = [
        path for path, _, _ in item.heavy if path == top or path.startswith((top + ".", top + "["))
    ]
    return max(under, key=lambda path: (path.count(".") + path.count("["), path))


def key_shares(item: Measured, limit: int = TOP_KEYS) -> str:
    if not item.size:
        return ""
    return ", ".join(f"{key} {100 * size // item.size}%" for key, size in item.keys[:limit])


def report(evidence: Evidence, top: int, drill: int) -> None:
    measured = evidence.measured
    window = f"{evidence.days} day(s)" if evidence.days else "named issues"
    print(f"Context size on {evidence.tenant}, {window}, read {evidence.read_at}")
    print(
        f"{evidence.listed} issues listed, {len(measured)} measured, "
        f"{len(evidence.failed)} unreadable; quota spent {evidence.cost}"
    )
    if not measured:
        return
    sizes = sorted(m.size for m in measured)
    print(
        f"total {human(sum(sizes))} | median {human(percentile(sizes, 0.5))} | "
        f"p90 {human(percentile(sizes, 0.9))} | p99 {human(percentile(sizes, 0.99))} | "
        f"largest {human(sizes[-1])}"
    )

    print("\nDistribution")
    for label, count, held in distribution(measured):
        print(f"  {label:<12} {count:>6} issues  {human(held):>9}")

    ranked = sorted(measured, key=lambda m: (-m.size, m.issue))
    print(f"\nLargest {min(top, len(ranked))} issues")
    for item in ranked[:top]:
        print(
            f"  {human(item.size):>9}  {item.issue:<10} {item.playbook[:44]:<44} "
            f"{item.status:<9} {key_shares(item)}"
        )

    rows = [row for row in by_playbook(measured) if row.issues >= MIN_ISSUES]
    if rows:
        print(f"\nBy playbook ({MIN_ISSUES} or more issues), by median")
        print(f"  {'issues':>6} {'median':>9} {'p90':>9} {'largest':>9} {'total':>9}  playbook")
        for row in rows:
            names = ", ".join(key for key, _, _ in row.keys)
            print(
                f"  {row.issues:>6} {human(row.median):>9} {human(row.p90):>9} "
                f"{human(row.largest):>9} {human(row.total):>9}  {row.playbook[:48]:<48} {names}"
            )

    print("\nHeaviest keys")
    for key, size, seen in key_weights(measured)[:top]:
        print(f"  {human(size):>9}  in {seen:>5} issues  {key}")

    if drill:
        print(f"\nWhere the bulk sits, largest {min(drill, len(ranked))} issues")
        for item in ranked[:drill]:
            print(f"  {item.issue}  {human(item.size)}  {item.playbook}")
            for path, size, shape in item.heavy:
                print(f"    {human(size):>9}  {path}  ({shape})")

    if evidence.failed:
        reasons = collections.Counter(m.error for m in evidence.failed)
        print("\nUnreadable")
        for reason, count in reasons.most_common(5):
            print(f"  {count:>5}  {reason}")


def csv_rows(evidence: Evidence) -> list[dict]:
    rows = []
    for item in sorted(evidence.issues, key=lambda m: (-m.size, m.issue)):
        rows.append(
            {
                "issue": item.issue,
                "playbook": item.playbook,
                "status": item.status,
                "bytes": item.size,
                "keys": len(item.keys),
                "largest_key": item.keys[0][0] if item.keys else "",
                "largest_key_bytes": item.keys[0][1] if item.keys else 0,
                "heaviest_path": bulk_path(item),
                "error": item.error,
            }
        )
    return rows


# --------------------------------------------------------------------------
# output


def safe_path(raw: Path) -> Path:
    out = raw.expanduser().resolve()
    repo = Path(__file__).resolve().parent.parent
    if out == repo or repo in out.parents:
        raise SystemExit(
            f"refusing to write tenant data inside the repository ({out}). "
            f"Playbook and context key names are tenant data; use {DEFAULT_OUT}"
        )
    out.parent.mkdir(parents=True, exist_ok=True)
    return out


def private(path: Path) -> None:
    os.chmod(path, 0o600)


def write_csv(path: Path, evidence: Evidence) -> None:
    rows = csv_rows(evidence)
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(rows[0]) if rows else ["issue"])
        writer.writeheader()
        writer.writerows(rows)
    private(path)


def save(evidence: Evidence, out: Path) -> Path:
    out.mkdir(parents=True, exist_ok=True)
    out.chmod(0o700)
    path = out / SAVED
    path.write_text(json.dumps(evidence.to_json(), indent=1), encoding="utf-8")
    private(path)
    return path


def load(source: Path) -> Evidence:
    path = source.expanduser()
    if path.is_dir():
        path = path / SAVED
    return Evidence.from_json(json.loads(path.read_text(encoding="utf-8")))


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        description="How big the context each playbook builds on XSIAM is, and what it is made of.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    ap.add_argument("--profile", default=None, help="credentials.yaml profile (default: default)")
    ap.add_argument("--days", type=int, default=3, help="how far back to read (default 3)")
    ap.add_argument(
        "--issue",
        action="append",
        metavar="ID",
        help="measure this issue instead of a window; repeatable",
    )
    ap.add_argument(
        "--sample",
        type=int,
        default=0,
        metavar="N",
        help="read a random N of the window's issues instead of all",
    )
    ap.add_argument("--seed", type=int, default=None, help="make --sample repeatable")
    ap.add_argument(
        "--workers", type=int, default=4, metavar="N", help="contexts read at a time (default 4)"
    )
    ap.add_argument(
        "--top", type=int, default=20, metavar="N", help="rows in the largest lists (default 20)"
    )
    ap.add_argument(
        "--drill",
        type=int,
        default=5,
        metavar="N",
        help="show where the bulk sits inside the N largest issues (default 5; 0 off)",
    )
    ap.add_argument(
        "--from-dir",
        type=Path,
        metavar="DIR",
        help="rerun the analysis from a --save-dir, no tenant",
    )
    out = ap.add_argument_group("output (outside the repository)")
    out.add_argument("--csv", type=Path, metavar="PATH", help="one row per issue")
    out.add_argument("--json", action="store_true", help="print the measurements as JSON")
    out.add_argument("--save-dir", type=Path, metavar="DIR", help="keep the measurements")
    ap.add_argument("--timeout", type=int, default=120)
    return ap


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.csv:
        safe_path(args.csv)
    try:
        evidence = load(args.from_dir) if args.from_dir else read_tenant(args)
    except XqlError as exc:
        print(f"✗ the tenant refused a query: {exc}", file=sys.stderr)
        return 1
    if args.save_dir:
        print(f"saved: {save(evidence, safe_path(args.save_dir / 'x').parent)}", file=sys.stderr)
    if args.json:
        print(json.dumps(evidence.to_json(), indent=1))
    else:
        report(evidence, args.top, 1 if args.issue and not args.drill else args.drill)
    if args.csv:
        write_csv(safe_path(args.csv), evidence)
        print(f"\nwrote {safe_path(args.csv)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
