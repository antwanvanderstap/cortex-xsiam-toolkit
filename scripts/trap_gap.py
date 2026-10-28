"""Which Proofpoint TRAP incidents reached XSIAM but not XSOAR, and is either side fetching.

    # the last 3 days: both fetch instances, XSOAR's quiet stretches, the gap list
    python scripts/trap_gap.py

    # a wider window, the gap list as CSV (outside the repository)
    python scripts/trap_gap.py --days 7 --csv ~/xsiam/output/trap-gap.csv

How TRAP incidents travel
-------------------------
Proofpoint Threat Response (TRAP) is polled by a ``Proofpoint Threat Response``
integration instance. XSOAR PROD has one (incident type ``Key-Trap Alert``,
the ``proofpointtrapid`` field holds the TRAP id, the name is
``ProofPoint_TRAP - ID <n>``), and XSIAM PROD has one since the 2026-10-27
migration test (issues of the same name, source ``CORRELATION``). The two
instances poll TRAP independently; nothing flows from one tenant to the other
for these incidents. A TRAP incident is on XSOAR only if XSOAR's own instance
fetched it.

The integration's fetch keeps, per state, a ``last_fetch`` time and a
``last_fetched_incident_id``, and asks TRAP for incidents created after that
time in ``fetch_delta`` slices, state ``new``/``open`` only, up to
``fetch_limit`` per run. ``first_fetch`` is read only when ``last_fetch`` is
empty, that is on the first run after the instance's *last run is reset*;
saving the instance with a wider ``first_fetch`` changes nothing by itself.

What this shows
---------------
1. Both instances' settings (enabled, fetching, first_fetch, fetch_delta,
   fetch_limit, states, last modified), so a toggled fetch is seen at once.
2. XSOAR's Key-Trap incidents in the window, and every stretch longer than
   ``--quiet-hours`` without one: the fetch may have stalled there. For each
   stretch, the TRAP ids XSIAM saw inside it.
3. The gap list: TRAP ids XSIAM has an issue for and XSOAR has no Key-Trap
   incident for, with the XSIAM case and its status.

TRAP ids absent from *both* tenants are not reported: XSOAR normally holds
about a third of the id range (the rest never reach state new/open, or are
dropped on purpose), so an id neither side saw is no evidence of loss. Only
``--ids`` makes the id-range view explicit.

Nothing is written to either tenant. ``--csv`` holds incident names and is
refused inside the repository.
"""

from __future__ import annotations

import argparse
import csv
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from xsoar_dev.client import CortexApiError, CortexClient  # noqa: E402
from xsoar_dev.config import load_profile  # noqa: E402
from xsoar_dev.xql import XqlError, run_query  # noqa: E402

XSOAR_PROFILE = "xsoar-prod"
XSOAR_SEARCH = "/xsoar/public/v1/incidents/search"
INSTANCES = "/xsoar/public/v1/settings/integration/search"
BRAND = "Proofpoint Threat Response"
TRAP_TYPE = "Key-Trap"
TRAP_ID_FIELD = "proofpointtrapid"
NAME_PREFIX = "ProofPoint_TRAP - ID "
SETTINGS = (
    "isFetch",
    "incidentFetchInterval",
    "first_fetch",
    "fetch_delta",
    "fetch_limit",
    "states",
    "event_sources",
    "abuse_disposition",
    "incidentType",
)
PAGE = 100


class RefusedError(Exception):
    pass


def safe_csv_path(raw: Path) -> Path:
    out = raw.expanduser().resolve()
    repo = Path(__file__).resolve().parent.parent
    if repo in out.parents:
        raise RefusedError(
            f"refusing to write tenant data inside the repository ({out}).\n"
            "The rows name incidents — write outside the working tree, e.g. ~/xsiam/output/"
        )
    out.parent.mkdir(parents=True, exist_ok=True)
    return out


def progress(message: str) -> None:
    if sys.stderr.isatty():
        print(f"  … {message}", file=sys.stderr, flush=True)


def stamp(when: datetime | None) -> str:
    return when.strftime("%Y-%m-%d %H:%M") if when else "—"


def parse_iso(text: str | None) -> datetime | None:
    if not text:
        return None
    try:
        return datetime.fromisoformat(text[:19]).replace(tzinfo=UTC)
    except ValueError:
        return None


def trap_id_of(name: str | None, custom: dict | None) -> str | None:
    value = (custom or {}).get(TRAP_ID_FIELD)
    if value not in (None, ""):
        return str(value)
    if name and name.startswith(NAME_PREFIX):
        return name[len(NAME_PREFIX) :].strip()
    return None


# --------------------------------------------------------------------------- instances


def trap_instances(client: CortexClient) -> list[dict]:
    """The Proofpoint Threat Response instances on one tenant, settings flattened."""
    try:
        reply = client.post_json(INSTANCES, {"size": 500, "page": 0})
    except CortexApiError as exc:
        return [{"error": f"{exc.status}: instances unreadable"}]
    found = []
    for inst in reply.get("instances") or []:
        if inst.get("brand") != BRAND:
            continue
        data = {d.get("name"): d.get("value") for d in inst.get("data") or []}
        found.append(
            {
                "name": inst.get("name"),
                "enabled": inst.get("enabled"),
                "modified": (inst.get("modified") or "")[:19].replace("T", " "),
                **{k: data.get(k) for k in SETTINGS},
            }
        )
    return found


def print_instances(label: str, instances: list[dict]) -> None:
    print(f"\n{label}")
    if not instances:
        print("  no Proofpoint Threat Response instance")
    for inst in instances:
        if "error" in inst:
            print(f"  {inst['error']}")
            continue
        fetching = "fetching" if inst.get("isFetch") else "NOT fetching"
        enabled = "enabled" if inst.get("enabled") else "disabled"
        print(f"  {inst['name']}: {enabled}, {fetching}; last saved {inst['modified']} UTC")
        print(
            f"    every {inst.get('incidentFetchInterval')!r} min, up to"
            f" {inst.get('fetch_limit')!r} per run, in {inst.get('fetch_delta')!r} slices;"
            f" states {inst.get('states')!r}; first_fetch {inst.get('first_fetch')!r}"
        )
        print(
            f"    filters: event_sources {inst.get('event_sources')!r},"
            f" abuse_disposition {inst.get('abuse_disposition')!r};"
            f" type {inst.get('incidentType')!r}"
        )


# --------------------------------------------------------------------------- XSOAR


def xsoar_trap_incidents(xsoar: CortexClient, days: int) -> list[dict]:
    """Every Key-Trap incident created in the window: XSOAR id, TRAP id, times, status."""
    progress("XSOAR Key-Trap incidents")
    rows: list[dict] = []
    page = 0
    while True:
        reply = xsoar.post_json(
            XSOAR_SEARCH,
            {
                "filter": {
                    "query": f'type:"{TRAP_TYPE}"',
                    "period": {"by": "day", "fromValue": days},
                    "page": page,
                    "size": PAGE,
                    "sort": [{"field": "created", "asc": True}],
                }
            },
        )
        data = reply.get("data") or []
        for inc in data:
            rows.append(
                {
                    "xsoar_id": str(inc.get("id")),
                    "trap_id": trap_id_of(inc.get("name"), inc.get("CustomFields")),
                    "created": parse_iso(inc.get("created")),
                    "occurred": parse_iso(inc.get("occurred")),
                    "status": inc.get("status"),
                    "close_reason": inc.get("closeReason") or "",
                }
            )
        if len(data) < PAGE or page > 200:
            break
        page += 1
    rows.sort(key=lambda r: r["created"] or datetime.min.replace(tzinfo=UTC))
    return rows


# --------------------------------------------------------------------------- XSIAM


def xsiam_trap_issues(client: CortexClient, days: int) -> list[dict]:
    """Every ProofPoint_TRAP issue in the window, newest per TRAP id kept."""
    progress("XSIAM ProofPoint_TRAP issues (XQL)")
    xql = (
        f'dataset = alerts | filter alert_name contains "{NAME_PREFIX.strip()}" '
        "| fields alert_id, incident_id, alert_name, _time, resolution_status, severity "
        "| sort asc _time"
    )
    try:
        result = run_query(client, xql, minutes=days * 1440, limit=5000, wait=300)
    except XqlError as exc:
        print(f"warning: XSIAM query failed ({exc}); gap list is empty", file=sys.stderr)
        return []
    if result.truncated:
        print(f"warning: {result.matched} rows matched, {len(result.rows)} read", file=sys.stderr)
    rows = []
    for row in result.rows:
        trap = trap_id_of(row.get("alert_name"), None)
        if not trap:
            continue
        rows.append(
            {
                "trap_id": trap,
                "issue_id": str(row.get("alert_id")),
                "case_id": str(row.get("incident_id") or ""),
                "seen": datetime.fromtimestamp(int(row.get("_time") or 0) / 1000, tz=UTC),
                "status": row.get("resolution_status") or "",
            }
        )
    return rows


# --------------------------------------------------------------------------- report


def quiet_stretches(
    incidents: list[dict], hours: float, now: datetime
) -> list[tuple[datetime, datetime]]:
    """Stretches longer than ``hours`` between consecutive XSOAR creations, the tail included."""
    times = [r["created"] for r in incidents if r["created"]]
    stretches = []
    limit = timedelta(hours=hours)
    for earlier, later in zip(times, times[1:], strict=False):
        if later - earlier > limit:
            stretches.append((earlier, later))
    if times and now - times[-1] > limit:
        stretches.append((times[-1], now))
    return stretches


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description="TRAP incidents on XSIAM that XSOAR never fetched, and both fetch instances.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    ap.add_argument("--days", type=int, default=3, help="window, in days back from now (default 3)")
    ap.add_argument(
        "--quiet-hours",
        type=float,
        default=4,
        help="report an XSOAR stretch without a Key-Trap incident longer than this (default 4)",
    )
    ap.add_argument(
        "--ids",
        action="store_true",
        help="also list every TRAP id in the range neither tenant holds",
    )
    ap.add_argument(
        "--csv", type=Path, metavar="PATH", help="write the gap list; outside the repository"
    )
    ap.add_argument("-p", "--profile", default=None, help="XSIAM profile (default: default)")
    ap.add_argument(
        "--xsoar-profile", default=XSOAR_PROFILE, help=f"XSOAR profile (default: {XSOAR_PROFILE})"
    )
    ap.add_argument("--timeout", type=int, default=120, help="per-request timeout in seconds")
    args = ap.parse_args(argv)

    try:
        csv_path = safe_csv_path(args.csv) if args.csv else None
    except RefusedError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    xsiam_profile = load_profile(args.profile)
    xsoar_profile = load_profile(args.xsoar_profile)
    xsiam = CortexClient(xsiam_profile, timeout=args.timeout)
    xsoar = CortexClient(xsoar_profile, timeout=args.timeout)
    now = datetime.now(tz=UTC)

    print(f"XSIAM : {xsiam_profile.public_api_url}")
    print(f"XSOAR : {xsoar_profile.public_api_url}")
    print(f"window: last {args.days} day(s), to {stamp(now)} UTC")

    print_instances("XSOAR instance", trap_instances(xsoar))
    print_instances("XSIAM instance", trap_instances(xsiam))

    incidents = xsoar_trap_incidents(xsoar, args.days)
    issues = xsiam_trap_issues(xsiam, args.days)

    on_xsoar = {r["trap_id"] for r in incidents if r["trap_id"]}
    newest_issue: dict[str, dict] = {}
    for row in issues:
        newest_issue[row["trap_id"]] = row  # sorted ascending: the last wins
    on_xsiam = set(newest_issue)

    print(f"\nXSOAR Key-Trap incidents in window: {len(incidents)} ({len(on_xsoar)} TRAP ids)")
    if incidents:
        print(
            f"  first {stamp(incidents[0]['created'])}, last {stamp(incidents[-1]['created'])} UTC"
        )
    print(f"XSIAM ProofPoint_TRAP issues in window: {len(issues)} ({len(on_xsiam)} TRAP ids)")

    stretches = quiet_stretches(incidents, args.quiet_hours, now)
    print(
        f"\nXSOAR stretches without a Key-Trap incident longer than {args.quiet_hours:g} h:"
        f" {len(stretches)}"
    )
    for start, end in stretches:
        inside = sorted(
            (
                r
                for r in newest_issue.values()
                if start < r["seen"] < end and r["trap_id"] not in on_xsoar
            ),
            key=lambda r: r["seen"],
        )
        hours = (end - start).total_seconds() / 3600
        print(f"  {stamp(start)} → {stamp(end)} UTC ({hours:.1f} h)")
        if inside:
            ids = ", ".join(r["trap_id"] for r in inside)
            print(f"    XSIAM saw {len(inside)} TRAP id(s) in it that XSOAR never got: {ids}")
        else:
            print("    XSIAM saw nothing in it either (quiet, or neither side fetching)")

    gap = sorted((newest_issue[t] for t in on_xsiam - on_xsoar), key=lambda r: int(r["trap_id"]))
    print(f"\nTRAP ids on XSIAM and not on XSOAR: {len(gap)}")
    if gap:
        print(f"  {'trap_id':<8} {'xsiam_case':<11} {'seen (UTC)':<17} xsiam_status")
        for r in gap:
            print(f"  {r['trap_id']:<8} {r['case_id']:<11} {stamp(r['seen']):<17} {r['status']}")
        print(
            "\n  recovery: on XSOAR, check each id with"
            " !proofpoint-tr-get-incident incident_id=<id>;"
            "\n  an id still new/open on TRAP comes back by resetting the XSOAR instance's"
            "\n  last run with first_fetch covering the stretch; a closed id needs a Key-Trap"
            "\n  Alert incident made from that command's output. See scripts/README.md."
        )

    if args.ids and (on_xsoar or on_xsiam):
        ids = sorted(int(t) for t in on_xsoar | on_xsiam if t.isdigit())
        held = set(ids)
        neither = [i for i in range(ids[0], ids[-1] + 1) if i not in held]
        print(
            f"\nTRAP id range {ids[0]}..{ids[-1]}: {len(neither)} id(s) on neither tenant"
            " (normal: most TRAP ids never reach state new/open)"
        )

    if csv_path:
        with csv_path.open("w", newline="") as handle:
            writer = csv.writer(handle)
            writer.writerow(["trap_id", "xsiam_case", "xsiam_issue", "seen_utc", "xsiam_status"])
            for r in gap:
                writer.writerow(
                    [r["trap_id"], r["case_id"], r["issue_id"], stamp(r["seen"]), r["status"]]
                )
        print(f"\ngap list written to {csv_path}")

    return 0


if __name__ == "__main__":
    sys.exit(main())
