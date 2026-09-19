"""Which datasets are modelled into XDM, and which universal fields carry values.

    # every dataset an alert-generating correlation rule reads, over the last day
    python scripts/xdm_coverage.py --convention config/correlation_convention.yaml

    # named datasets, a wider window, a bigger sample
    python scripts/xdm_coverage.py --convention config/correlation_convention.yaml \
        --dataset okta_sso_raw --dataset ibm_guardium_raw --since 7d --sample 500

    # what it would run, and nothing else
    python scripts/xdm_coverage.py --convention config/correlation_convention.yaml --plan

Why
---
A correlation rule written on ``dataset = okta_sso_raw`` speaks Okta:
``actor -> alternateId``, ``client -> ipAddress``. One written on
``datamodel dataset = okta_sso_raw`` speaks XDM, and so does every other rule on
every other vendor: the user is ``xdm.source.user.username`` and the address is
``xdm.source.ipv4`` whoever sent the log. That is what makes one mapping table
— *User name <- xdm.source.user.username* — hold for every rule on the tenant,
and it is the only thing that does.

It holds only where a modeling rule fills the field in. A dataset can be
modelled and still leave ``xdm.source.user.username`` empty, and a rule moved
onto the datamodel for the sake of a field that is never populated has gained
nothing and lost its vendor fields. So this measures, per dataset and per field,
before anything is recommended: the file it writes is what
``audit_correlation_mappings.py --xdm-coverage`` reads.

What it reports
---------------
For each dataset, one of:

* **modelled** — the datamodel returned rows. Each universal field is given as
  the share of sampled rows in which it held a value. A share is of a sample of
  the newest rows, not of the dataset; it says "populated" or "not", not how
  often.
* **not modelled** — the dataset has rows in the window and the datamodel
  returned none. It needs a modeling rule: ``scripts/new_modeling_rule.py``.
* **no data** — nothing in the window either way. Widen ``--since``.

The universal fields are the XDM paths in the convention file's ``sources:``
entry matching ``datamodel:*`` — the same table the audit recommends from.

Cost
----
Every dataset is one datamodel query, and a second small one only where the
first came back empty. It **spends XQL quota** and says how much, per dataset
and in total; ``--plan`` lists the queries and sends none. Each query is polled
to completion, so sixty datasets is tens of minutes.
"""

from __future__ import annotations

import argparse
import collections
import json
import sys
from datetime import datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from audit_correlation_mappings import alert_rules, load_convention, source_of  # noqa: E402
from search_logs import DATASET_NAME, describe_window, millis, window  # noqa: E402
from update_correlation import fetch_rules  # noqa: E402

from xsoar_dev.client import CortexClient  # noqa: E402
from xsoar_dev.config import load_profile  # noqa: E402
from xsoar_dev.xql import XqlError, run_query  # noqa: E402

DEFAULT_OUT = Path.home() / "xsiam" / "output" / "xdm_coverage.json"

MODELLED, NOT_MODELLED, NO_DATA, FAILED = "modelled", "not modelled", "no data", "failed"


def universal_fields(families: list[dict]) -> dict[str, str]:
    """``{mandatory field label: xdm path}`` from the convention's datamodel entry."""
    for family in families:
        if any(m.lower().startswith("datamodel:") for m in family["match"]):
            return {
                label: str(path)
                for label, path in family["columns"].items()
                if str(path).startswith("xdm.")
            }
    return {}


def datasets_rules_read(rules: list[dict]) -> collections.Counter:
    """Raw datasets the alert-generating rules read, with how many rules read each."""
    read: collections.Counter = collections.Counter()
    for rule in alert_rules(rules):
        kind, name = source_of(rule.get("xql_query") or "")
        if kind in ("dataset", "datamodel") and DATASET_NAME.match(name) and name != "xdr_data":
            read[name] += 1
    return read


def coverage_query(dataset: str, paths: list[str], sample: int) -> str:
    return f"datamodel dataset = {dataset}\n| fields {', '.join(paths)}\n| limit {sample}"


def has_value(value: object) -> bool:
    return value not in (None, "", [], {})


def populated(rows: list[dict], paths: list[str]) -> dict[str, float]:
    """Share of ``rows`` in which each path held a value; absent paths are 0."""
    if not rows:
        return dict.fromkeys(paths, 0.0)
    return {p: round(sum(has_value(r.get(p)) for r in rows) / len(rows), 3) for p in paths}


def measure(client, dataset: str, paths: list[str], frame: tuple[int, int], args) -> dict:
    """One dataset's state, the share of rows filling each path, and what it cost."""
    cost = 0.0
    try:
        result = run_query(
            client,
            coverage_query(dataset, paths, args.sample),
            minutes=0,
            limit=args.sample,
            wait=args.wait,
            window=frame,
        )
        cost += result.cost
        if result.rows:
            return {
                "state": MODELLED,
                "sampled": len(result.rows),
                "populated": populated(result.rows, paths),
                "cost": cost,
            }
        raw = run_query(
            client,
            f"dataset = {dataset} | limit 1",
            minutes=0,
            limit=1,
            wait=args.wait,
            window=frame,
        )
        cost += raw.cost
        state = NOT_MODELLED if raw.rows else NO_DATA
        return {"state": state, "sampled": 0, "populated": populated([], paths), "cost": cost}
    except XqlError as exc:
        return {
            "state": FAILED,
            "error": str(exc)[:300],
            "sampled": 0,
            "populated": {},
            "cost": cost,
        }


def print_line(dataset: str, rules: int, found: dict, labels: dict[str, str]) -> None:
    if found["state"] != MODELLED:
        detail = found.get("error") or {
            NOT_MODELLED: "has rows, the datamodel has none — needs a modeling rule",
            NO_DATA: "nothing in the window; widen --since",
        }.get(found["state"], "")
        print(f"  {dataset:40} {rules:>3} rule(s)  {found['state'].upper():13} {detail}")
        return
    filled = [label for label, path in labels.items() if found["populated"].get(path, 0) > 0]
    empty = [label for label in labels if label not in filled]
    print(f"  {dataset:40} {rules:>3} rule(s)  MODELLED      has: {', '.join(filled) or '—'}")
    if empty:
        print(f"  {'':40} {'':11}  {'':13} lacks: {', '.join(empty)}")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        prog="xdm_coverage",
        description="Measure which datasets are modelled into XDM and which universal fields fill.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    ap.add_argument("--profile", default=None, help="credentials.yaml profile (default: default)")
    ap.add_argument(
        "--convention", type=Path, required=True, help="the convention file naming the XDM fields"
    )
    ap.add_argument(
        "--dataset",
        action="append",
        default=[],
        metavar="NAME",
        help="measure this dataset; repeatable (default: every dataset an alert rule reads)",
    )
    ap.add_argument("--since", default="24h", metavar="WHEN", help="window start (default: 24h)")
    ap.add_argument("--until", default=None, metavar="WHEN", help="window end (default: now)")
    ap.add_argument("--sample", type=int, default=200, metavar="N", help="newest rows to sample")
    ap.add_argument("--out", type=Path, default=DEFAULT_OUT, help=f"default: {DEFAULT_OUT}")
    ap.add_argument("--plan", action="store_true", help="list the queries and send nothing")
    ap.add_argument("--wait", type=int, default=300, metavar="SECS", help="how long to poll each")
    ap.add_argument("--timeout", type=int, default=120, help="seconds to wait on each request")
    args = ap.parse_args(argv)

    labels = universal_fields(load_convention(args.convention).sources)
    if not labels:
        ap.error(f"{args.convention} has no sources: entry matching datamodel:* with xdm. paths")
    paths = list(dict.fromkeys(labels.values()))
    start, end = window(args.since, args.until)

    profile = load_profile(args.profile)
    client = CortexClient(profile, timeout=args.timeout)
    print(f"tenant : {profile.public_api_url}")
    print(f"  {describe_window(start, end)}\n")

    if args.dataset:
        bad = [d for d in args.dataset if not DATASET_NAME.match(d)]
        if bad:
            ap.error(f"not a dataset name: {', '.join(bad)}")
        read = collections.Counter(dict.fromkeys(args.dataset, 0))
    else:
        read = datasets_rules_read(fetch_rules(client))
    ordered = [name for name, _ in read.most_common()]
    print(f"{len(ordered)} dataset(s), {len(paths)} XDM field(s): {', '.join(paths)}\n")

    if args.plan:
        for name in ordered:
            print(f"  {name}  ({read[name]} rule(s))")
        print(
            f"\n{coverage_query('<dataset>', paths, args.sample)}\n\nPlan only. Nothing was sent."
        )
        return 0

    found: dict[str, dict] = {}
    spent = 0.0
    for name in ordered:
        found[name] = {
            "rules": read[name],
            **measure(client, name, paths, (millis(start), millis(end)), args),
        }
        spent += found[name]["cost"]
        print_line(name, read[name], found[name], labels)

    states = collections.Counter(entry["state"] for entry in found.values())
    print(f"\n{', '.join(f'{n} {state}' for state, n in states.most_common())}")
    print(f"quota spent: {spent:.4f}")

    out = args.out.expanduser().resolve()
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(
        json.dumps(
            {
                "generated": datetime.now().astimezone().isoformat(timespec="seconds"),
                "tenant": profile.public_api_url,
                "window": {"from": start.isoformat(), "to": end.isoformat()},
                "fields": labels,
                "datasets": found,
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    print(f"wrote {out}\n\nFeed it to the audit: --xdm-coverage {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
