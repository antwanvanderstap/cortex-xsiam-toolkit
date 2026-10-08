"""Check DEV's alert-field mappings against the rules edited on PROD.

    python scripts/check_dev_mappings.py                          # every PROD edit in the log
    python scripts/check_dev_mappings.py --since 2026-09-01 --by-hand
    python scripts/check_dev_mappings.py --csv ~/xsiam/output/mapping-check.csv

PROD is the reference. Every correlation rule **edited** on PROD — per PROD's
management audit log — is listed with the alert fields it maps; its twin on DEV
(same name, as in ``compare_correlation.py``) is found, and each field PROD maps
is checked on DEV:

* **correct** — DEV maps the field to the same column.
* **different column** — DEV maps the field, to another column.
* **missing on DEV** — DEV does not map the field. Where DEV maps PROD's column
  to some other field instead, that is named: it is usually the same intent
  under another field (``action_remote_ip`` on PROD, ``action_local_ip`` on DEV).

Fields DEV maps and PROD does not are listed as *extra on DEV* — not an error
against PROD, which only says what it maps, but something to agree on.

Context shown with each rule, because each can explain a difference: who edited
PROD and when; when DEV last changed, and a flag where DEV has not changed since
the PROD edit (DEV is then expected to lag); and whether the two queries differ,
since a different query can rightly need a different column.

What counts as an edit: the audit log's ``Correlations rule edited`` events
(sub-type ``Change``). Enabling or disabling a rule changes no mapping and does
not bring a rule into scope. ``--since`` keeps edits on or after a date;
``--by-hand`` keeps edits made by a person in the console rather than by an
API key. The log reaches back about a year.

Read-only on both tenants; no quota. The page (default
``~/xsiam/output/mapping-check.html``) and ``--csv`` hold rule names and
columns and are refused inside the repository.
"""

from __future__ import annotations

import argparse
import csv
import sys
from datetime import datetime
from pathlib import Path

import requests

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from compare_correlation import (  # noqa: E402
    _id,
    fields_of,
    latest_changes,
    pair_rules,
    query_change,
    read_audit,
    safe_html_path,
    unique_rules,
    write_page,
)
from update_correlation import DEV_PROFILE, OUTPUT_DIR, fetch_rules  # noqa: E402

from xsoar_dev.alert_fields import Catalog  # noqa: E402
from xsoar_dev.client import CortexApiError, CortexClient  # noqa: E402
from xsoar_dev.config import load_profile  # noqa: E402

TEMPLATE = Path(__file__).resolve().parent / "templates" / "mapping_check.html"
TOKEN = "__CHECK_DATA__"
DEFAULT_HTML = OUTPUT_DIR / "mapping-check.html"

CSV_COLUMNS = (
    "rule_name",
    "prod_id",
    "dev_id",
    "alert_field",
    "label",
    "prod_column",
    "dev_column",
    "verdict",
    "note",
    "prod_edited",
    "prod_edited_by",
    "dev_last_change",
    "query",
)


def is_api(change: dict | None) -> bool:
    return bool(change) and change["by"].startswith("Public API")


def edited_rules(events: list[dict], since: datetime | None, by_hand: bool) -> dict[int, dict]:
    """The latest edit per PROD rule id, kept to ``--since`` and ``--by-hand``."""
    edits = [e for e in events if e.get("AUDIT_ENTITY_SUBTYPE") == "Change"]
    latest = latest_changes(edits)
    floor = since.timestamp() * 1000 if since else None
    return {
        rule_id: change
        for rule_id, change in latest.items()
        if (floor is None or change["millis"] >= floor) and not (by_hand and is_api(change))
    }


def check_fields(prod: dict, dev: dict | None) -> tuple[list[dict], list[dict]]:
    """``(checked, extra)``: each field PROD maps with its verdict on DEV, and
    the fields only DEV maps."""
    fp = fields_of(prod)
    fd = fields_of(dev) if dev else {}
    by_column = {}
    for field, column in fd.items():
        by_column.setdefault(column, []).append(field)
    checked = []
    for field in sorted(fp, key=str.casefold):
        column, on_dev = fp[field], fd.get(field)
        note = ""
        if dev is None:
            verdict = "no_dev_rule"
        elif on_dev == column:
            verdict = "correct"
        elif on_dev is not None:
            verdict = "different_column"
        else:
            verdict = "missing"
            elsewhere = [f for f in by_column.get(column, []) if f not in fp]
            if elsewhere:
                note = f"DEV maps {column} to {', '.join(elsewhere)}"
        checked.append(
            {"field": field, "prod": column, "dev": on_dev, "verdict": verdict, "note": note}
        )
    extra = [{"field": f, "dev": fd[f]} for f in sorted(fd, key=str.casefold) if f not in fp]
    return checked, extra


def public(change: dict | None) -> dict | None:
    return {k: v for k, v in change.items() if k != "millis"} if change else None


def build(
    prod_rules: list[dict],
    dev_rules: list[dict],
    edits: dict[int, dict],
    dev_changes: dict[int, dict],
) -> list[dict]:
    """One row per PROD rule in ``edits``, checked against its DEV twin."""
    rows = []
    for prod, dev in pair_rules(prod_rules, dev_rules):
        if prod is None or _id(prod) not in edits:
            continue
        edit = edits[_id(prod)]
        dev_last = dev_changes.get(_id(dev)) if dev else None
        checked, extra = check_fields(prod, dev)
        rows.append(
            {
                "name": (prod.get("name") or "").strip(),
                "prod_id": prod.get("rule_id"),
                "prod_enabled": bool(prod.get("is_enabled")),
                "edited": public(edit),
                "dev_id": dev.get("rule_id") if dev else None,
                "dev_enabled": bool(dev.get("is_enabled")) if dev else None,
                "dev_last": public(dev_last),
                # DEV last changed before PROD's edit (or never): expected to lag.
                "dev_older": bool(dev) and (not dev_last or dev_last["millis"] < edit["millis"]),
                "query": query_change(prod, dev) if dev else None,
                "fields": checked,
                "extra": extra,
            }
        )
    rows.sort(key=lambda r: r["edited"]["when"], reverse=True)
    return rows


def tally(rows: list[dict]) -> dict[str, int]:
    fields = [f for r in rows for f in r["fields"]]
    with_dev = [r for r in rows if r["dev_id"] is not None]
    return {
        "rules edited on PROD": len(rows),
        "with a DEV rule": len(with_dev),
        "every PROD field correct on DEV": sum(
            all(f["verdict"] == "correct" for f in r["fields"]) for r in with_dev
        ),
        "fields PROD maps": len(fields),
        "correct on DEV": sum(f["verdict"] == "correct" for f in fields),
        "different column on DEV": sum(f["verdict"] == "different_column" for f in fields),
        "missing on DEV": sum(f["verdict"] == "missing" for f in fields),
        "rule not on DEV": len(rows) - len(with_dev),
    }


def labels_for(rows: list[dict], catalog: Catalog | None) -> dict[str, str]:
    """The console's name for each field key, where the catalog knows it."""
    if not catalog:
        return {}
    keys = {f["field"] for r in rows for f in (*r["fields"], *r["extra"])}
    out = {}
    for key in keys:
        field = catalog.fields.get(catalog.canonical(key))
        if field and field.name and field.name != key:
            out[key] = field.name
    return out


def write_csv(path: Path, rows: list[dict], labels: dict[str, str]) -> None:
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=CSV_COLUMNS)
        writer.writeheader()
        for r in rows:
            for f in r["fields"]:
                writer.writerow(
                    {
                        "rule_name": r["name"],
                        "prod_id": r["prod_id"],
                        "dev_id": r["dev_id"] if r["dev_id"] is not None else "",
                        "alert_field": f["field"],
                        "label": labels.get(f["field"], ""),
                        "prod_column": f["prod"],
                        "dev_column": f["dev"] or "",
                        "verdict": f["verdict"],
                        "note": f["note"],
                        "prod_edited": r["edited"]["when"],
                        "prod_edited_by": r["edited"]["by"],
                        "dev_last_change": (r["dev_last"] or {}).get("when", ""),
                        "query": r["query"] or "",
                    }
                )
    path.chmod(0o600)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        prog="check_dev_mappings",
        description="Check DEV's alert-field mappings against the rules edited on PROD.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    ap.add_argument("--prod", default=None, help="PROD profile (default: default)")
    ap.add_argument("--dev", default=DEV_PROFILE, help=f"DEV profile (default: {DEV_PROFILE})")
    ap.add_argument(
        "--since",
        type=datetime.fromisoformat,
        default=None,
        metavar="YYYY-MM-DD",
        help="only PROD edits on or after this date",
    )
    ap.add_argument(
        "--by-hand", action="store_true", help="only PROD edits made in the console, not by API"
    )
    ap.add_argument(
        "--html",
        type=Path,
        default=DEFAULT_HTML,
        metavar="PATH",
        help=f"the page (default: {DEFAULT_HTML}); refused inside the repo",
    )
    ap.add_argument("--csv", type=Path, default=None, metavar="PATH", help="also one row per field")
    ap.add_argument("--timeout", type=int, default=180, help="seconds per tenant request")
    args = ap.parse_args(argv)

    html = safe_html_path(args.html)
    csv_path = safe_html_path(args.csv) if args.csv else None
    prod_profile, dev_profile = load_profile(args.prod), load_profile(args.dev)
    if prod_profile.public_api_url == dev_profile.public_api_url:
        raise SystemExit(f"--prod and --dev are the same tenant ({prod_profile.public_api_url})")
    print(f"PROD: {prod_profile.public_api_url}  ({prod_profile.name})")
    print(f"DEV : {dev_profile.public_api_url}  ({dev_profile.name})")
    prod = CortexClient(prod_profile, timeout=args.timeout)
    dev = CortexClient(dev_profile, timeout=args.timeout)
    prod_rules, dev_rules = fetch_rules(prod), fetch_rules(dev)
    print(f"read {len(unique_rules(prod_rules))} PROD and {len(unique_rules(dev_rules))} DEV rules")

    # Without PROD's log there is no scope at all, so its failure ends the run;
    # DEV's only costs the "DEV older than the edit" flag.
    prod_events, prod_cover = read_audit(prod)
    try:
        dev_events, _ = read_audit(dev)
    except (CortexApiError, requests.RequestException) as exc:
        print(f"  DEV audit log not read ({type(exc).__name__}); DEV's last change unknown")
        dev_events = []
    edits = edited_rules(prod_events, args.since, args.by_hand)
    print(f"  PROD audit log since {prod_cover['oldest']}: {len(edits)} rules edited in scope\n")

    try:
        catalog = Catalog.fetch(prod)
    except (CortexApiError, requests.RequestException):
        catalog = None  # labels are a nicety; keys are what the rules hold

    rows = build(prod_rules, dev_rules, edits, latest_changes(dev_events))
    labels = labels_for(rows, catalog)
    for key, value in tally(rows).items():
        print(f"  {value:5d}  {key}")

    scope = ["edits by hand only" if args.by_hand else "edits by anyone"]
    if args.since:
        scope.append(f"since {args.since:%Y-%m-%d}")
    write_page(
        html,
        {
            "meta": {
                "generated": datetime.now().strftime("%Y-%m-%d %H:%M"),
                "prod": prod_profile.name,
                "dev": dev_profile.name,
                "log_since": prod_cover["oldest"],
                "scope": ", ".join(scope),
            },
            "labels": labels,
            "rules": rows,
        },
        template=TEMPLATE,
        token=TOKEN,
    )
    print(f"\nwrote {html} (0600, outside the repo)")
    if csv_path:
        write_csv(csv_path, rows, labels)
        print(f"wrote {csv_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
