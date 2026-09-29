"""Run a report definition — a YAML file of XQL panels — and render it.

    python scripts/run_report.py reports/entra_service_accounts.yaml
    python scripts/run_report.py reports/entra_service_accounts.yaml --html
    python scripts/run_report.py reports/... --panel sp_activity --minutes 1440

A report is data, not code. Adding one is a new YAML file; nothing here changes.
That is the point — the next request will be for different accounts, a different
window, a different product, and none of that is a reason to write Python.

A definition looks like::

    name: Entra ID service accounts
    description: One line, shown under the title.
    minutes: 43200                  # default window for every panel
    limit: 200                      # default rows per panel
    panels:
      - id: sp_activity
        title: Service principals by last sign-in
        note: Shown under the panel, for what the numbers do not say.
        minutes: 10080              # optional, overrides the report default
        epoch_ms: [last_signin]     # columns to render as timestamps
        query: |
          dataset = msft_azure_ad_raw
          | comp max(_time) as last_signin by servicePrincipalName

On parameters
-------------
A report may carry ``params``, a mapping whose keys are substituted into every
query as ``$key``. A list becomes a quoted, comma-separated list, so a watchlist
of rule ids is written once::

    params:
      rule_ids: [VpnDevice, F5BigIpDeviceLeakingInformation]
    panels:
      - query: dataset = alerts | filter rule_id in ($rule_ids)

``build_xsiam_dashboard`` applies the same substitution, so the native widgets
carry the expanded list. A ``$name`` with no matching param is an error rather
than a query that quietly matches nothing.

On panels that are not XQL
---------------------------
A panel may carry ``api: <name>`` instead of ``query``. It is answered from a
REST endpoint rather than a dataset, costs no quota, and has no window. The
names live in ``API_PANELS`` below; today they read the Attack Surface
Management rule configuration and the Attack Surface Testing catalogue and
results, none of which a dataset carries. ``build_xsiam_dashboard``
skips them, since a native widget can only run XQL.

On cost
-------
Every panel is a query and every query spends quota. The run prints what each
panel cost and what the report cost in total, and refuses to start if the
estimated panel count exceeds ``--max-panels``. A report that quietly costs ten
times what you expected is one you stop trusting.

On the output
-------------
Results are tenant data. They print to the terminal; ``--html`` writes a
self-contained page to ``~/xsiam/output`` — outside every working tree, and
refused inside this repository — which you can open, mail, or publish.
``--pdf`` prints that page to PDF next to it, through headless Chrome, so the
PDF is the page as a browser lays it out rather than a second rendering.
"""

from __future__ import annotations

import argparse
import html
import json
import re
import sys
from datetime import UTC, datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

import yaml  # noqa: E402

from xsoar_dev.client import CortexClient  # noqa: E402
from xsoar_dev.config import load_profile  # noqa: E402
from xsoar_dev.xql import XqlError, run_query  # noqa: E402

DEFAULT_OUT = "~/xsiam/output"
MAX_CELL = 60

# Repository root, so `asm` (a top-level package, not part of xsoar_dev) imports.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))


# --------------------------------------------------------------------------
# Parameters
# --------------------------------------------------------------------------

_PARAM = re.compile(r"\$([A-Za-z_][A-Za-z0-9_]*)")


def render_param(value: object) -> str:
    """A param as XQL text: lists become a quoted list, everything else is verbatim."""
    if isinstance(value, (list, tuple)):
        return ", ".join('"' + str(v).replace('"', '\\"') + '"' for v in value)
    return str(value)


def expand_query(query: str, params: dict | None) -> str:
    """Substitute ``$name`` from ``params``; an unknown name is an error."""
    params = params or {}

    def sub(match: re.Match) -> str:
        name = match.group(1)
        if name not in params:
            known = ", ".join(sorted(params)) or "(none)"
            raise SystemExit(
                f"✗ query uses ${name} but the report defines no such param. Known: {known}"
            )
        return render_param(params[name])

    return _PARAM.sub(sub, query)


# --------------------------------------------------------------------------
# API panels — answered from REST, not XQL
# --------------------------------------------------------------------------


def _attack_surface_rules(client: CortexClient, params: dict | None = None) -> list[dict]:
    """Enabled / disabled counts per priority, plus a total and the customised count."""
    from asm.rules import fetch_rules, summarise_rules  # noqa: PLC0415

    rules = fetch_rules(client)
    summary = summarise_rules(rules)
    rows = []
    for priority in ("High", "Medium", "Low"):
        of_priority = [r for r in rules if r.get("priority") == priority]
        on = sum(1 for r in of_priority if r.get("enabled_status") == "On")
        rows.append(
            {
                "priority": priority,
                "on": on,
                "off": len(of_priority) - on,
                "total": len(of_priority),
            }
        )
    rows.append(
        {
            "priority": "all",
            "on": summary["enabled_status"].get("On", 0),
            "off": summary["enabled_status"].get("Off", 0),
            "total": summary["total"],
        }
    )
    rows.append(
        {
            "priority": "customised (modified_by set)",
            "on": "",
            "off": "",
            "total": summary["customised"],
        }
    )
    return rows


def _attack_surface_rules_high_off(client: CortexClient, params: dict | None = None) -> list[dict]:
    """Every High-priority rule that is switched off, with its category."""
    from asm.rules import fetch_rules  # noqa: PLC0415

    return sorted(
        (
            {
                "rule": r.get("attack_surface_rule_name"),
                "category": r.get("category"),
                "rule_id": r.get("attack_surface_rule_id"),
            }
            for r in fetch_rules(client)
            if r.get("priority") == "High" and r.get("enabled_status") == "Off"
        ),
        key=lambda row: str(row["rule"]),
    )


# One pull per run: several panels read the same catalogue or service list,
# and the service pull is a few dozen calls.
_API_CACHE: dict[str, list[dict]] = {}


def _tests(client: CortexClient) -> list[dict]:
    from asm.tests import fetch_vulnerability_tests  # noqa: PLC0415

    if "tests" not in _API_CACHE:
        _API_CACHE["tests"] = fetch_vulnerability_tests(client)
    return _API_CACHE["tests"]


def _services(client: CortexClient) -> list[dict]:
    from asm.tests import fetch_services  # noqa: PLC0415

    if "services" not in _API_CACHE:
        _API_CACHE["services"] = fetch_services(client)
    return _API_CACHE["services"]


def _attack_surface_tests(client: CortexClient, params: dict | None = None) -> list[dict]:
    from asm.tests import summarise_tests  # noqa: PLC0415

    return summarise_tests(_tests(client))


def _attack_surface_tests_disabled(client: CortexClient, params: dict | None = None) -> list[dict]:
    from asm.tests import disabled_tests  # noqa: PLC0415

    return disabled_tests(_tests(client))


def _attack_surface_tests_vulnerable(
    client: CortexClient, params: dict | None = None
) -> list[dict]:
    from asm.tests import vulnerable_tests  # noqa: PLC0415

    return vulnerable_tests(_tests(client))


def _attack_surface_test_coverage(client: CortexClient, params: dict | None = None) -> list[dict]:
    from asm.tests import summarise_coverage  # noqa: PLC0415

    return summarise_coverage(_services(client))


def _attack_surface_test_confirmed(client: CortexClient, params: dict | None = None) -> list[dict]:
    from asm.tests import confirmed_vulnerable_services  # noqa: PLC0415

    return confirmed_vulnerable_services(_services(client))


def _attack_surface_rules_watched(client: CortexClient, params: dict | None = None) -> list[dict]:
    """Each watched id against the catalogue: name, priority, on/off, or not in the catalogue."""
    from asm.rules import fetch_rules  # noqa: PLC0415

    wanted = [str(r) for r in (params or {}).get("rule_ids", [])]
    if not wanted:
        raise SystemExit("✗ attack_surface_rules_watched needs params.rule_ids in the report")
    by_id = {r.get("attack_surface_rule_id"): r for r in fetch_rules(client)}
    rows = []
    for rule_id in wanted:
        rule = by_id.get(rule_id)
        rows.append(
            {
                "rule_id": rule_id,
                "rule": rule.get("attack_surface_rule_name") if rule else "(not in the catalogue)",
                "priority": rule.get("priority") if rule else "",
                "enabled": rule.get("enabled_status") if rule else "",
                "category": rule.get("category") if rule else "",
            }
        )
    return rows


API_PANELS = {
    "attack_surface_rules_watched": _attack_surface_rules_watched,
    "attack_surface_rules": _attack_surface_rules,
    "attack_surface_rules_high_off": _attack_surface_rules_high_off,
    "attack_surface_tests": _attack_surface_tests,
    "attack_surface_tests_disabled": _attack_surface_tests_disabled,
    "attack_surface_tests_vulnerable": _attack_surface_tests_vulnerable,
    "attack_surface_test_coverage": _attack_surface_test_coverage,
    "attack_surface_test_confirmed": _attack_surface_test_confirmed,
}


# --------------------------------------------------------------------------
# The definition
# --------------------------------------------------------------------------


def load_report(path: Path) -> dict:
    """Read a report definition, failing on the mistakes that matter.

    Checked here rather than at query time: a typo in panel nine should not be
    discovered after panels one to eight have already been paid for.
    """
    try:
        report = yaml.safe_load(path.read_text())
    except yaml.YAMLError as exc:
        raise SystemExit(f"✗ {path} is not valid YAML:\n  {exc}") from exc
    if not isinstance(report, dict):
        raise SystemExit(f"✗ {path} should contain a mapping, got {type(report).__name__}")

    panels = report.get("panels")
    if not isinstance(panels, list) or not panels:
        raise SystemExit(f"✗ {path} defines no panels")

    seen: set[str] = set()
    for index, panel in enumerate(panels):
        where = f"panel {index + 1}"
        if not isinstance(panel, dict):
            raise SystemExit(f"✗ {where} is not a mapping")
        for required in ("id", "title"):
            if not panel.get(required):
                raise SystemExit(f"✗ {where} ({panel.get('id', '?')}) has no {required}")
        if panel.get("api"):
            if panel.get("query"):
                raise SystemExit(f"✗ {where} ({panel['id']}) has both api and query; pick one")
            if panel["api"] not in API_PANELS:
                known = ", ".join(sorted(API_PANELS))
                raise SystemExit(
                    f"✗ {where} ({panel['id']}): unknown api {panel['api']!r}. Known: {known}"
                )
        elif not panel.get("query"):
            raise SystemExit(f"✗ {where} ({panel['id']}) has no query (and no api)")
        if panel["id"] in seen:
            raise SystemExit(f"✗ two panels share the id {panel['id']!r}; --panel could not pick")
        seen.add(panel["id"])
        if panel.get("query"):
            expand_query(
                panel["query"], report.get("params")
            )  # unknown $name fails here, not later
    params = report.get("params")
    if params is not None and not isinstance(params, dict):
        raise SystemExit(f"✗ {path}: params should be a mapping, got {type(params).__name__}")
    return report


def window_for(panel: dict, report: dict, override: int | None) -> int:
    if override is not None:
        return override
    value = panel.get("minutes", report.get("minutes"))
    if value is None:
        raise SystemExit(
            f"✗ panel {panel['id']!r} has no window: set `minutes` on the panel or the report.\n"
            "  There is no default on purpose — the window is what the query costs."
        )
    return int(value)


# --------------------------------------------------------------------------
# Rendering
# --------------------------------------------------------------------------


def as_text(value: object) -> str:
    if isinstance(value, str):
        return value
    return "" if value is None else json.dumps(value, default=str)


def render_epoch(value: object) -> str:
    """Epoch milliseconds as a readable UTC stamp, or the value untouched."""
    try:
        number = float(value)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return as_text(value)
    if number <= 0:
        return "never"
    return datetime.fromtimestamp(number / 1000, UTC).strftime("%Y-%m-%d %H:%M")


def prepare(rows: list[dict], epoch_cols: list[str]) -> tuple[list[str], list[list[str]]]:
    """Column names and stringified cells, timestamps already made readable."""
    columns = list(dict.fromkeys(key for row in rows for key in row))
    table = [
        [render_epoch(row.get(c)) if c in epoch_cols else as_text(row.get(c)) for c in columns]
        for row in rows
    ]
    return columns, table


def print_panel(columns: list[str], table: list[list[str]], max_rows: int) -> None:
    """Print a panel to the terminal, capped so one panel cannot bury the rest.

    The cap is on the display only — the HTML keeps every row — so it says what
    it held back rather than just stopping.
    """
    if not table:
        print("    (no rows)")
        return
    shown = table if max_rows <= 0 else table[:max_rows]
    cells = [[c[: MAX_CELL - 1] + "…" if len(c) > MAX_CELL else c for c in row] for row in shown]
    widths = [max(len(col), *(len(r[i]) for r in cells)) for i, col in enumerate(columns)]
    line = "  ".join(col.ljust(w) for col, w in zip(columns, widths, strict=True))
    print(f"    {line}")
    print(f"    {'  '.join('-' * w for w in widths)}")
    for row in cells:
        print(f"    {'  '.join(c.ljust(w) for c, w in zip(row, widths, strict=True))}")
    if len(shown) < len(table):
        print(f"    … {len(table) - len(shown):,} more row(s) not printed (all are in --html)")


def html_table(columns: list[str], table: list[list[str]]) -> str:
    if not table:
        return '<p class="empty">No rows matched.</p>'
    head = "".join(f"<th>{html.escape(c)}</th>" for c in columns)
    body = "".join(
        "<tr>" + "".join(f"<td>{html.escape(c)}</td>" for c in row) + "</tr>" for row in table
    )
    return (
        '<div class="scroll"><table>'
        f"<thead><tr>{head}</tr></thead><tbody>{body}</tbody>"
        "</table></div>"
    )


def render_html(report: dict, panels: list[dict], total_cost: float) -> str:
    """A self-contained page. No external anything — it has to open anywhere."""
    generated = datetime.now(UTC).strftime("%Y-%m-%d %H:%M UTC")
    blocks = []
    for rendered in panels:
        panel = rendered["panel"]
        if panel.get("api"):
            meta = [f"REST API ({panel['api']})", f"{rendered['matched']:,} rows", "no quota"]
        else:
            meta = [f"window {rendered['minutes']} min", f"{rendered['matched']:,} matched"]
            if rendered["truncated"]:
                meta.append(f"showing {len(rendered['table']):,}")
            meta.append(f"cost {rendered['cost']:.4f}")
        query_block = (
            "<details><summary>Query</summary><pre>"
            + html.escape(expand_query(panel["query"], report.get("params")).strip())
            + "</pre></details>"
            if panel.get("query")
            else ""
        )
        blocks.append(
            f"""<section>
  <h2>{html.escape(panel["title"])}</h2>
  <p class="meta">{" · ".join(html.escape(m) for m in meta)}</p>
  {f'<p class="note">{html.escape(panel["note"])}</p>' if panel.get("note") else ""}
  {html_table(rendered["columns"], rendered["table"])}
  {query_block}
</section>"""
        )
    description = report.get("description", "")
    return f"""<title>{html.escape(report.get("name", "Report"))}</title>
<style>
  :root {{
    --bg: #ffffff; --fg: #16181d; --muted: #5b6270; --line: #e3e6ec;
    --panel: #f7f8fa; --accent: #2c5fd4;
  }}
  @media (prefers-color-scheme: dark) {{
    :root:not([data-theme="light"]) {{
      --bg: #14161a; --fg: #e8eaee; --muted: #9aa2b1; --line: #2b2f37;
      --panel: #1b1e24; --accent: #7aa2f7;
    }}
  }}
  :root[data-theme="dark"] {{
    --bg: #14161a; --fg: #e8eaee; --muted: #9aa2b1; --line: #2b2f37;
    --panel: #1b1e24; --accent: #7aa2f7;
  }}
  body {{
    background: var(--bg); color: var(--fg); margin: 0 auto; padding: 2rem 1.25rem;
    max-width: 1100px; line-height: 1.5;
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
  }}
  h1 {{ font-size: 1.6rem; margin: 0 0 .25rem; }}
  h2 {{ font-size: 1.05rem; margin: 0 0 .35rem; }}
  .lede, .meta, .note, footer {{ color: var(--muted); font-size: .875rem; }}
  .lede {{ margin: 0 0 2rem; }}
  section {{
    background: var(--panel); border: 1px solid var(--line); border-radius: 10px;
    padding: 1rem 1.1rem; margin-bottom: 1.25rem;
  }}
  .meta {{ margin: 0 0 .6rem; font-variant-numeric: tabular-nums; }}
  .note {{ margin: 0 0 .7rem; }}
  .scroll {{ overflow-x: auto; }}
  table {{ border-collapse: collapse; font-size: .85rem; width: 100%; }}
  th, td {{
    text-align: left; padding: .35rem .6rem; border-bottom: 1px solid var(--line);
    white-space: nowrap; font-variant-numeric: tabular-nums;
  }}
  th {{ color: var(--muted); font-weight: 600; }}
  details {{ margin-top: .7rem; }}
  summary {{ cursor: pointer; color: var(--accent); font-size: .8rem; }}
  pre {{
    overflow-x: auto; background: var(--bg); border: 1px solid var(--line);
    border-radius: 6px; padding: .7rem; font-size: .78rem;
  }}
  .empty {{ color: var(--muted); font-style: italic; margin: 0; }}
  footer {{ border-top: 1px solid var(--line); padding-top: .8rem; margin-top: 1.5rem; }}
  @media print {{
    :root {{ --bg: #ffffff; --fg: #16181d; --muted: #5b6270; --line: #d5d9e0; --panel: #f7f8fa; }}
    body {{ max-width: none; padding: 0; }}
    section {{ break-inside: auto; }}
    h2, .meta, .note, tr {{ break-inside: avoid; }}
    h2 {{ break-after: avoid; }}
    thead {{ display: table-header-group; }}
    .scroll {{ overflow: visible; }}
    table {{ font-size: .72rem; }}
    th, td {{ white-space: normal; overflow-wrap: anywhere; }}
    details {{ display: none; }}
  }}
</style>
<h1>{html.escape(report.get("name", "Report"))}</h1>
<p class="lede">{html.escape(description)}</p>
{"".join(blocks)}
<footer>
  Generated {generated} · {len(panels)} panels · total query cost {total_cost:.4f} units.
  A snapshot of tenant data at that moment, not a live view.
</footer>"""


CHROME_CANDIDATES = (
    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
    "/Applications/Chromium.app/Contents/MacOS/Chromium",
    "google-chrome",
    "chromium",
    "chromium-browser",
)


def find_chrome() -> str | None:
    """A Chrome/Chromium binary, if one is installed; the PDF is its print engine."""
    import shutil  # noqa: PLC0415

    for candidate in CHROME_CANDIDATES:
        if Path(candidate).is_file():
            return candidate
        found = shutil.which(candidate)
        if found:
            return found
    return None


def html_to_pdf(html_path: Path, pdf_path: Path, *, chrome: str | None = None) -> Path:
    """Print the HTML page to PDF with headless Chrome.

    Chrome is used rather than a Python PDF library because the page's own CSS
    (including the print rules above) is the layout, and reproducing it in
    reportlab would be a second, drifting rendering. Nothing is sent anywhere:
    Chrome opens the local file and writes the local PDF.
    """
    import subprocess  # noqa: PLC0415

    chrome = chrome or find_chrome()
    if not chrome:
        raise SystemExit(
            "✗ --pdf needs Google Chrome or Chromium, which was not found.\n"
            "  Install Chrome, or open the HTML and print it to PDF from any browser."
        )
    subprocess.run(
        [
            chrome,
            "--headless=new",
            "--disable-gpu",
            "--no-pdf-header-footer",
            f"--print-to-pdf={pdf_path}",
            html_path.resolve().as_uri(),
        ],
        check=True,
        capture_output=True,
        timeout=180,
    )
    if not pdf_path.exists() or pdf_path.stat().st_size == 0:
        raise SystemExit(f"✗ Chrome ran but wrote no PDF at {pdf_path}")
    pdf_path.chmod(0o600)
    return pdf_path


def safe_output_dir(raw: str) -> Path:
    out = Path(raw).expanduser().resolve()
    repo = Path(__file__).resolve().parent.parent
    if out == repo or repo in out.parents:
        raise SystemExit(
            f"✗ refusing to write tenant data inside the repository ({out}).\n"
            f"  Write outside the working tree — the default is {DEFAULT_OUT}"
        )
    out.mkdir(parents=True, exist_ok=True)
    out.chmod(0o700)
    return out


# --------------------------------------------------------------------------


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="run_report",
        description="Run a YAML report definition of XQL panels.",
        epilog="Results are tenant data; --html writes outside the repository.",
    )
    parser.add_argument("report", help="path to the report definition")
    parser.add_argument("--panel", metavar="ID", default=None, help="run only this panel")
    parser.add_argument("--minutes", type=int, default=None, help="override every panel's window")
    parser.add_argument("--limit", type=int, default=None, help="override every panel's row limit")
    parser.add_argument("--html", action="store_true", help="also write a self-contained page")
    parser.add_argument(
        "--pdf", action="store_true", help="also print that page to PDF (needs Chrome)"
    )
    parser.add_argument("--out", metavar="DIR", default=DEFAULT_OUT, help="where --html writes")
    parser.add_argument("--max-panels", type=int, default=20, help="refuse a report larger than")
    parser.add_argument(
        "--max-rows",
        type=int,
        default=25,
        metavar="N",
        help="rows to print per panel; 0 for all. --html always keeps every row",
    )
    parser.add_argument("-p", "--profile", default=None)
    parser.add_argument("--timeout", type=int, default=120)
    args = parser.parse_args(argv)

    report = load_report(Path(args.report))
    panels = report["panels"]
    if args.panel:
        panels = [p for p in panels if p["id"] == args.panel]
        if not panels:
            ids = ", ".join(p["id"] for p in report["panels"])
            raise SystemExit(f"✗ no panel {args.panel!r}. This report has: {ids}")
    if len(panels) > args.max_panels:
        raise SystemExit(
            f"✗ {len(panels)} panels exceeds --max-panels ({args.max_panels}).\n"
            "  Every panel is a query that spends quota; raise the cap deliberately."
        )

    client = CortexClient(load_profile(args.profile), timeout=args.timeout)
    print(f"▸ {report.get('name', args.report)} — {len(panels)} panel(s)\n")

    rendered: list[dict] = []
    total_cost = 0.0
    failures = 0

    for panel in panels:
        print(f"  {panel['id']}: {panel['title']}")
        if panel.get("api"):
            try:
                rows = API_PANELS[panel["api"]](client, report.get("params"))
            except Exception as exc:  # the endpoint, the key's role, or the network
                print(f"    ✗ {panel['api']}: {exc}\n")
                failures += 1
                continue
            columns, table = prepare(rows, panel.get("epoch_ms") or [])
            print(f"    {len(rows):,} rows from the REST API, no quota")
            print_panel(columns, table, args.max_rows)
            print()
            rendered.append(
                {
                    "panel": panel,
                    "columns": columns,
                    "table": table,
                    "matched": len(rows),
                    "cost": 0.0,
                    "minutes": 0,
                    "truncated": False,
                }
            )
            continue
        minutes = window_for(panel, report, args.minutes)
        limit = int(args.limit or panel.get("limit", report.get("limit", 100)))
        try:
            result = run_query(
                client,
                expand_query(panel["query"], report.get("params")),
                minutes=minutes,
                limit=limit,
                wait=panel.get("wait", 180),
            )
        except XqlError as exc:
            print(f"    ✗ {exc}\n")
            failures += 1
            continue

        total_cost += result.cost
        columns, table = prepare(result.rows, panel.get("epoch_ms") or [])
        note = f" (showing {len(table)})" if result.truncated else ""
        print(f"    {result.matched:,} matched{note}, cost {result.cost:.4f}")
        print_panel(columns, table, args.max_rows)
        if result.truncated:
            print(f"    ({result.matched - len(table):,} more matched than fetched — raise limit)")
        print()
        rendered.append(
            {
                "panel": panel,
                "columns": columns,
                "table": table,
                "matched": result.matched,
                "cost": result.cost,
                "minutes": minutes,
                "truncated": result.truncated,
            }
        )

    print(f"total cost {total_cost:.4f} units across {len(rendered)} panel(s)")
    if failures:
        print(f"{failures} panel(s) failed")

    if (args.html or args.pdf) and rendered:
        out_dir = safe_output_dir(args.out)
        stem = re.sub(r"[^A-Za-z0-9_.-]", "_", Path(args.report).stem)
        path = out_dir / f"{stem}.html"
        path.write_text(render_html(report, rendered, total_cost))
        path.chmod(0o600)
        print(f"\nwritten to {path}")
        if args.pdf:
            pdf = html_to_pdf(path, out_dir / f"{stem}.pdf")
            print(f"written to {pdf}")

    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
