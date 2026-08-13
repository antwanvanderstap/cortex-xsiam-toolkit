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
        for required in ("id", "title", "query"):
            if not panel.get(required):
                raise SystemExit(f"✗ {where} ({panel.get('id', '?')}) has no {required}")
        if panel["id"] in seen:
            raise SystemExit(f"✗ two panels share the id {panel['id']!r}; --panel could not pick")
        seen.add(panel["id"])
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
        meta = [f"window {rendered['minutes']} min", f"{rendered['matched']:,} matched"]
        if rendered["truncated"]:
            meta.append(f"showing {len(rendered['table']):,}")
        meta.append(f"cost {rendered['cost']:.4f}")
        blocks.append(
            f"""<section>
  <h2>{html.escape(panel["title"])}</h2>
  <p class="meta">{" · ".join(html.escape(m) for m in meta)}</p>
  {f'<p class="note">{html.escape(panel["note"])}</p>' if panel.get("note") else ""}
  {html_table(rendered["columns"], rendered["table"])}
  <details><summary>Query</summary><pre>{html.escape(panel["query"].strip())}</pre></details>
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
</style>
<h1>{html.escape(report.get("name", "Report"))}</h1>
<p class="lede">{html.escape(description)}</p>
{"".join(blocks)}
<footer>
  Generated {generated} · {len(panels)} panels · total query cost {total_cost:.4f} units.
  A snapshot of tenant data at that moment, not a live view.
</footer>"""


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
        minutes = window_for(panel, report, args.minutes)
        limit = int(args.limit or panel.get("limit", report.get("limit", 100)))
        print(f"  {panel['id']}: {panel['title']}")
        try:
            result = run_query(
                client, panel["query"], minutes=minutes, limit=limit, wait=panel.get("wait", 180)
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

    if args.html and rendered:
        out_dir = safe_output_dir(args.out)
        stem = re.sub(r"[^A-Za-z0-9_.-]", "_", Path(args.report).stem)
        path = out_dir / f"{stem}.html"
        path.write_text(render_html(report, rendered, total_cost))
        path.chmod(0o600)
        print(f"\nwritten to {path}")

    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
