"""CLI: point it at an XSIAM alert export and read what came back.

    python -m alert_analyzer alerts.tsv                       # full report
    python -m alert_analyzer alerts.tsv --csv alerts.csv      # also write the CSV
    python -m alert_analyzer alerts.tsv --pdf report.pdf      # also write a PDF
    python -m alert_analyzer alerts.tsv --group-by severity,alert_name
    python -m alert_analyzer alerts.tsv --group-by host --group-by mitre_tactic
    python -m alert_analyzer alerts.tsv --top 30 --no-time
    python -m alert_analyzer alerts.tsv --json > profile.json

A PDF of an export is a list of live hostnames and asset names, so `*.pdf` is
git-ignored and blocked by the pre-commit guard. Treat it like the export.

`--group-by` takes either canonical roles (`severity`, `host`, `alert_name`) or
real column names; roles are resolved against whatever the export happens to
call them. Everything runs locally — no tenant, no credentials, no network.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .analyze import analyse
from .loader import load_table, to_csv
from .report import render_json, render_text


def _resolve_group_spec(spec: str, roles: dict[str, str], columns: list[str]) -> list[str]:
    """Turn `severity,alert_name` into real column names, or explain what is missing."""
    wanted = [part.strip() for part in spec.split(",") if part.strip()]
    resolved: list[str] = []
    for part in wanted:
        if part in columns:
            resolved.append(part)
        elif part in roles:
            resolved.append(roles[part])
        else:
            known = ", ".join(sorted(set(roles) | set(columns)))
            raise KeyError(
                f"'{part}' is neither a column nor a known field role.\nAvailable: {known}"
            )
    return resolved


def cmd_analyze(args: argparse.Namespace) -> int:
    path = Path(args.path)
    if not path.exists():
        print(f"✗ no such file: {path}", file=sys.stderr)
        return 1

    try:
        load = load_table(path, delimiter=args.delimiter, encoding=args.encoding)
    except ValueError as exc:
        print(f"✗ could not read {path}: {exc}", file=sys.stderr)
        return 1

    if load.rows == 0:
        print(
            f"✗ {path} parsed to 0 rows as {load.delimiter_name}-delimited {load.encoding}.\n"
            "  If that is wrong, force the format with --delimiter / --encoding.",
            file=sys.stderr,
        )
        return 1

    try:
        specs = [
            _resolve_group_spec(spec, load.roles, list(load.frame.columns))
            for spec in (args.group_by or [])
        ]
    except KeyError as exc:
        print(f"✗ {exc.args[0]}", file=sys.stderr)
        return 1

    result = analyse(load.frame, roles=load.roles, group_specs=specs, group_top=args.top)

    if args.csv:
        written = to_csv(load.frame, args.csv)
        if not args.json:
            print(f"→ wrote {load.rows:,} rows to {written}")

    if args.pdf:
        # Imported here, not at module scope: reportlab is only needed for this
        # one flag, and the analyzer is meant to run from a bare pandas install.
        try:
            from .pdf import PdfOptions, render_pdf
        except ImportError:
            print(
                "✗ --pdf needs reportlab, which is not installed:\n"
                "    pip install 'reportlab>=4.0,<5'",
                file=sys.stderr,
            )
            return 1
        written = render_pdf(
            result,
            args.pdf,
            load,
            PdfOptions(
                page_size=args.page_size,
                landscape_mode=args.landscape,
                top=args.top,
                show_columns=not args.no_columns,
                show_time=not args.no_time,
                title=args.title,
            ),
        )
        if not args.json:
            print(f"→ wrote PDF to {written}")

    if args.json:
        print(render_json(result, load))
    else:
        print(
            render_text(
                result,
                load,
                top=args.top,
                show_columns=not args.no_columns,
                show_time=not args.no_time,
            )
        )
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="alert_analyzer",
        description="Profile a Cortex XSIAM alert export (.tsv/.csv) offline.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    parser.add_argument("path", help="the export to read (.tsv, .csv, or any delimited file)")
    parser.add_argument(
        "--csv",
        metavar="PATH",
        default=None,
        help="also write the normalised table out as UTF-8 CSV",
    )
    parser.add_argument(
        "-g",
        "--group-by",
        action="append",
        metavar="FIELDS",
        help="comma-separated columns or roles to cross-tabulate; repeatable",
    )
    parser.add_argument(
        "-n", "--top", type=int, default=15, help="values to show per breakdown (default: 15)"
    )
    parser.add_argument("--delimiter", default=None, help="force a delimiter instead of sniffing")
    parser.add_argument("--encoding", default=None, help="force an encoding instead of sniffing")
    parser.add_argument("--no-columns", action="store_true", help="skip the per-column profile")
    parser.add_argument("--no-time", action="store_true", help="skip the time distribution")
    parser.add_argument("--json", action="store_true", help="emit JSON instead of the text report")
    parser.add_argument(
        "--pdf",
        metavar="PATH",
        default=None,
        help="also write the report as a PDF (needs reportlab)",
    )
    parser.add_argument(
        "--page-size",
        choices=("a4", "letter"),
        default="a4",
        help="PDF page size (default: a4)",
    )
    parser.add_argument(
        "--landscape", action="store_true", help="PDF in landscape, for wide groupings"
    )
    parser.add_argument("--title", metavar="TEXT", default=None, help="override the PDF title line")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return cmd_analyze(args)


if __name__ == "__main__":
    raise SystemExit(main())
