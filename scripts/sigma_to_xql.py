"""Convert Sigma rules to XQL, and say honestly which ones did not convert.

    python scripts/sigma_to_xql.py rules/                    # convert a directory
    python scripts/sigma_to_xql.py rules/powershell.yml      # or one rule
    python scripts/sigma_to_xql.py rules/ --out ~/xsiam/xql  # write .xql files
    python scripts/sigma_to_xql.py rules/ --validate         # run each on the tenant

Conversion is done by pySigma with the community Cortex XDR backend, not by
anything hand-written here. A Sigma parser is a large piece of work and a subtly
wrong one produces a detection that looks right and matches nothing, which is
worse than no detection at all.

What converts, and what does not
--------------------------------
The backend covers **endpoint telemetry** — process creation, file, registry and
network events, which become ``preset = xdr_process`` and friends. Measured on
this tenant's backend version:

* ``process_creation`` / windows — converts cleanly.
* ``network_connection`` — converts, but only for the fields the pipeline knows;
  an unmapped field (``Initiated``) is rejected by name.
* ``windows`` / ``service: security`` (Windows event log, EventID rules) —
  "Rule type not yet supported".
* ``azure``, ``o365`` and other cloud logsources — "Rule type not yet supported".

That last pair matters: a large share of public Sigma rules target Windows event
logs and cloud audit logs, and none of those convert. This tool reports the
reason per rule rather than a count, because "83 of 120 converted" tells you
nothing about whether the 37 were the ones you needed.

Why --validate exists
---------------------
A converted query can be syntactically valid, run without error, and match
nothing forever — because the dataset is not ingested, the field is never
populated, or the mapping is wrong for this tenant. Only running it finds that
out. ``--validate`` runs each query over a short window and reports the hit
count, so a rule that cannot fire is visible before it is deployed rather than
after an incident it missed.

It spends quota, so it is off by default and the run prints the cost.
"""

from __future__ import annotations

import argparse
import re
import sys
from dataclasses import dataclass
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

try:
    from sigma.backends.cortexxdr import CortexXDRBackend
    from sigma.collection import SigmaCollection
    from sigma.exceptions import SigmaError
except ImportError as exc:  # pragma: no cover - environment problem, not logic
    raise SystemExit(
        "✗ pySigma is not installed.\n  .venv/bin/pip install pysigma pysigma-backend-cortexxdr"
    ) from exc

from xsoar_dev.client import CortexClient  # noqa: E402
from xsoar_dev.config import load_profile  # noqa: E402
from xsoar_dev.xql import XqlError, run_query  # noqa: E402

DEFAULT_OUT = "~/xsiam/output"

# The backend says this when a logsource is outside endpoint telemetry. Worth
# separating from a field-mapping failure: one is "never will", the other is
# "not yet, and you could add a mapping".
UNSUPPORTED = "not yet supported"


@dataclass
class Converted:
    """One Sigma rule's fate."""

    path: Path
    title: str = ""
    queries: list[str] | None = None
    error: str = ""
    hits: int | None = None
    cost: float = 0.0
    run_error: str = ""

    @property
    def ok(self) -> bool:
        return bool(self.queries)

    @property
    def reason(self) -> str:
        """Why it did not convert, in two words rather than a stack trace."""
        if self.ok:
            return "converted"
        return "unsupported logsource" if UNSUPPORTED in self.error else "field or syntax"


def sigma_files(target: Path) -> list[Path]:
    if target.is_file():
        return [target]
    files = sorted(p for p in target.rglob("*.yml") if p.is_file())
    files += sorted(p for p in target.rglob("*.yaml") if p.is_file())
    if not files:
        raise SystemExit(f"✗ no .yml or .yaml rules under {target}")
    return files


def convert(path: Path, backend: CortexXDRBackend) -> Converted:
    """Convert one file. A failure here is data, not an exception to propagate."""
    result = Converted(path=path)
    try:
        collection = SigmaCollection.from_yaml(path.read_text())
        result.title = next((r.title for r in collection.rules), path.stem)
        result.queries = list(backend.convert(collection))
    except SigmaError as exc:
        result.error = str(exc)
    except Exception as exc:  # noqa: BLE001 - one bad rule must not end the run
        result.error = f"{type(exc).__name__}: {exc}"
    return result


def validate(client: CortexClient, result: Converted, minutes: int) -> None:
    """Run the query and record whether it can actually match anything."""
    query = f"{result.queries[0]} | comp count() as hits"  # type: ignore[index]
    try:
        run = run_query(client, query, minutes=minutes, limit=1)
    except XqlError as exc:
        result.run_error = str(exc)
        return
    result.cost = run.cost
    rows = run.rows
    result.hits = int(rows[0].get("hits", 0)) if rows else 0


def slug(text: str) -> str:
    return re.sub(r"[^A-Za-z0-9]+", "_", text).strip("_")[:80] or "rule"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="sigma_to_xql",
        description="Convert Sigma rules to Cortex XQL, reporting what did not convert.",
        epilog="Conversion is offline; --validate runs the queries and spends quota.",
    )
    parser.add_argument("path", help="a Sigma rule, or a directory of them")
    parser.add_argument("--out", metavar="DIR", default=None, help="write .xql files here")
    parser.add_argument(
        "--validate", action="store_true", help="run each query on the tenant (spends quota)"
    )
    parser.add_argument("--minutes", type=int, default=60, help="--validate window (default 60)")
    parser.add_argument("--show", action="store_true", help="print each converted query")
    parser.add_argument("-p", "--profile", default=None)
    parser.add_argument("--timeout", type=int, default=120)
    args = parser.parse_args(argv)

    files = sigma_files(Path(args.path).expanduser())
    backend = CortexXDRBackend()
    print(f"▸ {len(files)} Sigma rule(s)\n")

    results = [convert(path, backend) for path in files]

    if args.validate:
        client = CortexClient(load_profile(args.profile), timeout=args.timeout)
        print(f"  validating over the last {args.minutes} minutes…\n")
        for result in results:
            if result.ok:
                validate(client, result, args.minutes)

    width = max(len(r.path.name) for r in results)
    for result in results:
        mark = "✓" if result.ok else "✗"
        line = f"  {mark} {result.path.name:<{width}}  {result.reason}"
        if result.hits is not None:
            line += f"  — {result.hits:,} hits/{args.minutes}m"
            if result.hits == 0:
                line += "  (cannot fire?)"
        if result.run_error:
            line += f"  — did not run: {result.run_error[:60]}"
        print(line)
        if not result.ok:
            print(f"      {' '.join(result.error.split())[:160]}")
        if args.show and result.ok:
            for query in result.queries or []:
                print(f"      {query}")

    converted = [r for r in results if r.ok]
    print(f"\n{len(converted)} of {len(results)} converted")
    for reason in ("unsupported logsource", "field or syntax"):
        failed = [r for r in results if not r.ok and r.reason == reason]
        if failed:
            print(f"  {len(failed)} {reason}: {', '.join(r.path.name for r in failed[:6])}")

    if args.validate:
        total = sum(r.cost for r in converted)
        silent = [r for r in converted if r.hits == 0]
        print(f"\nvalidation cost {total:.4f} units")
        if silent:
            print(
                f"⚠️  {len(silent)} converted quer(ies) matched nothing in {args.minutes} minutes.\n"
                "    That may be a quiet window, or a rule that can never fire here —\n"
                "    an unmapped field or a dataset this tenant does not ingest. Widen\n"
                "    --minutes before concluding either."
            )

    if args.out and converted:
        out_dir = Path(args.out).expanduser().resolve()
        repo = Path(__file__).resolve().parent.parent
        if out_dir == repo or repo in out_dir.parents:
            raise SystemExit(f"✗ refusing to write inside the repository ({out_dir})")
        out_dir.mkdir(parents=True, exist_ok=True)
        for result in converted:
            for index, query in enumerate(result.queries or []):
                suffix = f"_{index}" if index else ""
                target = out_dir / f"{slug(result.title or result.path.stem)}{suffix}.xql"
                target.write_text(f"// {result.title}\n// from {result.path.name}\n{query}\n")
        print(f"\nwritten to {out_dir}")

    return 0 if converted else 1


if __name__ == "__main__":
    raise SystemExit(main())
