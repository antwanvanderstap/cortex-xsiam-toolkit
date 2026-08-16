"""Where ASM output is allowed to land, and how it is written.

An ASM pull is an inventory of the organisation's internet-facing estate:
hostnames, certificate subjects, public IPs, and the exposures found on them.
That is the single most useful file in this toolkit to an attacker, so it is
never written inside the working tree, where a ``git add -A`` could pick it up.

The same rule the lookup puller uses applies here — see
``scripts/pull_lookups.py``. A bare ``--out`` resolves to :data:`DEFAULT_OUT`,
one known place outside every clone, created 0700 with files 0600.
"""

from __future__ import annotations

import csv
import json
import re
from pathlib import Path
from typing import Any

DEFAULT_OUT = "~/xsiam/output"

# The repository root: this file is <repo>/asm/output.py.
_REPO_ROOT = Path(__file__).resolve().parent.parent


def safe_output_dir(raw: str) -> Path:
    """Resolve an output directory, refusing anywhere inside this repository.

    Raises:
        SystemExit: if the resolved path is the repo or sits under it.
    """
    out = Path(raw).expanduser().resolve()
    if out == _REPO_ROOT or _REPO_ROOT in out.parents:
        raise SystemExit(
            f"✗ refusing to write ASM data inside the repository ({out}).\n"
            "  An ASM export lists your live internet-facing hosts and their\n"
            "  exposures. Write it outside the working tree — a bare --out\n"
            f"  uses {DEFAULT_OUT}"
        )
    out.mkdir(parents=True, exist_ok=True)
    out.chmod(0o700)
    return out


def _slug(name: str) -> str:
    return re.sub(r"[^A-Za-z0-9_.-]", "_", name)


def write_json(out_dir: Path, name: str, payload: Any) -> Path:
    path = out_dir / f"{_slug(name)}.json"
    path.write_text(json.dumps(payload, indent=2, sort_keys=True))
    path.chmod(0o600)
    return path


def write_csv(out_dir: Path, name: str, rows: list[dict], columns: list[str] | None = None) -> Path:
    """Write ``rows`` as UTF-8 CSV.

    Columns default to the union of every row's keys, in first-seen order, so a
    field that only some rows carry is still written rather than dropped.
    """
    path = out_dir / f"{_slug(name)}.csv"
    fields = columns or list(dict.fromkeys(key for row in rows for key in row))
    with path.open("w", encoding="utf-8", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=fields, extrasaction="ignore")
        writer.writeheader()
        for row in rows:
            writer.writerow({k: _flat(row.get(k)) for k in fields})
    path.chmod(0o600)
    return path


def _flat(value: Any) -> Any:
    """Flatten the list-valued fields XSIAM returns, so CSV cells stay readable."""
    if isinstance(value, list):
        return "; ".join(str(v) for v in value)
    if isinstance(value, dict):
        return json.dumps(value, sort_keys=True)
    return value
