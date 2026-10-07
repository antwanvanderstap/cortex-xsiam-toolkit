"""List the tenant's lookup datasets, and optionally pull their contents.

    python scripts/pull_lookups.py                     # list what is there
    python scripts/pull_lookups.py --match monitored   # find one by name
    python scripts/pull_lookups.py --match monitored --data
    python scripts/pull_lookups.py --lookup Example_Asset_List --show
    python scripts/pull_lookups.py --data              # also fetch the rows
    python scripts/pull_lookups.py --data --out            # → ~/xsiam/output
    python scripts/pull_lookups.py --lookup Example_Asset_List --data

    # changing one row — dry run first, then the same command with --commit
    python scripts/pull_lookups.py --lookup L --add "Service_Account=WIN-ABCD01P"
    python scripts/pull_lookups.py --lookup L --remove WIN-ABCD01P --commit

    # making a lookup match a local file — dry run first, then --commit
    python scripts/pull_lookups.py --lookup L --sync ~/xsiam/input/L.csv
    python scripts/pull_lookups.py --lookup L --sync ~/xsiam/input/L.csv --commit

Two ways to find lookups, because the direct one needs a permission that not
every key has:

**Catalogue** — ``/public_api/v1/xql/get_datasets`` lists every dataset on the
tenant with its type, which is the authoritative answer. Contents then come
from ``/public_api/v1/xql/lookups/get_data``.

**Inference** — if the catalogue is refused, correlation rules are read instead
and their XQL mined for ``dataset = <name>`` references. That needs only the
permission that reads rules, and it finds every lookup a rule actually depends
on, which is usually the set you care about. It cannot find a lookup nothing
references, so it is a floor rather than an inventory, and it is labelled as
one throughout — a partial list presented as complete is worse than no list.

Searching by name
-----------------
``--match TEXT`` keeps only the datasets whose **name** contains TEXT, matched
case-insensitively; ``--regex`` treats TEXT as a regular expression instead. It
searches every dataset the tenant will show, not just the ones that look like
lookups, because "which dataset is the monitored-assets one?" is a question you
ask before you know what type it is. Each hit is labelled with its type, and
``--data`` then fetches only the hits that could be lookups — the contents
endpoint serves lookups alone, so an ingested ``_raw`` dataset is skipped with a
note rather than turned into a confusing 4xx.

A no-match result means "not in the list this key can see", which is weaker than
"does not exist": under inference the search covers only datasets some rule
references, so the run says as much instead of reporting a clean absence.

Changing a lookup
-----------------
``--add Column=value`` and ``--remove VALUE`` change one row of one named
lookup, via ``lookups/add_data`` and ``lookups/remove_data``. Both endpoints
were confirmed to exist on the tenant; their plausible siblings (``set_data``,
``update_data``, ``delete_data``, ``create``, ``delete``) do not, so a removal
is a real per-row delete rather than a rewrite of the whole lookup.

Every guard here exists because this is the first thing in the toolkit that
changes production, and a lookup is usually load-bearing for a correlation rule:

* **Dry run by default.** The exact request body is printed and nothing is sent
  until ``--commit``. "What will this do to production" should be answerable
  without doing it.
* **Backup first.** A ``--commit`` writes the lookup as it currently stands to
  ``~/xsiam/output`` before touching it.
* **Verified after.** The lookup is re-read and the row's presence or absence
  checked. A 200 means the tenant accepted the request, not that the lookup
  changed; only the second is why you ran the command.
* **No guessing.** An add whose column the lookup does not have is refused
  rather than silently changing the shape; a remove matching two rows is
  refused rather than picking one; an add whose row is already there is a
  no-op.
* **Underscore columns are the platform's.** ``_insert_time``,
  ``_collector_name`` and friends are stamped on ingest and are never sent
  back.

Making a lookup match a file
----------------------------
``--sync FILE`` reads the rows a lookup *should* hold from a local CSV, TSV,
JSON (a list of objects — what ``--out`` and every backup write) or NDJSON
file, compares them with what the lookup holds now, and removes the rows the
file lacks and adds the rows the lookup lacks. Rows are compared whole, over
the lookup's own columns, so a changed row is one removal and one addition. A
row the lookup holds twice is one row here: the comparison is of sets.

The same guards apply, and three more:

* **The file's columns must be the lookup's columns.** A missing or extra
  column is refused — that is a change of shape, not of contents.
* **An empty file is refused**, and a sync that would remove more than half of
  the lookup needs ``--force``: the likeliest cause of either is the wrong
  file, and the result would be a gutted lookup a correlation rule depends on.
* **Removals go first, then additions**, each in batches of
  ``SYNC_BATCH`` rows, and the lookup is re-read and compared with the file
  afterwards. Anything still different is reported row by row.

Telling a missing endpoint from a forbidden one
-----------------------------------------------
The tenant answers these differently, and the difference is worth knowing:

* ``403`` with ``"Insufficient permissions for api key"`` — the endpoint is
  real and your key may not use it. Fixable by changing the key's role.
* ``500`` with ``"generated by waitress"`` — no such route. That is the
  gateway's generic error, not a server fault, and no permission change will
  help. Guessing endpoint names produces these.

Both are reported verbatim rather than collapsed into "failed", because they
send you to entirely different places.

On the output
-------------
Lookup contents are tenant data — asset inventories, user lists, exception
tables. Nothing is written unless you pass ``--out``, and writing inside this
repository is refused outright: the pre-commit guard would block the commit,
but the file would still have been sitting in a synced or backed-up working
tree in the meantime.

A bare ``--out`` writes to ``~/xsiam/output`` — one known place outside every
working tree, so there is nothing to remember and nothing to accidentally
commit. The directory is created ``0700`` and files land ``0600``, because the
default umask would otherwise leave an asset inventory world-readable on a
shared or managed machine.

``--show`` prints the rows instead of writing them, for when you want to read a
lookup rather than keep it. It is still tenant data, now in your scrollback; it
prints the first ``--limit`` rows (20 by default, ``0`` for all) and says how
many it held back, because a table that just stops looks like the whole table.
"""

from __future__ import annotations

import argparse
import csv
import json
import re
import sys
from datetime import datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from xsoar_dev.client import CortexApiError, CortexClient  # noqa: E402
from xsoar_dev.config import load_profile  # noqa: E402

CATALOGUE_ENDPOINT = "/public_api/v1/xql/get_datasets"
LOOKUP_DATA_ENDPOINT = "/public_api/v1/xql/lookups/get_data"
CORRELATIONS_ENDPOINT = "/public_api/v1/correlations/get"

# Both confirmed present on the tenant, and both take dataset_name. Their
# sibling spellings (set_data, update_data, delete_data, create, delete) answer
# with the gateway's waitress 500, i.e. they do not exist — so a row is removed
# by remove_data, never by rewriting the whole lookup.
LOOKUP_ADD_ENDPOINT = "/public_api/v1/xql/lookups/add_data"
LOOKUP_REMOVE_ENDPOINT = "/public_api/v1/xql/lookups/remove_data"

# The field carrying the rows. `dataset_name` is confirmed; this one is not, and
# --rows-field overrides it so a tenant that spells it differently needs no code
# change. A wrong guess fails loudly on "Required param is missing", which is
# reported verbatim.
ROWS_FIELD = "data"

# Ingested datasets are named <vendor>_<product>_raw by the collectors that
# create them; lookups are user-named. A heuristic, and only ever used to sort
# the inferred list — never to claim something is or is not a lookup.
_RAW_SUFFIX = re.compile(r"_raw$", re.I)
_DATASET_REF = re.compile(r"dataset\s*=\s*([A-Za-z0-9_.]+)")


class RefusedError(RuntimeError):
    """The endpoint exists but this key may not use it."""


class NoSuchEndpointError(RuntimeError):
    """The route does not exist on this tenant."""


def classify(exc: CortexApiError) -> Exception:
    """Turn a Cortex error into the distinction that matters."""
    body = exc.body or ""
    if exc.status == 403 or "Insufficient permissions" in body:
        return RefusedError(f"{exc.status}: {_err_extra(body) or 'insufficient permissions'}")
    if "generated by waitress" in body:
        return NoSuchEndpointError(f"{exc.status}: no such route on this tenant")
    return exc


def _err_extra(body: str) -> str:
    try:
        reply = json.loads(body).get("reply", {})
    except (json.JSONDecodeError, AttributeError):
        return ""
    extra = reply.get("err_extra") or reply.get("err_msg") or ""
    return extra if isinstance(extra, str) else json.dumps(extra)[:200]


# --------------------------------------------------------------------------
# Path 1 — the catalogue
# --------------------------------------------------------------------------


def catalogue(client: CortexClient) -> list[dict]:
    """Every dataset the tenant knows about, via the documented endpoint."""
    try:
        response = client.post(CATALOGUE_ENDPOINT, {})
    except CortexApiError as exc:
        raise classify(exc) from exc

    # Shape varies by tenant version: some wrap in "reply", the correlations
    # endpoint on this same API does not wrap at all. Accept either rather
    # than assuming, and surface anything unrecognised instead of returning
    # an empty list that would read as "no lookups exist".
    for candidate in (response.get("reply"), response.get("objects"), response):
        if isinstance(candidate, list):
            return candidate
        if isinstance(candidate, dict):
            for value in candidate.values():
                if isinstance(value, list) and value and isinstance(value[0], dict):
                    return value
    raise RuntimeError(f"unrecognised catalogue response, keys: {list(response)[:8]}")


# The catalogue's own words for what a dataset is. Everything else — SYSTEM,
# USER, SNAPSHOT, CORRELATION, SYSTEM_AUDIT — is a dataset you query, not a
# lookup you can read rows out of.
DECLARED_KINDS = {"LOOKUP": "lookup", "RAW": "raw"}


def _field(entry: dict, *names: str) -> str:
    """One field by normalised key name.

    This tenant spells the catalogue's keys ``"Dataset Name"`` and ``"Type"``;
    other endpoints on the same API use ``dataset_name``. Keys are normalised to
    snake case before lookup so both work — matching the literal spelling of one
    tenant silently produced 622 datasets all named ``(unnamed)``.
    """
    normalised = {str(key).strip().lower().replace(" ", "_"): value for key, value in entry.items()}
    for name in names:
        if normalised.get(name):
            return str(normalised[name])
    return ""


def entry_name(entry: dict) -> str:
    return _field(entry, "dataset_name", "name", "lookup_name", "id") or "(unnamed)"


def entry_kind(entry: dict) -> str:
    """``"lookup"``/``"raw"``/``"other"``, or ``"?"`` when the entry won't say.

    A declared type is believed. Without one, the fallback is a scan for the
    word "lookup" anywhere in the entry, and anything it doesn't recognise is
    ``"?"`` rather than ``"other"``: "we cannot tell" and "we checked, it is not
    a lookup" are different answers, and only one justifies not trying to read
    it.
    """
    declared = _field(entry, "type", "dataset_type", "dataset_subtype").upper()
    if declared:
        return DECLARED_KINDS.get(declared, "other")
    blob = " ".join(str(v) for v in entry.values() if isinstance(v, str)).lower()
    return "lookup" if "lookup" in blob else "?"


def is_lookup(entry: dict) -> bool:
    return entry_kind(entry) == "lookup"


def catalogue_candidates(entries: list[dict]) -> list[tuple[str, str]]:
    """``(name, kind)`` for every catalogue entry."""
    return sorted({(entry_name(entry), entry_kind(entry)) for entry in entries})


# --------------------------------------------------------------------------
# Searching by name
# --------------------------------------------------------------------------


def compile_match(pattern: str, *, regex: bool) -> re.Pattern[str]:
    """A case-insensitive matcher for ``--match``: substring unless ``--regex``.

    Substring is the default because dataset names are full of characters a
    regex reads as syntax (``.``, ``_``), and a search that silently means
    something other than what you typed is worse than one that cannot.
    """
    try:
        return re.compile(pattern if regex else re.escape(pattern), re.I)
    except re.error as exc:
        raise SystemExit(f"✗ --match is not a valid regular expression: {exc}") from exc


def label(kind: str, *, inferred: bool) -> str:
    """How to show a kind, keeping a guess visibly a guess."""
    if kind == "lookup":
        return "lookup?" if inferred else "lookup"
    return {"raw": "raw", "other": "dataset", "?": "?"}.get(kind, kind)


# Only these are worth sending to the contents endpoint; it serves lookups.
FETCHABLE = ("lookup", "?")

# Why a matched dataset was not fetched — the reason, not just the verdict.
WHY_SKIPPED = {
    "raw": "an ingested _raw dataset",
    "other": "not typed as a lookup in the catalogue",
}


# --------------------------------------------------------------------------
# Path 2 — inference from correlation rules
# --------------------------------------------------------------------------


def datasets_referenced_by_rules(client: CortexClient) -> dict[str, int]:
    """Dataset names appearing in correlation-rule XQL, with reference counts.

    Paged in fixed 100-row windows: the endpoint caps a page at 100 and its
    ordering is not stable across calls, so results are keyed by rule_id and
    the walk stops on a short page rather than on a computed total.
    """
    seen: dict[int, dict] = {}
    start = 0
    while True:
        try:
            page = client.post(
                CORRELATIONS_ENDPOINT, {"search_from": start, "search_to": start + 100}
            )
        except CortexApiError as exc:
            raise classify(exc) from exc
        objects = page.get("objects") or []
        for rule in objects:
            seen[rule.get("rule_id", id(rule))] = rule
        if len(objects) < 100 or start > 5000:
            break
        start += 100

    counts: dict[str, int] = {}
    for rule in seen.values():
        for name in _DATASET_REF.findall(rule.get("xql_query") or ""):
            counts[name] = counts.get(name, 0) + 1
    return counts


# --------------------------------------------------------------------------
# Contents
# --------------------------------------------------------------------------


def lookup_rows(client: CortexClient, name: str) -> list[dict]:
    """Rows of one lookup.

    The request shape is not identical across tenant versions, so the known
    spellings are tried in turn. A 403 is re-raised immediately — retrying a
    permission failure with a different field name only produces three
    identical refusals and a misleading error.
    """
    attempts = ({"lookup_name": name}, {"name": name}, {"dataset_name": name})
    last: Exception | None = None
    for body in attempts:
        try:
            response = client.post(LOOKUP_DATA_ENDPOINT, body)
        except CortexApiError as exc:
            classified = classify(exc)
            if isinstance(classified, RefusedError | NoSuchEndpointError):
                raise classified from exc
            last = exc
            continue
        reply = response.get("reply", response)
        if isinstance(reply, list):
            return reply
        if isinstance(reply, dict):
            for value in reply.values():
                if isinstance(value, list):
                    return value
        return []
    raise last or RuntimeError(f"could not read lookup {name}")


MAX_CELL = 48  # a wide value is cut for the table, never for --out


def _cell(value: object) -> str:
    if isinstance(value, str):
        return value
    return "" if value is None else json.dumps(value, separators=(",", ":"))


def print_rows(rows: list[dict], limit: int, width: int = MAX_CELL) -> None:
    """Print a lookup's rows as a table, saying what it left out.

    Rows go to the terminal and therefore to scrollback. Long values are cut to
    ``width`` to keep columns aligned — ``--width 0`` prints them whole, as does
    ``--out``.
    """
    if not rows:
        print("      (no rows)")
        return
    if not all(isinstance(row, dict) for row in rows):
        print(f"      {json.dumps(rows[: limit or None], indent=2)}")
        return

    shown = rows if limit <= 0 else rows[:limit]
    columns = list(dict.fromkeys(key for row in shown for key in row))
    cut = False
    table: list[list[str]] = []
    for row in shown:
        cells = []
        for column in columns:
            text = _cell(row.get(column))
            if 0 < width < len(text):
                text, cut = text[: width - 1] + "…", True
            cells.append(text)
        table.append(cells)

    widths = [
        max(len(column), *(len(cells[i]) for cells in table)) for i, column in enumerate(columns)
    ]

    def line(cells: list[str]) -> str:
        return "  ".join(cell.ljust(width) for cell, width in zip(cells, widths, strict=True))

    print(f"      {line(columns)}")
    print(f"      {'  '.join('-' * width for width in widths)}")
    for cells in table:
        print(f"      {line(cells)}")

    notes = []
    if len(shown) < len(rows):
        notes.append(
            f"{len(rows) - len(shown)} more row(s) not shown — raise --limit, or 0 for all"
        )
    if cut:
        notes.append(f"values over {width} chars cut here; --width 0 prints them whole")
    for note in notes:
        print(f"      ({note})")


# Where a bare --out writes. One known place outside the repo beats a different
# invented path per run, which is how tenant data ends up somewhere nobody
# remembers to clean up.
DEFAULT_OUT = "~/xsiam/output"


def safe_output_dir(raw: str) -> Path:
    """Resolve --out, refusing anywhere inside this repository.

    The directory is created 0700 and files land 0600: this is an asset
    inventory sitting in a home directory, and the default umask would leave it
    readable by everyone on a shared or managed machine.
    """
    out = Path(raw).expanduser().resolve()
    repo = Path(__file__).resolve().parent.parent
    if out == repo or repo in out.parents:
        raise SystemExit(
            f"✗ refusing to write tenant data inside the repository ({out}).\n"
            "  Lookups carry asset inventories and user lists. Write them to a\n"
            f"  path outside the working tree — a bare --out uses {DEFAULT_OUT}"
        )
    out.mkdir(parents=True, exist_ok=True)
    out.chmod(0o700)
    return out


def write_rows(out_dir: Path, name: str, rows: list[dict]) -> Path:
    path = out_dir / f"{re.sub(r'[^A-Za-z0-9_.-]', '_', name)}.json"
    path.write_text(json.dumps(rows, indent=2))
    path.chmod(0o600)
    return path


# --------------------------------------------------------------------------
# Changing a lookup
# --------------------------------------------------------------------------


def data_columns(rows: list[dict]) -> list[str]:
    """The lookup's own columns.

    Columns beginning with an underscore (``_insert_time``, ``_collector_name``)
    are the platform's, not yours: they are stamped on ingest. Sending them back
    is at best ignored and at worst overwrites a timestamp with a stale one, so
    they are never part of a row this tool writes.
    """
    return [key for key in dict.fromkeys(k for row in rows for k in row) if not key.startswith("_")]


def parse_assignment(text: str) -> tuple[str, str]:
    """``Column=value`` for --add, split on the first ``=`` only."""
    column, sep, value = text.partition("=")
    if not sep or not column.strip():
        raise SystemExit(
            f"✗ --add expects Column=value, got {text!r}\n"
            '  e.g. --add "Service_Account=SVC-EXAMPLE-01"'
        )
    return column.strip(), value


def default_key_column(columns: list[str]) -> str:
    """The column --remove matches on when you don't name one.

    Only when there is exactly one real column. With two, "remove this value"
    has two meanings and the tool must not pick one.
    """
    if len(columns) != 1:
        raise SystemExit(
            f"✗ this lookup has {len(columns)} columns ({', '.join(columns) or 'none'}).\n"
            "  Name the one to match on: --key COLUMN"
        )
    return columns[0]


def rows_matching(rows: list[dict], column: str, value: str) -> list[dict]:
    """Rows whose ``column`` equals ``value``, compared case-insensitively.

    Service-account names arrive upper-cased from CyberArk and get typed in
    lower case; a case-sensitive miss would report "not present" about a row
    that is sitting right there.
    """
    return [row for row in rows if str(row.get(column, "")).casefold() == value.casefold()]


def change_lookup(client: CortexClient, endpoint: str, name: str, row: dict, field: str) -> dict:
    """POST one row to add_data or remove_data.

    Errors are classified rather than raised raw: a 403 here means the key may
    read lookups but not change them, which is a different conversation from a
    payload the tenant did not understand.
    """
    try:
        return client.post(endpoint, {"dataset_name": name, field: [row]})
    except CortexApiError as exc:
        raise classify(exc) from exc


def backup(client: CortexClient, name: str, rows: list[dict], stamp: str) -> Path:
    """Write the lookup as it is now, before anything changes it."""
    path = write_rows(safe_output_dir(DEFAULT_OUT), f"{name}.before-{stamp}", rows)
    print(f"  backup: {path} ({len(rows)} rows)")
    return path


def verify(client: CortexClient, name: str, column: str, value: str, *, expect: bool) -> bool:
    """Re-read the lookup and say whether the row is there, as it should be.

    The API answering 200 means it accepted the request, not that the lookup
    changed — those are different claims, and only the second one is the reason
    you ran the command.
    """
    found = bool(rows_matching(lookup_rows(client, name), column, value))
    verb = "present" if found else "absent"
    if found == expect:
        print(f"  ✓ verified: {value} is now {verb}")
        return True
    print(f"  ✗ the tenant accepted the request but {value} is {verb} — the change did not take")
    return False


def apply_change(client: CortexClient, name: str, args: argparse.Namespace) -> int:
    """Add or remove one row, showing the change before making it.

    Nothing is sent without ``--commit``. The default is a dry run that prints
    the exact request body, because "what will this do to production" should be
    answerable without doing it.
    """
    rows = lookup_rows(client, name)
    columns = data_columns(rows)
    print(f"→ {name}: {len(rows)} rows, columns: {', '.join(columns) or '(unknown — empty)'}")

    if args.add:
        row = dict(parse_assignment(item) for item in args.add)
        unknown = [column for column in row if column not in columns] if columns else []
        if unknown:
            raise SystemExit(
                f"✗ this lookup has no column {', '.join(unknown)}.\n"
                f"  Its columns are: {', '.join(columns)}\n"
                "  Adding a row with a new column would change the lookup's shape."
            )
        column = args.key or (next(iter(row)) if len(row) == 1 else default_key_column(columns))
        value = row.get(column, "")
        endpoint, verb, expect = LOOKUP_ADD_ENDPOINT, "add", True
        already = rows_matching(rows, column, value)
        if already:
            print(f"  already present: {json.dumps(already[0], indent=2)}")
            print("  nothing to do.")
            return 0
    else:
        column = args.key or default_key_column(columns)
        value = args.remove
        matches = rows_matching(rows, column, value)
        if not matches:
            print(f"  ✗ no row has {column} = {value!r} — nothing to remove.")
            print("    Values are matched whole, ignoring case; --show lists them.")
            return 1
        if len(matches) > 1:
            print(f"  ✗ {len(matches)} rows have {column} = {value!r}:")
            print_rows(matches, 0, args.width)
            print("    Refusing to guess which one you meant.")
            return 1
        row = {key: matches[0][key] for key in columns}
        endpoint, verb, expect = LOOKUP_REMOVE_ENDPOINT, "remove", False
        print(f"  will remove: {json.dumps(row)}")

    body = {"dataset_name": name, args.rows_field: [row]}
    print(f"\n→ {verb}: POST {endpoint}")
    print(f"   {json.dumps(body)}")

    if not args.commit:
        print("\n  DRY RUN — nothing was sent. Re-run with --commit to apply.")
        return 0

    stamp = datetime.now().strftime("%Y%m%dT%H%M%S")
    backup(client, name, rows, stamp)
    try:
        response = change_lookup(client, endpoint, name, row, args.rows_field)
    except RefusedError as exc:
        print(f"  ✗ {exc}")
        print("    The key can read this lookup but not change it; that is a role change.")
        return 1
    except NoSuchEndpointError as exc:
        print(f"  ✗ {exc}")
        return 1
    except CortexApiError as exc:
        print(f"  ✗ {exc.status}: {_err_extra(exc.body or '') or exc.body}")
        print(
            f"    If it names a parameter this tool did not send, set --rows-field\n"
            f"    (currently {args.rows_field!r}) or report the message."
        )
        return 1
    print(f"  ✓ accepted: {json.dumps(response)[:200]}")
    return 0 if verify(client, name, column, value, expect=expect) else 1


# --------------------------------------------------------------------------
# Making a lookup match a file
# --------------------------------------------------------------------------

# Rows per add_data/remove_data request. The tenant's limit is not documented;
# a full lookup in one body is the request most likely to find it.
SYNC_BATCH = 500


def read_rows_file(path: Path) -> list[dict]:
    """The rows in a local file, by its extension.

    CSV is read with ``utf-8-sig`` because Excel prefixes a byte-order mark,
    which would otherwise become part of the first column's name and make it
    "missing" from a file that plainly has it.
    """
    if not path.is_file():
        raise SystemExit(f"✗ no such file: {path}")
    suffix = path.suffix.lower()
    if suffix in (".csv", ".tsv"):
        with path.open(newline="", encoding="utf-8-sig") as handle:
            reader = csv.DictReader(handle, delimiter="\t" if suffix == ".tsv" else ",")
            return [dict(row) for row in reader]
    if suffix in (".ndjson", ".jsonl"):
        lines = path.read_text().splitlines()
        rows = [json.loads(line) for line in lines if line.strip()]
    elif suffix == ".json":
        rows = json.loads(path.read_text())
        if isinstance(rows, dict):  # {"data": [...]} or {"reply": [...]}
            rows = next((v for v in rows.values() if isinstance(v, list)), None)
    else:
        raise SystemExit(f"✗ {path.name}: expected .csv, .tsv, .json, .ndjson or .jsonl")
    if not isinstance(rows, list) or not all(isinstance(row, dict) for row in rows):
        raise SystemExit(f"✗ {path.name}: expected a list of objects, one per row")
    return rows


def row_key(row: dict, columns: list[str]) -> tuple[str, ...]:
    """A row as comparable text: CSV yields "5" where the tenant holds 5."""
    return tuple(_cell(row.get(column)).strip() for column in columns)


def diff_rows(
    current: list[dict], wanted: list[dict], columns: list[str]
) -> tuple[list[dict], list[dict]]:
    """``(to_remove, to_add)``: what takes ``current`` to ``wanted``.

    Each row is cut to ``columns``, which drops the platform's underscore
    columns from the lookup's side. Order follows the input, first copy wins.
    """
    have = {row_key(row, columns): row for row in reversed(current)}
    want = {row_key(row, columns): row for row in reversed(wanted)}
    remove = [{c: have[k].get(c) for c in columns} for k in reversed(have) if k not in want]
    add = [{c: want[k].get(c, "") for c in columns} for k in reversed(want) if k not in have]
    return remove, add


def send_batches(
    client: CortexClient, endpoint: str, name: str, rows: list[dict], field: str
) -> None:
    for start in range(0, len(rows), SYNC_BATCH):
        chunk = rows[start : start + SYNC_BATCH]
        try:
            client.post(endpoint, {"dataset_name": name, field: chunk})
        except CortexApiError as exc:
            raise classify(exc) from exc
        print(f"  ✓ {endpoint.rsplit('/', 1)[-1]}: rows {start + 1}–{start + len(chunk)}")


def sync_lookup(client: CortexClient, name: str, path: Path, args: argparse.Namespace) -> int:
    """Make one lookup hold exactly the rows in ``path``. Dry run by default."""
    wanted = read_rows_file(path)
    if not wanted:
        raise SystemExit(f"✗ {path.name} holds no rows. Refusing to empty {name} from it.")
    rows = lookup_rows(client, name)
    columns = data_columns(rows) or data_columns(wanted)
    file_columns = data_columns(wanted)
    print(f"→ {name}: {len(rows)} rows, columns: {', '.join(columns)}")
    print(f"→ {path}: {len(wanted)} rows, columns: {', '.join(file_columns)}")

    missing = [c for c in columns if c not in file_columns]
    extra = [c for c in file_columns if c not in columns]
    if missing or extra:
        problems = [f"missing {', '.join(missing)}"] if missing else []
        problems += [f"not in the lookup: {', '.join(extra)}"] if extra else []
        raise SystemExit(
            f"✗ the file's columns do not match the lookup's ({'; '.join(problems)}).\n"
            "  A sync changes contents, not shape. Rename the file's headers to match."
        )

    remove, add = diff_rows(rows, wanted, columns)
    unique = len({row_key(row, columns) for row in rows})
    if unique < len(rows):
        print(
            f"  note: the lookup holds {len(rows) - unique} duplicate row(s); compared as one each"
        )
    print(f"\n  {len(remove)} to remove, {len(add)} to add, {unique - len(remove)} unchanged")
    if not remove and not add:
        print("  the lookup already matches the file — nothing to do.")
        return 0
    for verb, batch in (("remove", remove), ("add", add)):
        if batch:
            print(f"\n  will {verb}:")
            print_rows(batch, args.limit, args.width)

    if len(remove) * 2 > unique and not args.force:
        print(
            f"\n  ✗ this would remove {len(remove)} of {unique} rows. If that is right,\n"
            "    re-run with --force; if not, check you have the right file."
        )
        return 1

    batches = len(range(0, len(remove), SYNC_BATCH)) + len(range(0, len(add), SYNC_BATCH))
    print(f"\n→ {batches} request(s): POST {LOOKUP_REMOVE_ENDPOINT}, then {LOOKUP_ADD_ENDPOINT}")
    print(
        f'   body: {{"dataset_name": "{name}", "{args.rows_field}": [<up to {SYNC_BATCH} rows>]}}'
    )
    if not args.commit:
        print("\n  DRY RUN — nothing was sent. Re-run with --commit to apply.")
        return 0

    backup(client, name, rows, datetime.now().strftime("%Y%m%dT%H%M%S"))
    try:
        send_batches(client, LOOKUP_REMOVE_ENDPOINT, name, remove, args.rows_field)
        send_batches(client, LOOKUP_ADD_ENDPOINT, name, add, args.rows_field)
    except RefusedError as exc:
        print(f"  ✗ {exc}")
        print("    The key can read this lookup but not change it; that is a role change.")
        return 1
    except NoSuchEndpointError as exc:
        print(f"  ✗ {exc}")
        return 1
    except CortexApiError as exc:
        print(f"  ✗ {exc.status}: {_err_extra(exc.body or '') or exc.body}")
        print("    The lookup may be part-way changed; the backup above is its prior state.")
        return 1

    left_remove, left_add = diff_rows(lookup_rows(client, name), wanted, columns)
    if not left_remove and not left_add:
        print(f"  ✓ verified: {name} now matches {path.name}")
        return 0
    print(
        f"  ✗ the tenant accepted every request, but {len(left_remove)} row(s) are still\n"
        f"    there that should not be and {len(left_add)} are still missing:"
    )
    print_rows([*left_remove, *left_add], args.limit, args.width)
    return 1


def discover(client: CortexClient, *, list_all: bool) -> tuple[list[tuple[str, str]], bool]:
    """Every dataset this key can see, as ``(name, kind)``, and whether inferred.

    ``list_all`` prints the full inferred table; a search suppresses it, since
    the point of searching is not to read 200 names.
    """
    print(f"→ catalogue: {CATALOGUE_ENDPOINT}")
    try:
        entries = catalogue(client)
    except (RefusedError, NoSuchEndpointError) as exc:
        print(f"  ✗ {exc}")
        print("  falling back to inference from correlation rules\n")
    else:
        candidates = catalogue_candidates(entries)
        lookups = sum(kind == "lookup" for _, kind in candidates)
        tail = "\n\n" if list_all else "\n"
        print(f"  {len(entries)} datasets, {lookups} look like lookups", end=tail)
        return candidates, False

    counts = datasets_referenced_by_rules(client)
    names = sorted(counts, key=lambda n: (-counts[n], n))
    candidates = [(n, "raw" if _RAW_SUFFIX.search(n) else "lookup") for n in names]
    print(f"  {len(names)} distinct datasets referenced by rules")
    if list_all:
        print("  (names without a _raw suffix are the likely lookups)\n")
        width = max((len(n) for n in names), default=10)
        for name, kind in candidates:
            marker = "raw " if kind == "raw" else "LOOK"
            print(f"    {marker}  {counts[name]:4d} refs  {name:<{width}}")
    likely = sum(kind == "lookup" for _, kind in candidates)
    print(
        f"\n  ⚠️  Inferred, not an inventory: {likely} candidate lookups found\n"
        "      because a rule references them. A lookup no rule uses is\n"
        "      invisible here. For the real list, grant the key access to\n"
        f"      {CATALOGUE_ENDPOINT} and re-run."
    )
    return candidates, True


def report_matches(
    hits: list[tuple[str, str]], pattern: str, scanned: int, *, inferred: bool
) -> None:
    """Print search results, or explain what a miss does and does not mean."""
    print(f"\n→ dataset names matching {pattern!r} ({scanned} searched)")
    if not hits:
        print("  no match")
        print("  Names are matched as a substring, case-insensitively; try a")
        print("  shorter fragment, or --regex for a pattern.")
        if inferred:
            print(
                "  This search covered only datasets a correlation rule\n"
                "  references, so a match may exist and be invisible here."
            )
        return
    width = max(len(name) for name, _ in hits)
    for name, kind in sorted(hits):
        print(f"  {name:<{width}}  {label(kind, inferred=inferred)}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="pull_lookups",
        description="List the tenant's lookup datasets, and optionally pull their rows.",
        epilog="Contents are tenant data; nothing is written without --out.",
    )
    parser.add_argument("-p", "--profile", default=None)
    parser.add_argument("--data", action="store_true", help="also fetch each lookup's rows")
    target = parser.add_mutually_exclusive_group()
    target.add_argument("--lookup", metavar="NAME", default=None, help="just this one")
    target.add_argument(
        "--match",
        metavar="TEXT",
        default=None,
        help="only datasets whose name contains TEXT (case-insensitive)",
    )
    parser.add_argument("--regex", action="store_true", help="treat --match as a regex")
    parser.add_argument(
        "--show", action="store_true", help="print the rows to the terminal (implies --data)"
    )
    parser.add_argument(
        "--limit", type=int, default=20, metavar="N", help="rows to print with --show; 0 for all"
    )
    parser.add_argument(
        "--width",
        type=int,
        default=MAX_CELL,
        metavar="N",
        help=f"cut printed values to N chars (default {MAX_CELL}); 0 for whole values",
    )
    parser.add_argument(
        "--out",
        metavar="DIR",
        nargs="?",
        const=DEFAULT_OUT,
        default=None,
        help=f"write JSON here; a bare --out means {DEFAULT_OUT}",
    )
    change = parser.add_argument_group(
        "changing a lookup", "Dry run by default; nothing is sent without --commit."
    )
    change.add_argument(
        "--add",
        metavar="COL=VALUE",
        action="append",
        help="add a row, e.g. --add Service_Account=WIN-ABCD01P (repeat per column)",
    )
    change.add_argument("--remove", metavar="VALUE", default=None, help="remove the row matching")
    change.add_argument("--key", metavar="COLUMN", default=None, help="column --remove matches on")
    change.add_argument(
        "--sync",
        metavar="FILE",
        default=None,
        help="make the lookup hold exactly the rows in FILE (.csv, .tsv, .json, .ndjson)",
    )
    change.add_argument(
        "--force", action="store_true", help="let --sync remove more than half of the lookup"
    )
    change.add_argument("--commit", action="store_true", help="actually send the change")
    change.add_argument(
        "--rows-field",
        metavar="NAME",
        default=ROWS_FIELD,
        dest="rows_field",
        help=f"payload field carrying the rows (default {ROWS_FIELD!r})",
    )
    parser.add_argument("--timeout", type=int, default=90)
    args = parser.parse_args(argv)
    if args.regex and not args.match:
        parser.error("--regex only means something with --match")
    if args.add and args.remove:
        parser.error("--add and --remove change the lookup in opposite directions; run them singly")
    if args.sync and (args.add or args.remove):
        parser.error("--sync replaces --add/--remove; run them singly")
    if (args.add or args.remove or args.sync) and not args.lookup:
        parser.error("--add/--remove/--sync need --lookup NAME: changing a lookup means naming one")
    args.data = args.data or args.show  # asking to see rows is asking to fetch them

    client = CortexClient(load_profile(args.profile), timeout=args.timeout)
    if args.sync:
        return sync_lookup(client, args.lookup, Path(args.sync).expanduser(), args)
    if args.add or args.remove:
        return apply_change(client, args.lookup, args)

    out_dir = safe_output_dir(args.out) if args.out else None
    names: list[str] = []
    inferred = False
    skipped: list[tuple[str, str]] = []

    if args.lookup:
        names = [args.lookup]
    else:
        candidates, inferred = discover(client, list_all=not args.match)
        if args.match:
            matcher = compile_match(args.match, regex=args.regex)
            hits = [(n, k) for n, k in candidates if matcher.search(n)]
            report_matches(hits, args.match, len(candidates), inferred=inferred)
            if not hits:
                return 1
            names = [n for n, k in hits if k in FETCHABLE]
            skipped = [(n, k) for n, k in hits if k not in FETCHABLE]
        else:
            names = [n for n, k in candidates if k in FETCHABLE]

    if not names and not skipped:
        print("no lookups found")
        return 1
    if not args.data:
        if not inferred and not args.match:
            for name in names:
                print(f"    {name}")
        noun = "dataset" if args.match else "lookup"
        print(f"\n{len(names) + len(skipped)} {noun}(s). Re-run with --data to fetch contents.")
        return 0

    for name, kind in skipped:
        print(f"\n  – {name}: {WHY_SKIPPED.get(kind, kind)}, so its rows are not fetched.")
        print("    The lookups endpoint will not serve it; query it with XQL instead.")
    if not names:
        return 1

    print(f"\n→ contents: {LOOKUP_DATA_ENDPOINT}")
    failures = 0
    for name in names:
        try:
            rows = lookup_rows(client, name)
        except (RefusedError, NoSuchEndpointError) as exc:
            print(f"  ✗ {name}: {exc}")
            print("    (this is the endpoint your key cannot use; nothing else will work)")
            return 1
        except Exception as exc:  # one bad lookup must not end the run
            print(f"  ✗ {name}: {type(exc).__name__}: {exc}")
            failures += 1
            continue
        print(f"  ✓ {name}: {len(rows)} rows")
        if args.show:
            print_rows(rows, args.limit, args.width)
        if out_dir:
            write_rows(out_dir, name, rows)
    if out_dir:
        print(f"\nwritten to {out_dir} (0700, files 0600 — outside the repo, never committed)")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
