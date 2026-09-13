"""Move a real dataset from PROD into DEV, then test a rule change against it.

    # 1. capture — from the tenant that has the real events
    python scripts/clone_dataset.py capture --dataset gcp_audit_raw \
        --profile prod --minutes 60 --limit 2000

    # 2. replay — into the tenant you are allowed to break
    python scripts/clone_dataset.py replay ~/xsiam/captures/<name>.ndjson --profile dev
    python scripts/clone_dataset.py replay ~/xsiam/captures/<name>.ndjson --profile dev --commit

    # 3. change the rule in DEV, then ask what the change did to real events
    python scripts/clone_dataset.py compare ~/xsiam/captures/<name>.ndjson \
        --profile dev --before before.xql --after after.xql

What this is for
----------------
A correlation rule is only interesting against the events it will actually see.
Hand-written fixtures (``test_correlation.py``) prove a query is *well formed*;
they cannot tell you that a tightened filter drops 4,000 real events a day, or
that a new exclusion silently swallows the one alert the rule exists to raise.
That question needs production events and a tenant you can break, which is what
this moves between.

The unit of work is a **capture**: an ``.ndjson`` file of events plus a
``.manifest.json`` recording where they came from, what was asked for, what was
redacted, and where they were replayed to. Every step reads the manifest, so
"which tenant did these rows come from" is answered by a file rather than by
memory.

Three things will bite you, so they are handled explicitly
----------------------------------------------------------
**1. ``_time`` is assigned at ingest.** Events pushed through the HTTP Collector
are timestamped when they arrive, not when they happened, unless a parsing rule
extracts the timestamp from the event body. So a capture spanning six hours
replays as one instantaneous burst, and any rule keyed on "N events in M
minutes" answers differently in DEV for reasons that have nothing to do with
your change. The original value is preserved as ``clone_source_time`` on every
event so it is at least *recoverable*, and both ``replay`` and ``compare`` warn
when a query looks time-window dependent. The actual fix is a parsing rule bound
to the replay vendor/product — see ``new_modeling_rule.py``. This script cannot
do it for you and does not pretend the field it adds is a substitute.

**2. Above ~1,000 rows the tenant streams results, and the stream renders every
scalar as a string.** A captured ``port`` of ``443`` comes back as ``"443"``,
gets replayed as ``"443"``, and a rule filtering ``port = 443`` matches nothing
— a failure that looks exactly like a rule bug. Nothing here coerces types back,
because guessing which strings are numbers is how an account id of ``"0012"``
becomes ``12``. Instead the capture records that it was streamed, and every
later step says so loudly. Capture under 1,000 rows when the types matter.

**3. Production events are production data.** They carry real hostnames,
usernames and asset names, and this moves them onto a second tenant and through
a file on your laptop. Captures are written outside the repository, 0600, and
never inside the working tree. ``--redact`` replaces a field's value with a
stable pseudonym (same input, same output, within one capture) so grouping and
``count() by user`` still behave, and ``--drop`` removes a field outright.
Pseudonyms preserve cardinality; they do **not** preserve literal matches, so a
rule filtering on a named account will not fire against a redacted capture.

Safety
------
``replay`` is a dry run until ``--commit``, like every other writing script
here. It refuses to push a capture back into the tenant it came from unless
told to with ``--allow-same-tenant``, because the shape of this workflow — two
profiles, one command line, ``-p`` a keystroke apart — makes that the mistake
worth designing against.
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import os
import re
import secrets
import sys
import time
from copy import deepcopy
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from xsoar_dev.client import CortexApiError, CortexClient  # noqa: E402
from xsoar_dev.config import credentials_path, load_profile  # noqa: E402
from xsoar_dev.xql import INLINE_LIMIT, XqlError, run_query  # noqa: E402

INGEST_ENDPOINT = "/logs/v1/xsiam"
DEFAULT_OUT = "~/xsiam/captures"

# The token a rule query uses to stand in for "wherever the replay landed", so
# the same .xql file works against the capture without being edited. Same
# convention as test_correlation.py.
DATASET_TOKEN = "$dataset"

# Fields this script adds to every captured event. They are what makes an event
# traceable through the round trip: `compare` joins on the id, and the source
# time is the only surviving record of when the event really happened.
ID_FIELD = "clone_id"
SOURCE_TIME_FIELD = "clone_source_time"
BATCH_FIELD = "clone_batch"

# Dataset names are lower snake case and the tenant derives one from the vendor
# and product headers, so both are checked here rather than arriving later as a
# query against a dataset that does not exist.
NAME_RE = re.compile(r"^[a-z][a-z0-9_]*$")

# Conservative. The collector's documented ceiling is larger, but a rejected
# push costs a round trip and tells you little, whereas an extra batch costs
# nothing. Measured against the uncompressed body; gzip does the rest.
MAX_BATCH_BYTES = 4 * 1024 * 1024
MAX_BATCH_EVENTS = 5_000

# Events are queryable a short while after they are accepted. `compare` polls
# rather than failing, because "0 rows" from an ingest that has not landed yet
# reads identically to "your rule matches nothing".
DEFAULT_SETTLE = 180

# Stages that change a row's shape away from "an event". Replaying the output of
# an aggregation is meaningless — there is no event to re-ingest — so a capture
# query containing one is refused rather than half-working.
RESHAPING = re.compile(r"\|\s*(comp|join|transaction|iploc|arrayexpand|bin)\b", re.IGNORECASE)

# Presence of any of these means the rule's answer depends on how events are
# spread over time, which is exactly what replay destroys. Deliberately a copy
# of the table in test_correlation.py: scripts/ is documented as independently
# removable, and a script that imports a sibling script is not that.
TIME_DEPENDENT = re.compile(
    r"\b(bin|timeframe|window|earliest|latest|first_time|last_time|timestamp_diff"
    r"|to_timestamp|current_time|time_frame)\b|_time\s*[<>]",
    re.IGNORECASE,
)


class CloneError(RuntimeError):
    """The capture, the replay or the comparison cannot proceed."""


# --------------------------------------------------------------------------
# The capture file: events plus where they came from
# --------------------------------------------------------------------------


@dataclass
class Manifest:
    """Provenance for one capture. Written beside the events, read by every step.

    This exists so that the tenant a set of production events came from is a
    fact on disk rather than something you remember about a filename. ``replay``
    refuses a same-tenant push by reading ``source_tenant`` from here.
    """

    capture_id: str
    created: str
    source_profile: str
    source_tenant: str
    dataset: str
    query: str
    minutes: int
    limit: int
    matched: int = 0
    captured: int = 0
    streamed: bool = False
    cost: float = 0.0
    redacted: list[str] = field(default_factory=list)
    dropped: list[str] = field(default_factory=list)
    replayed_to: str | None = None
    replayed_tenant: str | None = None
    replayed_at: str | None = None
    replayed_events: int = 0

    @property
    def truncated(self) -> bool:
        """True when the tenant matched more events than were fetched."""
        return self.matched > self.captured

    def to_json(self) -> str:
        return json.dumps(self.__dict__, indent=2, sort_keys=True)

    @classmethod
    def from_json(cls, text: str) -> Manifest:
        data = json.loads(text)
        known = {k: v for k, v in data.items() if k in cls.__dataclass_fields__}
        return cls(**known)


def manifest_path(events_path: Path) -> Path:
    """The manifest that belongs to an events file: ``x.ndjson`` → ``x.manifest.json``."""
    return events_path.with_suffix("").with_suffix(".manifest.json")


def load_capture(events_path: Path) -> tuple[list[dict], Manifest]:
    """Read an events file and its manifest, or say precisely which is missing."""
    if not events_path.exists():
        raise CloneError(f"no capture at {events_path}")
    mpath = manifest_path(events_path)
    if not mpath.exists():
        raise CloneError(
            f"no manifest at {mpath}.\n"
            "  The manifest records which tenant these events came from, and "
            "replay refuses to run without it."
        )
    events = []
    for number, line in enumerate(events_path.read_text(encoding="utf-8").splitlines(), start=1):
        line = line.strip()
        if not line:
            continue
        try:
            events.append(json.loads(line))
        except json.JSONDecodeError as exc:
            raise CloneError(f"{events_path} line {number} is not JSON: {line[:120]}") from exc
    return events, Manifest.from_json(mpath.read_text(encoding="utf-8"))


def safe_output_dir(raw: str) -> Path:
    """Resolve an output directory, refusing anywhere inside this repository.

    Duplicated from run_xql.py for the reason given at ``RESHAPING`` above. The
    rule it enforces is the one the pre-commit hook exists to back up: a capture
    is a tenant export, and tenant exports do not go in the working tree.
    """
    out = Path(raw).expanduser().resolve()
    repo = Path(__file__).resolve().parent.parent
    if out == repo or repo in out.parents:
        raise CloneError(
            f"refusing to write production events inside the repository ({out}).\n"
            f"  Write outside the working tree — a bare --out uses {DEFAULT_OUT}"
        )
    out.mkdir(parents=True, exist_ok=True)
    out.chmod(0o700)
    return out


# --------------------------------------------------------------------------
# Reshaping an XQL row back into something re-ingestable
# --------------------------------------------------------------------------


def _get_path(event: dict, path: str) -> tuple[Any, bool]:
    """Read a dotted path. Returns (value, found)."""
    node: Any = event
    for part in path.split("."):
        if not isinstance(node, dict) or part not in node:
            return None, False
        node = node[part]
    return node, True


def _set_path(event: dict, path: str, value: Any) -> None:
    node = event
    parts = path.split(".")
    for part in parts[:-1]:
        nxt = node.get(part)
        if not isinstance(nxt, dict):
            nxt = {}
            node[part] = nxt
        node = nxt
    node[parts[-1]] = value


def _del_path(event: dict, path: str) -> bool:
    node: Any = event
    parts = path.split(".")
    for part in parts[:-1]:
        if not isinstance(node, dict) or part not in node:
            return False
        node = node[part]
    if isinstance(node, dict) and parts[-1] in node:
        del node[parts[-1]]
        return True
    return False


def pseudonym(value: Any, salt: bytes, path: str) -> str:
    """A stable stand-in for one value, within one capture.

    Same input gives the same output, so ``count() by user`` still counts the
    right number of distinct users and a dedup key still dedups. Different
    captures use different salts and are deliberately not comparable — the salt
    is generated per run and never written down, so nothing on disk turns a
    pseudonym back into a name.
    """
    digest = hashlib.sha256(salt + repr(value).encode("utf-8")).hexdigest()[:10]
    return f"{path.rsplit('.', 1)[-1]}-{digest}"


def prepare(
    rows: list[dict],
    *,
    capture_id: str,
    redact: list[str],
    drop: list[str],
) -> tuple[list[dict], dict[str, int]]:
    """Turn XQL result rows into events the collector will accept.

    Three things happen, in this order:

    * every tenant-internal field is stripped. XQL hands back ``_time``, ``_id``,
      ``_vendor``, ``_collector_name`` and friends; they describe the *previous*
      ingest, and pushing them back sets nothing while making the DEV events
      look like they came from somewhere they did not. ``_time`` is kept, under
      a name of ours, because it is the only record of when the event happened.
    * ``--drop`` fields are removed and ``--redact`` fields are pseudonymised.
    * an id is added, so ``compare`` can say *which* events a rule change gained
      or lost rather than only how many.

    Returns the events and a count of what each redaction actually matched — a
    redaction that matched nothing is almost always a mistyped field name, and
    silently redacting nothing is the failure mode worth reporting.
    """
    salt = secrets.token_bytes(16)
    hits: dict[str, int] = dict.fromkeys([*redact, *drop], 0)
    events: list[dict] = []

    for index, row in enumerate(rows):
        # Deep, not shallow. A shallow copy shares every nested dict with the
        # caller, so redacting protoPayload.caller would rewrite the row the
        # caller still holds — a redaction routine quietly editing its own
        # input is the last place that should be true.
        event = deepcopy({k: v for k, v in row.items() if not k.startswith("_")})

        if ID_FIELD in event or SOURCE_TIME_FIELD in event:
            raise CloneError(
                f"event {index} already has a '{ID_FIELD}' or '{SOURCE_TIME_FIELD}' field. "
                "These are added by this script and would be overwritten; rename the "
                "source field, or capture a projection that excludes it."
            )

        for path in drop:
            if _del_path(event, path):
                hits[path] += 1
        for path in redact:
            value, found = _get_path(event, path)
            if found:
                _set_path(event, path, pseudonym(value, salt, path))
                hits[path] += 1

        event[ID_FIELD] = f"{capture_id}-{index:06d}"
        event[BATCH_FIELD] = capture_id
        if "_time" in row:
            event[SOURCE_TIME_FIELD] = row["_time"]
        events.append(event)

    return events, hits


# --------------------------------------------------------------------------
# Talking to the tenants
# --------------------------------------------------------------------------


def ingest_token(profile_name: str | None) -> str | None:
    """The ingestion token for a profile, from the environment or the creds file.

    Not the public_api key. Duplicated from test_correlation.py, deliberately —
    see ``RESHAPING``. Environment wins so a one-off run needs no file edit.
    """
    from_env = os.environ.get("XSIAM_INGEST_TOKEN")
    if from_env:
        return from_env
    path = credentials_path()
    if not path.exists():
        return None
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    except (yaml.YAMLError, OSError):
        return None
    name = profile_name or os.environ.get("XSOAR_PROFILE") or "default"
    token = (data.get(name) or {}).get("ingest_token")
    return str(token) if token and not str(token).startswith("REPLACE") else None


def batches(events: list[dict], max_bytes: int, max_events: int) -> list[list[dict]]:
    """Split events into bodies the collector will take in one request.

    Sized on the uncompressed body: gzip ratios on log JSON are good but vary by
    dataset, so budgeting on the compressed size means the batch size depends on
    how compressible today's events happen to be.
    """
    out: list[list[dict]] = []
    current: list[dict] = []
    size = 0
    for event in events:
        line = len(json.dumps(event).encode("utf-8")) + 1
        if current and (size + line > max_bytes or len(current) >= max_events):
            out.append(current)
            current, size = [], 0
        current.append(event)
        size += line
    if current:
        out.append(current)
    return out


def payload(events: list[dict]) -> bytes:
    """Gzipped NDJSON, one event per line — what ``logs/v1/xsiam`` expects."""
    body = "\n".join(json.dumps(event) for event in events)
    return gzip.compress(body.encode("utf-8"))


def dataset_name(vendor: str, product: str) -> str:
    """What the tenant will call the dataset built from these headers."""
    return f"{vendor}_{product}_raw"


def replay_target(manifest: Manifest, args: argparse.Namespace) -> tuple[str, str]:
    """Work out the vendor/product the replay should land under.

    Defaults to ``clone_<source dataset>``, so the replayed dataset is visibly
    not the real one and cannot be confused with it in a dataset list. The
    source's own ``_raw`` suffix is stripped first, because the tenant appends
    one and ``clone_gcp_audit_raw_raw`` helps nobody.
    """
    vendor = args.vendor or "clone"
    stem = re.sub(r"_raw$", "", manifest.dataset)
    product = args.product or stem
    if args.isolate:
        product = f"{product}_{manifest.capture_id}"
    for label, value in (("vendor", vendor), ("product", product)):
        if not NAME_RE.match(value):
            raise CloneError(
                f"{label} {value!r} is not a valid dataset name part — lower case, "
                "starting with a letter, letters/digits/underscore only."
            )
    return vendor, product


# --------------------------------------------------------------------------
# capture
# --------------------------------------------------------------------------


def capture(args: argparse.Namespace) -> int:
    """Pull events out of the source tenant and write them to disk."""
    if not args.dataset and not args.query:
        raise CloneError("give --dataset, or --query for a filtered capture")
    query = args.query or f"dataset = {args.dataset} | limit {args.limit}"
    if RESHAPING.search(query):
        raise CloneError(
            "the capture query reshapes rows (comp/join/transaction/...). Those rows "
            "are aggregates, not events, and there is nothing to re-ingest.\n"
            "  Capture the events themselves and aggregate in the rule under test."
        )

    profile = load_profile(args.profile)
    client = CortexClient(profile, timeout=args.timeout)
    # Lower snake case throughout: under --isolate this id becomes part of a
    # dataset name, and dataset names admit no upper case. An ISO-ish "T"
    # here made every --isolate replay fail its own name check.
    capture_id = datetime.now(UTC).strftime("%Y%m%d_%H%M%S")

    print(f"\n▸ capture from {profile.name} [{profile.public_api_url}]")
    print(f"  {query}")
    print(f"  window: {args.minutes or 'tenant default'} minute(s), limit {args.limit}")

    try:
        result = run_query(client, query, minutes=args.minutes, limit=args.limit, wait=args.wait)
    except XqlError as exc:
        raise CloneError(f"query failed: {exc}") from exc

    if not result.rows:
        print("\n  ✗ 0 events matched. Nothing captured.")
        print("    Widen --minutes, or check the dataset name with run_xql.py --datamodel")
        return 1

    # The stream path stringifies every scalar (see the module docstring). Which
    # path was used is only visible in the raw reply, so it is read here and
    # recorded once rather than re-derived by every later step.
    streamed = isinstance(result.raw.get("results"), dict) and bool(
        result.raw["results"].get("stream_id")
    )

    events, hits = prepare(result.rows, capture_id=capture_id, redact=args.redact, drop=args.drop)

    out = safe_output_dir(args.out)
    stem = re.sub(r"[^a-z0-9_]+", "_", (args.dataset or "query").lower())
    events_path = out / f"{stem}-{capture_id}.ndjson"
    with events_path.open("w", encoding="utf-8") as fh:
        for event in events:
            fh.write(json.dumps(event) + "\n")
    events_path.chmod(0o600)

    manifest = Manifest(
        capture_id=capture_id,
        created=datetime.now(UTC).isoformat(timespec="seconds"),
        source_profile=profile.name,
        source_tenant=profile.public_api_url,
        dataset=args.dataset or "query",
        query=query,
        minutes=args.minutes,
        limit=args.limit,
        matched=result.matched,
        captured=len(events),
        streamed=streamed,
        cost=result.cost,
        redacted=list(args.redact),
        dropped=list(args.drop),
    )
    mpath = manifest_path(events_path)
    mpath.write_text(manifest.to_json(), encoding="utf-8")
    mpath.chmod(0o600)

    print(f"\n  ✓ {len(events)} event(s) → {events_path}")
    print(f"    manifest      {mpath}")
    left = f", {result.remaining} left" if result.remaining else ""
    print(f"    cost {result.cost:.4f}{left}")

    for path, count in hits.items():
        verb = "redacted" if path in args.redact else "dropped"
        mark = "✓" if count else "⚠"
        print(f"    {mark} {verb} {path}: {count} event(s)" + ("" if count else " — mistyped?"))

    if manifest.truncated:
        print(
            f"\n  ⚠ the tenant matched {result.matched} events and {len(events)} were fetched.\n"
            "    This capture is a sample, not the population — a rule comparison over it\n"
            "    bounds the change, it does not measure it. Raise --limit to close the gap."
        )
    if streamed:
        print(
            f"\n  ⚠ more than {INLINE_LIMIT} rows, so the tenant streamed them, and the stream\n"
            '    renders EVERY scalar as a string: 443 arrives as "443". Nothing here\n'
            '    coerces it back (that is how "0012" becomes 12). A rule comparing a\n'
            "    numeric field will not match this capture. Re-capture under\n"
            f"    {INLINE_LIMIT} rows if your rule filters on numbers."
        )
    print("\n  This file is production data. Next: replay it with --profile <dev>.")
    return 0


# --------------------------------------------------------------------------
# replay
# --------------------------------------------------------------------------


def replay(args: argparse.Namespace) -> int:
    """Push a capture into the target tenant. Dry run unless --commit."""
    import requests

    events, manifest = load_capture(Path(args.capture).expanduser())
    profile = load_profile(args.profile)
    vendor, product = replay_target(manifest, args)
    target = dataset_name(vendor, product)
    chunks = batches(events, args.batch_bytes, MAX_BATCH_EVENTS)

    print(f"\n▸ replay {manifest.captured} event(s) captured {manifest.created}")
    print(f"  from  {manifest.source_profile} [{manifest.source_tenant}]")
    print(f"  into  {profile.name} [{profile.public_api_url}]")
    print(f"  lands in dataset: {target}")
    print(f"  headers: vendor: {vendor}, product: {product}, format: json, gzip")
    print(f"  {len(chunks)} request(s), {sum(len(payload(c)) for c in chunks)} bytes gzipped")

    if profile.public_api_url == manifest.source_tenant and not args.allow_same_tenant:
        raise CloneError(
            "this capture came from the tenant you are pushing it into.\n"
            f"  source and target are both {manifest.source_tenant}\n"
            "  That is almost always a wrong --profile. Pass --allow-same-tenant if it is not."
        )
    if manifest.streamed:
        print(
            "\n  ⚠ this capture was streamed, so its scalars are strings (see capture "
            "output).\n    Rules filtering numeric fields will not match it."
        )
    print(
        "\n  ⚠ _time is assigned at ingest. These events will all land at roughly now,\n"
        f"    whatever they say. Their real timestamps are on each event as\n"
        f"    '{SOURCE_TIME_FIELD}', but a rule reading _time will not see them without a\n"
        f"    parsing rule bound to vendor '{vendor}' / product '{product}'."
    )

    if not args.commit:
        print("\n  ✓ dry run — nothing was sent. Add --commit to push.")
        return 0

    token = ingest_token(args.profile)
    if not token:
        raise CloneError(
            "no ingestion token for this profile. It is not the public_api key — mint one at\n"
            "  Settings → Data Sources → Add Data Source → Custom Integrations → HTTP Collector,\n"
            f"  then set $XSIAM_INGEST_TOKEN or add ingest_token to {credentials_path()}"
        )

    session = requests.Session()
    session.verify = profile.verify
    if profile.proxy:
        session.proxies = {"http": profile.proxy, "https": profile.proxy}

    sent = 0
    for number, chunk in enumerate(chunks, start=1):
        response = session.post(
            f"{profile.public_api_url}{INGEST_ENDPOINT}",
            data=payload(chunk),
            headers={
                "authorization": token,
                "format": "json",
                "vendor": vendor,
                "product": product,
                "content-encoding": "gzip",
            },
            timeout=args.timeout,
        )
        if not response.ok:
            # Reported verbatim: the tenant's own words are what distinguish a
            # bad token from a rejected body, and paraphrasing loses that.
            print(
                f"\n  ✗ batch {number}/{len(chunks)} failed: "
                f"{response.status_code} {response.text[:300]}"
            )
            print(f"    {sent} event(s) were accepted before this. The dataset is partial.")
            return 1
        sent += len(chunk)
        print(f"    batch {number}/{len(chunks)}: {len(chunk)} event(s) accepted")

    manifest.replayed_to = target
    manifest.replayed_tenant = profile.public_api_url
    manifest.replayed_at = datetime.now(UTC).isoformat(timespec="seconds")
    manifest.replayed_events = sent
    manifest_path(Path(args.capture).expanduser()).write_text(manifest.to_json(), encoding="utf-8")

    print(f"\n  ✓ {sent} event(s) accepted into {target}")
    print("    Events take a minute or two to become queryable; compare waits for them.")
    print(f"    Next: change the rule in DEV, then compare --before/--after against {target}")
    return 0


# --------------------------------------------------------------------------
# compare
# --------------------------------------------------------------------------


def read_query(raw: str) -> str:
    """A query given inline, or the path to a file holding one."""
    path = Path(raw).expanduser()
    if path.exists() and path.is_file():
        return path.read_text(encoding="utf-8").strip()
    return raw.strip()


def matched_ids(rows: list[dict]) -> tuple[set[str], int]:
    """The clone ids in a result set, and how many rows carried none.

    A rule that aggregates has no per-event id left to report, which is a
    limitation worth naming rather than a bug: the counts still compare, the
    identities do not.
    """
    ids = {str(row[ID_FIELD]) for row in rows if row.get(ID_FIELD) is not None}
    return ids, len(rows) - len(ids)


def wait_for_events(
    client: CortexClient, dataset: str, expected: int, settle: int, limit: int
) -> int:
    """Poll until the replayed events are queryable, or give up saying so.

    Without this, a comparison run straight after a replay reads an empty
    dataset, both queries match nothing, and the honest report "your change made
    no difference" is wrong for a reason nobody would guess.
    """
    probe = f"dataset = {dataset} | fields {ID_FIELD} | limit {limit}"
    deadline = time.monotonic() + settle
    seen = 0
    while True:
        try:
            result = run_query(client, probe, minutes=0, limit=limit)
        except XqlError as exc:
            raise CloneError(f"could not read {dataset}: {exc}") from exc
        seen = result.matched
        if seen >= expected or time.monotonic() > deadline:
            return seen
        print(f"    {seen}/{expected} event(s) queryable, waiting…")
        time.sleep(10)


def compare(args: argparse.Namespace) -> int:
    """Run the rule before and after, over the same replayed events, and diff."""
    capture_path = Path(args.capture).expanduser()
    _, manifest = load_capture(capture_path)

    dataset = args.dataset or manifest.replayed_to
    if not dataset:
        raise CloneError(
            "this capture has not been replayed, so there is nothing to compare against.\n"
            "  Run the replay step with --commit first, or name a dataset with --dataset."
        )

    profile = load_profile(args.profile)
    if (
        manifest.replayed_tenant
        and profile.public_api_url != manifest.replayed_tenant
        and not args.dataset
    ):
        raise CloneError(
            f"this capture was replayed into {manifest.replayed_tenant}, but --profile "
            f"{profile.name} points at {profile.public_api_url}.\n"
            "  Pass the profile it was replayed into, or --dataset to override."
        )

    before = read_query(args.before).replace(DATASET_TOKEN, dataset)
    after = read_query(args.after).replace(DATASET_TOKEN, dataset)
    if before == after:
        raise CloneError("--before and --after are the same query; there is nothing to compare")

    client = CortexClient(profile, timeout=args.timeout)
    print(f"\n▸ compare over {dataset} [{profile.public_api_url}]")
    print(
        f"  {manifest.replayed_events or manifest.captured} replayed event(s) "
        f"from {manifest.source_tenant}"
    )

    expected = manifest.replayed_events or manifest.captured
    seen = wait_for_events(client, dataset, expected, args.settle, args.limit)
    if seen == 0:
        raise CloneError(
            f"{dataset} holds no events. Either the replay has not landed yet "
            f"(waited {args.settle}s) or the dataset name is wrong."
        )
    if seen < expected:
        print(f"  ⚠ {seen}/{expected} event(s) queryable after {args.settle}s; comparing anyway")

    for label, query in (("before", before), ("after", after)):
        if TIME_DEPENDENT.search(query):
            print(
                f"  ⚠ the {label} query looks time-window dependent, and every replayed\n"
                f"    event carries an ingest timestamp of ~now. Read {SOURCE_TIME_FIELD}, or\n"
                "    bind a parsing rule, before believing this result."
            )

    results = {}
    for label, query in (("before", before), ("after", after)):
        try:
            results[label] = run_query(client, query, minutes=args.minutes, limit=args.limit)
        except XqlError as exc:
            raise CloneError(f"the {label} query failed: {exc}") from exc

    old, new = results["before"], results["after"]
    old_ids, old_anon = matched_ids(old.rows)
    new_ids, new_anon = matched_ids(new.rows)

    print(f"\n  before: {old.matched} row(s)")
    print(f"  after:  {new.matched} row(s)   ({new.matched - old.matched:+d})")
    print(f"  cost {old.cost + new.cost:.4f}")

    if old_anon or new_anon:
        print(
            f"\n  ⚠ {old_anon + new_anon} row(s) carry no {ID_FIELD} — an aggregating rule\n"
            "    returns groups, not events, so only the counts above are comparable."
        )
        if not old_ids and not new_ids:
            return 0 if old.matched == new.matched or not args.fail_on_change else 1

    gained = sorted(new_ids - old_ids)
    lost = sorted(old_ids - new_ids)
    kept = old_ids & new_ids

    print(f"\n  kept    {len(kept)} event(s) matched by both")
    print(f"  gained  {len(gained)} event(s) the change starts matching")
    print(f"  lost    {len(lost)} event(s) the change stops matching")

    for label, ids in (("gained", gained), ("lost", lost)):
        for clone_id in ids[: args.show]:
            print(f"    {label:7} {clone_id}")
        if len(ids) > args.show:
            print(f"    {'':7} … and {len(ids) - args.show} more (--show N)")

    if old.truncated or new.truncated:
        print(
            "\n  ⚠ a query hit the fetch limit, so this diff is over a prefix of the\n"
            "    matches, not all of them. Raise --limit."
        )
    if manifest.truncated:
        print(
            f"\n  ⚠ the capture itself is a sample ({manifest.captured} of "
            f"{manifest.matched} matching events in PROD).\n"
            "    Scale these numbers with that in mind."
        )

    changed = bool(gained or lost)
    if not changed:
        print("\n  ✓ no event changed classification")
    return 1 if changed and args.fail_on_change else 0


# --------------------------------------------------------------------------


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="clone_dataset",
        description="Capture a dataset from one tenant, replay it into another, "
        "and diff a rule change over it.",
        epilog="Captures are production data: written outside the repo, 0600. "
        "replay is a dry run until --commit.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    cap = sub.add_parser("capture", help="pull events out of the source (PROD) tenant")
    cap.add_argument("--dataset", help="the dataset to capture, e.g. gcp_audit_raw")
    cap.add_argument("-q", "--query", help="capture a filtered subset instead of a whole dataset")
    cap.add_argument("-p", "--profile", default=None, help="source profile (your PROD)")
    cap.add_argument(
        "--minutes",
        type=int,
        default=60,
        metavar="N",
        help="window to scan (default 60; 0 for the tenant's own default)",
    )
    cap.add_argument(
        "--limit",
        type=int,
        default=500,
        metavar="N",
        help=f"events to fetch (default 500; over {INLINE_LIMIT} stringifies scalars)",
    )
    cap.add_argument(
        "--redact",
        action="append",
        default=[],
        metavar="FIELD",
        help="replace this field with a stable pseudonym; repeatable, dotted paths ok",
    )
    cap.add_argument(
        "--drop",
        action="append",
        default=[],
        metavar="FIELD",
        help="remove this field entirely; repeatable",
    )
    cap.add_argument(
        "--out",
        default=DEFAULT_OUT,
        metavar="DIR",
        help=f"where to write the capture (default {DEFAULT_OUT})",
    )
    cap.add_argument("--wait", type=int, default=180, metavar="SECS", help="how long to poll")
    cap.add_argument("--timeout", type=int, default=90)
    cap.set_defaults(handler=capture)

    rep = sub.add_parser("replay", help="push a capture into the target (DEV) tenant")
    rep.add_argument("capture", help="the .ndjson file written by capture")
    rep.add_argument("-p", "--profile", default=None, help="target profile (your DEV)")
    rep.add_argument("--vendor", default=None, help="vendor header (default: clone)")
    rep.add_argument("--product", default=None, help="product header (default: the source dataset)")
    rep.add_argument(
        "--isolate",
        action="store_true",
        help="append the capture id to the product, so replays cannot mix",
    )
    rep.add_argument("--commit", action="store_true", help="actually send; otherwise a dry run")
    rep.add_argument(
        "--allow-same-tenant",
        action="store_true",
        help="permit replaying into the tenant the capture came from",
    )
    rep.add_argument("--batch-bytes", type=int, default=MAX_BATCH_BYTES, metavar="N")
    rep.add_argument("--timeout", type=int, default=90)
    rep.set_defaults(handler=replay)

    cmp_ = sub.add_parser("compare", help="diff a rule change over the replayed events")
    cmp_.add_argument("capture", help="the .ndjson file whose replay to query")
    cmp_.add_argument(
        "--before",
        required=True,
        metavar="XQL",
        help=f"the current rule query, or a file holding it ({DATASET_TOKEN} ok)",
    )
    cmp_.add_argument("--after", required=True, metavar="XQL", help="the changed rule query")
    cmp_.add_argument("-p", "--profile", default=None, help="target profile (your DEV)")
    cmp_.add_argument(
        "--dataset", default=None, help="query this dataset instead of the one the manifest records"
    )
    cmp_.add_argument("--minutes", type=int, default=60, metavar="N")
    cmp_.add_argument("--limit", type=int, default=1000, metavar="N", help="rows to fetch per side")
    cmp_.add_argument(
        "--settle",
        type=int,
        default=DEFAULT_SETTLE,
        metavar="SECS",
        help="how long to wait for replayed events to become queryable",
    )
    cmp_.add_argument(
        "--show", type=int, default=10, metavar="N", help="how many gained/lost ids to list"
    )
    cmp_.add_argument(
        "--fail-on-change",
        action="store_true",
        help="exit non-zero when any event changes classification (for CI)",
    )
    cmp_.add_argument("--timeout", type=int, default=90)
    cmp_.set_defaults(handler=compare)

    args = parser.parse_args(argv)
    try:
        return int(args.handler(args))
    except CloneError as exc:
        print(f"\n✗ {exc}")
        return 1
    except CortexApiError as exc:
        print(f"\n✗ {exc}")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
