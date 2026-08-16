"""Test a correlation rule against example logs, offline first.

    python scripts/test_correlation.py rule_creator/fixtures/gcp_sa_key.yaml
    python scripts/test_correlation.py rule_creator/fixtures/       # a whole directory
    python scripts/test_correlation.py fixture.yaml --show-payload  # what would be pushed
    python scripts/test_correlation.py fixture.yaml --live          # push and assert

What this is for
----------------
A correlation rule is a query plus a wrapper (schedule, dedup, severity, field
mapping). This tests the *query*, which is the part you can put example logs
through. The wrapper is not testable from outside the tenant and this does not
pretend otherwise — see the caveats at the bottom of ``--help``.

Why offline is the default
--------------------------
There is no XQL engine outside a tenant, so the only way to know a query
returns the right rows is to run it on one. But most rules that fail do not
fail on XQL semantics — they fail because a field name was guessed. That check
needs example logs and a query, not a tenant, so it runs first and for free.

The dry run reports:

  * fields the query reads that no example event contains (the usual bug)
  * ``xdm.`` references in a rule declared ``target: raw``, and vice versa
  * events whose timestamps will not survive ingest the way you expect
  * the exact query, dataset name and payload ``--live`` would send

On the live path
----------------
``--live`` pushes each scenario's events to its own dataset and runs the query
against it, so scenarios cannot contaminate each other and neither can touch
production data. It needs an **ingestion token**, which is not the public_api
key the rest of this toolkit uses:

    Settings → Data Sources → Add Data Source → Custom Integrations
                            → HTTP Collector

Put it in ``~/.xsoar/credentials.yaml`` as ``ingest_token`` under the profile,
or pass it as ``$XSIAM_INGEST_TOKEN``. The push goes to ``logs/v1/xsiam`` as
gzipped NDJSON, which is the same route demisto-sdk uses to test modeling
rules.

**The live path has not been exercised against a tenant.** It is written from
the documented endpoint and demisto-sdk's own client, and the dry run prints
the exact bytes it would send so you can check them by eye first. Treat the
first live run as part of the test.

Two things the dry run cannot save you from
-------------------------------------------
``_time`` is assigned at ingest unless a parsing rule extracts it from the
event. Pushing three events dated an hour apart gives you three events dated
*now*, so a rule keyed on "N events within M minutes" will see one burst. The
dry run warns when a query looks time-window dependent, but the fix is a
parsing rule, not a fixture edit.

Modeling is the same story. Events pushed under your own vendor/product arrive
unmodeled, so a ``target: datamodel`` rule has no ``xdm.`` fields to read until
a modeling rule is bound to *that* vendor/product — scaffold one with
``new_modeling_rule.py`` and upload it before the live run.
"""

from __future__ import annotations

import argparse
import gzip
import json
import os
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from xsoar_dev.config import credentials_path, load_profile  # noqa: E402

INGEST_ENDPOINT = "/logs/v1/xsiam"
DATASET_TOKEN = "$dataset"

# Dataset names are lower snake case, and the tenant derives one from the
# vendor and product headers. Rejected here so the failure names the fixture
# key rather than arriving later as an empty query result.
NAME_RE = re.compile(r"^[a-z][a-z0-9_]*$")

# A scenario's name becomes part of its dataset name. Truncated so a
# descriptive title does not produce a dataset nobody can read in the console.
SLUG_MAX = 24

FIXTURE_KEYS = {
    "name",
    "description",
    "vendor",
    "product",
    "target",
    "query",
    "scenarios",
    "time_field",
}
SCENARIO_KEYS = {"name", "should_fire", "events", "events_file", "expect_rows", "expect_fields"}
TARGETS = ("raw", "datamodel")

# Where an event's own timestamp usually lives. Only used to tell you whether
# the fixture has one at all; the tenant does not read these without a parsing
# rule (see the module docstring).
TIME_FIELDS = ("timestamp", "_time", "eventTime", "receiveTimestamp", "time", "@timestamp")

# XQL stages and functions whose presence means the rule's answer depends on
# how events are spread over time — the case where ingest-assigned _time
# quietly changes the result.
TIME_DEPENDENT = re.compile(
    r"\b(bin|timeframe|window|earliest|latest|first_time|last_time|timestamp_diff"
    r"|to_timestamp|current_time|time_frame)\b|_time\s*[<>]",
    re.IGNORECASE,
)

# A dotted path in a query is a nested-JSON field access, which is exactly the
# thing people get wrong. Bare single-token names are not checked: they are
# indistinguishable from aliases, stage keywords and function names without
# parsing XQL properly, and a field checker that cries wolf gets switched off.
DOTTED_RE = re.compile(r"\b[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)+\b")

# Dotted things that are not field references.
NOT_FIELDS = re.compile(r"^(?:xdm|_)|^(?:dataset|preset|datamodel|config)\b")


class FixtureError(RuntimeError):
    """The fixture file is not usable. Distinct from the rule being wrong."""


@dataclass
class Problem:
    """One thing wrong, or worth knowing, about a fixture."""

    level: str  # "error" | "warn"
    where: str
    message: str

    def __str__(self) -> str:
        mark = "✗" if self.level == "error" else "⚠"
        return f"  {mark} {self.where}: {self.message}"


@dataclass
class Scenario:
    """One set of example logs and what the rule should do with them."""

    name: str
    should_fire: bool
    events: list[dict]
    expect_rows: int | None = None
    expect_fields: dict[str, Any] = field(default_factory=dict)

    @property
    def slug(self) -> str:
        """The scenario name as a dataset-name component.

        Truncated, because the whole name goes into a dataset name and a
        sentence-length scenario title produces one nobody can read in the
        console. Collisions after truncation are caught in check_shape.
        """
        return re.sub(r"[^a-z0-9]+", "_", self.name.lower())[:SLUG_MAX].strip("_")


@dataclass
class Fixture:
    """A correlation rule's query, and the scenarios it is tested against."""

    path: Path
    name: str
    vendor: str
    product: str
    query: str
    scenarios: list[Scenario]
    target: str = "raw"
    description: str = ""
    time_field: str | None = None

    def dataset_for(self, scenario: Scenario, run_id: str = "") -> str:
        """The dataset one scenario's events land in.

        Per scenario, not per fixture: a benign scenario sharing a dataset with
        the positive one would match the positive one's events and the rule
        would look broken for a reason that is the harness's fault.
        """
        parts = [self.vendor, self.product, scenario.slug, *([run_id] if run_id else [])]
        return f"{'_'.join(parts)}_raw"

    def render(self, dataset: str) -> str:
        """The query with ``$dataset`` resolved to a real dataset name."""
        return self.query.replace(DATASET_TOKEN, dataset)


# --------------------------------------------------------------------------
# Loading
# --------------------------------------------------------------------------


def load_fixture(path: Path) -> Fixture:
    """Read and structurally validate one fixture file.

    Unknown keys are rejected rather than ignored. A misspelled ``should_fire``
    silently defaulting to false is a test that passes by not testing.
    """
    try:
        raw = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    except yaml.YAMLError as exc:
        raise FixtureError(f"{path}: not valid YAML — {exc}") from exc
    if not isinstance(raw, dict):
        raise FixtureError(f"{path}: expected a mapping at the top level")

    unknown = set(raw) - FIXTURE_KEYS
    if unknown:
        raise FixtureError(
            f"{path}: unknown key(s) {sorted(unknown)}; expected {sorted(FIXTURE_KEYS)}"
        )
    missing = {"name", "vendor", "product", "query", "scenarios"} - set(raw)
    if missing:
        raise FixtureError(f"{path}: missing required key(s) {sorted(missing)}")

    target = raw.get("target", "raw")
    if target not in TARGETS:
        raise FixtureError(f"{path}: target must be one of {TARGETS}, got {target!r}")

    scenarios = [_load_scenario(path, entry, i) for i, entry in enumerate(raw["scenarios"])]
    if not scenarios:
        raise FixtureError(f"{path}: no scenarios — nothing to test")

    return Fixture(
        path=path,
        name=str(raw["name"]),
        vendor=str(raw["vendor"]),
        product=str(raw["product"]),
        query=str(raw["query"]),
        scenarios=scenarios,
        target=target,
        description=str(raw.get("description", "")),
        time_field=raw.get("time_field"),
    )


def _load_scenario(path: Path, entry: object, index: int) -> Scenario:
    where = f"{path}: scenario {index + 1}"
    if not isinstance(entry, dict):
        raise FixtureError(f"{where}: expected a mapping")
    unknown = set(entry) - SCENARIO_KEYS
    if unknown:
        raise FixtureError(f"{where}: unknown key(s) {sorted(unknown)}")
    if "name" not in entry:
        raise FixtureError(f"{where}: needs a name")
    if "should_fire" not in entry:
        raise FixtureError(
            f"{where} ({entry['name']}): needs should_fire — a scenario that does not say "
            "what it expects is not a test"
        )
    if not isinstance(entry["should_fire"], bool):
        raise FixtureError(f"{where}: should_fire must be true or false, unquoted")

    events = _load_events(path, entry, where)
    if not events:
        raise FixtureError(f"{where} ({entry['name']}): no events")

    expect_rows = entry.get("expect_rows")
    if expect_rows is not None and not isinstance(expect_rows, int):
        raise FixtureError(f"{where}: expect_rows must be a whole number")
    if not entry["should_fire"] and expect_rows not in (None, 0):
        raise FixtureError(
            f"{where}: should_fire is false but expect_rows is {expect_rows} — "
            "pick one, they contradict"
        )

    return Scenario(
        name=str(entry["name"]),
        should_fire=entry["should_fire"],
        events=events,
        expect_rows=expect_rows,
        expect_fields=entry.get("expect_fields") or {},
    )


def _load_events(path: Path, entry: dict, where: str) -> list[dict]:
    """Events inline, or from an NDJSON file beside the fixture."""
    if "events" in entry and "events_file" in entry:
        raise FixtureError(f"{where}: set events or events_file, not both")
    if "events_file" in entry:
        events_path = (path.parent / str(entry["events_file"])).resolve()
        if not events_path.is_file():
            raise FixtureError(f"{where}: no such events_file — {events_path}")
        events = []
        for lineno, line in enumerate(events_path.read_text(encoding="utf-8").splitlines(), 1):
            if not line.strip():
                continue
            try:
                events.append(json.loads(line))
            except json.JSONDecodeError as exc:
                raise FixtureError(f"{events_path}:{lineno}: not valid JSON — {exc}") from exc
    else:
        events = entry.get("events") or []
    if not all(isinstance(event, dict) for event in events):
        raise FixtureError(f"{where}: every event must be a JSON object")
    return events


# --------------------------------------------------------------------------
# The offline checks
# --------------------------------------------------------------------------


def flatten(event: dict, prefix: str = "") -> set[str]:
    """Every dotted path an XQL query could read out of one event.

    Lists contribute their elements' paths without an index, since that is how
    the paths read in a query; XQL needs ``arrayindex()`` to actually get at
    them, which is a separate problem from the field existing.
    """
    paths: set[str] = set()
    for key, value in event.items():
        path = f"{prefix}{key}"
        paths.add(path)
        if isinstance(value, dict):
            paths |= flatten(value, f"{path}.")
        elif isinstance(value, list):
            for item in value:
                if isinstance(item, dict):
                    paths |= flatten(item, f"{path}.")
    return paths


def strip_literals(query: str) -> str:
    """Remove quoted strings before looking for field references.

    Without this, ``methodName = "google.iam.admin.v1.CreateServiceAccountKey"``
    reports four missing fields, and every real finding is lost in the noise.
    """
    return re.sub(r"\"[^\"]*\"|'[^']*'", " ", query)


def referenced_paths(query: str) -> set[str]:
    """Dotted field references in a query, best effort.

    Heuristic on purpose, and incomplete by construction: it sees dotted paths
    outside string literals and nothing else. Aliases, single-token fields and
    anything built by a function are invisible to it. It is worth having anyway
    because the bug it does catch — a nested path that is not in the data — is
    the one that costs an afternoon.
    """
    body = strip_literals(query)
    return {p for p in DOTTED_RE.findall(body) if not NOT_FIELDS.match(p)}


def check_fields(fixture: Fixture) -> list[Problem]:
    """Cross-check the query's field references against the example events."""
    problems: list[Problem] = []
    available: set[str] = set()
    for scenario in fixture.scenarios:
        for event in scenario.events:
            available |= flatten(event)

    for path in sorted(referenced_paths(fixture.query)):
        if path not in available:
            near = _nearest(path, available)
            hint = f" — did you mean {near}?" if near else ""
            problems.append(
                Problem("error", "fields", f"query reads {path}, no example event has it{hint}")
            )

    xdm = sorted(
        {p for p in DOTTED_RE.findall(strip_literals(fixture.query)) if p.startswith("xdm.")}
    )
    if fixture.target == "raw" and xdm:
        problems.append(
            Problem(
                "error",
                "target",
                f"target is raw but the query reads {', '.join(xdm[:3])} — raw datasets carry "
                "no xdm fields, so this returns nothing",
            )
        )
    if fixture.target == "datamodel":
        if not xdm:
            problems.append(
                Problem(
                    "warn",
                    "target",
                    "target is datamodel but the query reads no xdm. fields — is it really "
                    "querying the data model?",
                )
            )
        problems.append(
            Problem(
                "warn",
                "target",
                "xdm fields cannot be checked offline: they exist only once a modeling rule "
                "bound to this vendor/product has run at ingest",
            )
        )
    return problems


def _nearest(path: str, available: set[str]) -> str:
    """The closest available path, when one is close enough to be the typo.

    Compared with separators and case removed, which covers the mistake that
    actually happens: ``caller_ip`` for ``callerIp``. A whole-path match is
    preferred over a leaf match, so the hint points at the right nesting when
    the same leaf name appears more than once.
    """
    squashed = _squash(path)
    leaf = _squash(path.rsplit(".", 1)[-1])
    by_leaf = ""
    for candidate in sorted(available):
        if _squash(candidate) == squashed:
            return candidate
        if not by_leaf and _squash(candidate.rsplit(".", 1)[-1]) == leaf:
            by_leaf = candidate
    return by_leaf


def _squash(name: str) -> str:
    """Lowercase, separators removed — so callerIp and caller_ip compare equal."""
    return re.sub(r"[^a-z0-9]", "", name.lower())


def check_time(fixture: Fixture) -> list[Problem]:
    """Warn where ingest-assigned ``_time`` will change the answer."""
    problems: list[Problem] = []
    if not TIME_DEPENDENT.search(fixture.query):
        return problems

    for scenario in fixture.scenarios:
        stamps = {_timestamp_of(event, fixture.time_field) for event in scenario.events}
        stamps.discard(None)
        if len(scenario.events) > 1 and len(stamps) > 1:
            problems.append(
                Problem(
                    "warn",
                    f"time/{scenario.slug}",
                    f"the query depends on event time and these {len(scenario.events)} events "
                    f"carry {len(stamps)} distinct timestamps, but _time is assigned at ingest "
                    "unless a parsing rule extracts it — on a live run they arrive as one burst",
                )
            )
        elif not stamps:
            problems.append(
                Problem(
                    "warn",
                    f"time/{scenario.slug}",
                    f"the query depends on event time and no event carries one of "
                    f"{', '.join(TIME_FIELDS[:3])}",
                )
            )
    return problems


def _timestamp_of(event: dict, configured: str | None) -> str | None:
    paths = flatten(event)
    for candidate in ([configured] if configured else []) + list(TIME_FIELDS):
        if candidate and candidate in paths:
            value = event
            for part in candidate.split("."):
                value = value.get(part, {}) if isinstance(value, dict) else {}
            if isinstance(value, str | int | float):
                return str(value)
    return None


def check_shape(fixture: Fixture) -> list[Problem]:
    """The structural things that make a live run fail for a boring reason."""
    problems: list[Problem] = []
    for key, value in (("vendor", fixture.vendor), ("product", fixture.product)):
        if not NAME_RE.match(value):
            problems.append(
                Problem(
                    "error",
                    key,
                    f"{value!r} is not lower snake case; the tenant builds the dataset name "
                    "from it and will reject or mangle this",
                )
            )
    if DATASET_TOKEN not in fixture.query:
        problems.append(
            Problem(
                "error",
                "query",
                f"the query does not contain {DATASET_TOKEN}. Write `dataset = {DATASET_TOKEN}` "
                "so the harness can point it at the test dataset instead of production",
            )
        )
    if not any(s.should_fire for s in fixture.scenarios):
        problems.append(Problem("warn", "scenarios", "no scenario expects the rule to fire"))
    if not any(not s.should_fire for s in fixture.scenarios):
        problems.append(
            Problem(
                "warn",
                "scenarios",
                "no benign scenario — a rule only tested on data that should match tells you "
                "nothing about its false positive rate",
            )
        )
    seen: dict[str, str] = {}
    for scenario in fixture.scenarios:
        if not scenario.slug:
            problems.append(
                Problem("error", "scenarios", f"{scenario.name!r} has no usable name characters")
            )
            continue
        # Two scenarios that truncate to the same slug would share a dataset,
        # and each would then match the other's events.
        if scenario.slug in seen:
            problems.append(
                Problem(
                    "error",
                    "scenarios",
                    f"{scenario.name!r} and {seen[scenario.slug]!r} both shorten to "
                    f"{scenario.slug!r}, so they would share a dataset — make the first "
                    f"{SLUG_MAX} characters differ",
                )
            )
        seen[scenario.slug] = scenario.name
    return problems


def check(fixture: Fixture) -> list[Problem]:
    return check_shape(fixture) + check_fields(fixture) + check_time(fixture)


# --------------------------------------------------------------------------
# The payload, which the dry run shows and the live run sends
# --------------------------------------------------------------------------


def payload(events: list[dict]) -> bytes:
    """Gzipped NDJSON, one event per line — what ``logs/v1/xsiam`` expects."""
    body = "\n".join(json.dumps(event) for event in events)
    return gzip.compress(body.encode("utf-8"))


def ingest_token(profile_name: str | None) -> str | None:
    """The ingestion token, from the environment or the credentials file.

    Read here rather than added to ``Profile`` because scripts/ is documented
    as independently removable, and a script that needs a package change to run
    is not that. Environment wins, so a one-off run needs no file edit.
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


def describe_push(fixture: Fixture, scenario: Scenario, dataset: str, show_payload: bool) -> None:
    """Print exactly what a live run would send for one scenario."""
    blob = payload(scenario.events)
    print(f"    POST {INGEST_ENDPOINT}")
    print(
        f"      headers: authorization: <ingest token>, format: json, "
        f"vendor: {fixture.vendor}, product: {_product_for(fixture, scenario)}, "
        f"content-encoding: gzip"
    )
    print(f"      body:    {len(scenario.events)} event(s), {len(blob)} bytes gzipped")
    print(f"      lands in dataset: {dataset}")
    if show_payload:
        for event in scenario.events:
            print(f"        {json.dumps(event)}")


def _product_for(fixture: Fixture, scenario: Scenario, run_id: str = "") -> str:
    """Scenario isolation is done through the product header.

    The tenant names the dataset ``<vendor>_<product>_raw``, so varying the
    product is the only lever the ingest API gives us for putting each scenario
    somewhere of its own.
    """
    parts = [fixture.product, scenario.slug, *([run_id] if run_id else [])]
    return "_".join(parts)


# --------------------------------------------------------------------------
# Running
# --------------------------------------------------------------------------


def dry_run(fixture: Fixture, args: argparse.Namespace) -> int:
    """Validate, and show what a live run would do. Touches nothing."""
    print(f"\n▸ {fixture.name}   [{fixture.path}]")
    if fixture.description:
        print(f"  {fixture.description}")
    print(f"  target: {fixture.target}, {len(fixture.scenarios)} scenario(s)")

    problems = check(fixture)
    for problem in problems:
        print(problem)
    errors = [p for p in problems if p.level == "error"]
    if not problems:
        print("  ✓ no problems found offline")

    for scenario in fixture.scenarios:
        dataset = fixture.dataset_for(scenario, args.run_id)
        verdict = "should fire" if scenario.should_fire else "should NOT fire"
        print(f"\n    ── {scenario.name} ({verdict}, {len(scenario.events)} event(s))")
        describe_push(fixture, scenario, dataset, args.show_payload)
        if args.show_query:
            for line in fixture.render(dataset).strip().splitlines():
                print(f"      {line}")

    if errors:
        print(f"\n  ✗ {len(errors)} error(s) — fix these before a live run")
        return 1
    print("\n  ✓ ready for --live (nothing was sent)")
    return 0


def live_run(fixture: Fixture, args: argparse.Namespace) -> int:
    """Push each scenario's events, run the query, and assert the outcome.

    Not exercised against a tenant — see the module docstring. Errors from the
    push are reported verbatim rather than interpreted, because the first
    person to run this needs the tenant's own words.
    """
    import requests

    from xsoar_dev.client import CortexClient
    from xsoar_dev.xql import XqlError, run_query

    token = ingest_token(args.profile)
    if not token:
        print(
            "✗ no ingestion token. This is not the public_api key — mint one at\n"
            "  Settings → Data Sources → Add Data Source → Custom Integrations → HTTP Collector,\n"
            f"  then set $XSIAM_INGEST_TOKEN or add ingest_token to {credentials_path()}"
        )
        return 1

    profile = load_profile(args.profile)
    client = CortexClient(profile, timeout=args.timeout)
    session = requests.Session()
    session.verify = profile.verify
    if profile.proxy:
        session.proxies = {"http": profile.proxy, "https": profile.proxy}

    print(f"\n▸ {fixture.name}   [live against {profile.public_api_url}]")
    failures = 0

    for scenario in fixture.scenarios:
        dataset = fixture.dataset_for(scenario, args.run_id)
        print(f"\n    ── {scenario.name} → {dataset}")
        response = session.post(
            f"{profile.public_api_url}{INGEST_ENDPOINT}",
            data=payload(scenario.events),
            headers={
                "authorization": token,
                "format": "json",
                "product": _product_for(fixture, scenario, args.run_id),
                "vendor": fixture.vendor,
                "content-encoding": "gzip",
            },
            timeout=args.timeout,
        )
        if not response.ok:
            print(f"      ✗ push failed: {response.status_code} {response.text[:300]}")
            failures += 1
            continue
        print(f"      pushed {len(scenario.events)} event(s)")

        try:
            result = run_query(
                client, fixture.render(dataset), minutes=args.minutes, limit=args.limit
            )
        except XqlError as exc:
            print(f"      ✗ query failed: {exc}")
            failures += 1
            continue

        failures += _assert_scenario(scenario, result.rows, result.matched)
        print(f"      cost {result.cost:.4f}")

    print(f"\n  {'✗' if failures else '✓'} {len(fixture.scenarios)} scenario(s), {failures} failed")
    print("  Datasets remain on the tenant; remove them from Settings → Data Sources.")
    return 1 if failures else 0


def _assert_scenario(scenario: Scenario, rows: list[dict], matched: int) -> int:
    """Compare what came back with what the scenario said should."""
    if scenario.should_fire:
        if matched == 0:
            print("      ✗ expected the rule to fire; 0 rows")
            return 1
        if scenario.expect_rows is not None and matched != scenario.expect_rows:
            print(f"      ✗ expected {scenario.expect_rows} row(s), got {matched}")
            return 1
    elif matched:
        print(f"      ✗ expected no rows, got {matched} — the rule is too broad")
        for row in rows[:3]:
            print(f"          {json.dumps(row, default=str)[:160]}")
        return 1

    for column, expected in scenario.expect_fields.items():
        values = [row.get(column) for row in rows]
        if expected not in values:
            print(f"      ✗ expected {column} = {expected!r} in the output, saw {values[:3]}")
            return 1

    print(f"      ✓ {matched} row(s), as expected")
    return 0


def fixtures_in(target: Path) -> list[Path]:
    if target.is_dir():
        return sorted(p for p in target.iterdir() if p.suffix in (".yaml", ".yml"))
    return [target]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="test_correlation",
        description="Test a correlation rule's query against example logs.",
        epilog=(
            "Offline by default: nothing is sent without --live. What this tests is the "
            "query. Schedule, deduplication, severity and alert field mapping are the rest "
            "of a correlation rule and none of them are visible from here — see "
            "rule_creator/README.md section 8 for what still has to be checked on the tenant."
        ),
    )
    parser.add_argument("fixture", type=Path, help="a fixture file, or a directory of them")
    parser.add_argument("-p", "--profile", default=None)
    parser.add_argument(
        "--live",
        action="store_true",
        help="push the events to the tenant and assert the results (needs an ingestion token)",
    )
    parser.add_argument(
        "--show-payload", action="store_true", help="print every event the push would carry"
    )
    parser.add_argument(
        "--show-query", action="store_true", help="print the query with $dataset resolved"
    )
    parser.add_argument(
        "--run-id",
        default="",
        metavar="TAG",
        help="suffix the test datasets, to keep repeat runs apart (lower snake case)",
    )
    parser.add_argument("--minutes", type=int, default=60, metavar="N", help="query window")
    parser.add_argument("--limit", type=int, default=100, metavar="N", help="rows to fetch")
    parser.add_argument("--timeout", type=int, default=90)
    parser.add_argument("--strict", action="store_true", help="treat warnings as failures")
    args = parser.parse_args(argv)

    if args.run_id and not NAME_RE.match(args.run_id):
        print(f"✗ --run-id must be lower snake case, got {args.run_id!r}")
        return 1

    paths = fixtures_in(args.fixture)
    if not paths:
        print(f"✗ no fixtures found at {args.fixture}")
        return 1

    status = 0
    for path in paths:
        try:
            fixture = load_fixture(path)
        except FixtureError as exc:
            print(f"✗ {exc}")
            status = 1
            continue

        if args.live:
            problems = check(fixture)
            if any(p.level == "error" for p in problems):
                print(f"\n▸ {fixture.name}   [{path}]")
                for problem in problems:
                    print(problem)
                print("\n  ✗ refusing to run live with errors outstanding")
                status = 1
                continue
            status |= live_run(fixture, args)
        else:
            result = dry_run(fixture, args)
            if args.strict and any(p.level == "warn" for p in check(fixture)):
                result = 1
            status |= result

    return status


if __name__ == "__main__":
    raise SystemExit(main())
