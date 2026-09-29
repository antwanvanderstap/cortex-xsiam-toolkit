"""Attack Surface Testing: the vulnerability tests ASM can run, and what they found.

    from asm.tests import fetch_vulnerability_tests, summarise_tests
    tests = fetch_vulnerability_tests(client)
    print(summarise_tests(tests))

Attack Surface Testing (the console calls it **Rules → Vulnerability Testing**)
runs benign exploits against directly-discovered services to *confirm* a CVE
rather than infer it from a banner. Two REST surfaces carry it, and no XQL
dataset does:

* ``/public_api/v1/assets/get_vulnerability_tests/`` — the test catalogue:
  name, CVEs, severity and EPSS scores, ENABLED/DISABLED, and
  ``count_vulnerable_services``.
* ``/public_api/v1/assets/get_external_services/`` — per service,
  ``vulnerability_test_status``, ``vulnerability_test_results``,
  ``confirmed_vulnerable_cve_ids`` and ``confirmed_not_vulnerable_cve_ids``.
  The ``external_services`` XQL dataset carries none of these; it has the
  *inferred* CVEs (``asm_cves``), which is a different claim.

On paging, twice over
---------------------
Both endpoints cap a page at 500 and neither offers a unique sort field
(tests: created/status/first_published; services: first_observed,
last_observed, service_name), so consecutive pages overlap on ties — measured
on a live tenant, 459 test records covering 432 distinct tests, and 5,754
service records covering 5,060 distinct services. Counts from such a pull are
wrong and nothing says so.

The catalogue is small enough to fetch in one page, and :func:`fetch_vulnerability_tests`
asserts it got as many distinct ids as records. Services are not, so
:func:`fetch_services` partitions the estate into ``first_observed`` windows and
bisects any window that fills a page, until every window fits in one — one page
per window means no page boundary, and no boundary means no overlap. It is more
calls than a naive pull, and every one of them is trustworthy.
"""

from __future__ import annotations

from collections import Counter
from datetime import UTC, datetime, timedelta
from typing import Any

from xsoar_dev.client import CortexClient

TESTS_ENDPOINT = "/public_api/v1/assets/get_vulnerability_tests/"
SERVICES_ENDPOINT = "/public_api/v1/assets/get_external_services/"

PAGE_SIZE = 500  # the endpoints' hard cap
TESTS_SORT = {"field": "created", "keyword": "asc"}
SERVICES_SORT = {"field": "first_observed", "keyword": "asc"}

# Severity bands over the CVSS-style `severity_score`.
BANDS = (("critical (9+)", 9.0), ("high (7-8.9)", 7.0), ("medium (4-6.9)", 4.0), ("low (<4)", 0.0))


class PagingError(RuntimeError):
    """The endpoint returned overlapping pages — the pull is not trustworthy."""


def _as_float(value: Any) -> float | None:
    try:
        return None if value in (None, "") else float(value)
    except (TypeError, ValueError):
        return None


def band(score: Any) -> str:
    """The severity band a `severity_score` falls in; 'unscored' when absent."""
    number = _as_float(score)
    if number is None:
        return "unscored"
    for name, floor in BANDS:
        if number >= floor:
            return name
    return "unscored"


# --------------------------------------------------------------------------
# The catalogue
# --------------------------------------------------------------------------


def fetch_vulnerability_tests(client: CortexClient, *, page_size: int = PAGE_SIZE) -> list[dict]:
    """Every attack surface test, asserting the pages did not overlap."""
    tests: list[dict] = []
    start = 0
    while True:
        reply = client.post(
            TESTS_ENDPOINT,
            {"search_from": start, "search_to": start + page_size, "sort": TESTS_SORT},
        )["reply"]
        batch = reply.get("vulnerability_tests") or []
        tests.extend(batch)
        if len(batch) < page_size:
            break
        start += page_size
    distinct = len({t.get("id") for t in tests})
    if distinct != len(tests):
        raise PagingError(
            f"fetched {len(tests)} test records covering only {distinct} distinct tests — "
            "the endpoint returned overlapping pages. Counts from this pull would be wrong."
        )
    return tests


def summarise_tests(tests: list[dict], *, now: datetime | None = None) -> list[dict]:
    """Rows for a posture table: enabled/disabled per severity band, then totals."""
    now = now or datetime.now(UTC)
    since = (now - timedelta(days=30)).timestamp() * 1000
    rows = []
    for name, _ in (*BANDS, ("unscored", None)):
        of_band = [t for t in tests if band(t.get("severity_score")) == name]
        if not of_band:
            continue
        enabled = sum(1 for t in of_band if t.get("status") == "ENABLED")
        rows.append(
            {
                "severity_band": name,
                "enabled": enabled,
                "disabled": len(of_band) - enabled,
                "total": len(of_band),
                "found_vulnerable": sum(
                    1 for t in of_band if _as_float(t.get("count_vulnerable_services"))
                ),
            }
        )
    enabled = sum(1 for t in tests if t.get("status") == "ENABLED")
    rows.append(
        {
            "severity_band": "all",
            "enabled": enabled,
            "disabled": len(tests) - enabled,
            "total": len(tests),
            "found_vulnerable": sum(
                1 for t in tests if _as_float(t.get("count_vulnerable_services"))
            ),
        }
    )
    rows.append(
        {
            "severity_band": "added in last 30 days",
            "enabled": "",
            "disabled": "",
            "total": sum(1 for t in tests if (_as_float(t.get("created")) or 0) >= since),
            "found_vulnerable": "",
        }
    )
    rows.append(
        {
            "severity_band": "EPSS >= 0.5 (likely exploited)",
            "enabled": sum(
                1
                for t in tests
                if (_as_float(t.get("epss_score")) or 0) >= 0.5 and t.get("status") == "ENABLED"
            ),
            "disabled": sum(
                1
                for t in tests
                if (_as_float(t.get("epss_score")) or 0) >= 0.5 and t.get("status") != "ENABLED"
            ),
            "total": sum(1 for t in tests if (_as_float(t.get("epss_score")) or 0) >= 0.5),
            "found_vulnerable": "",
        }
    )
    return rows


def _test_row(test: dict) -> dict:
    return {
        "test": test.get("name"),
        "cves": ", ".join(test.get("vulnerability_ids") or []),
        "severity_score": test.get("severity_score"),
        "epss_score": test.get("epss_score"),
        "status": test.get("status"),
        "vulnerable_services": test.get("count_vulnerable_services") or 0,
        "intrusive_level": test.get("intrusive_level"),
    }


def disabled_tests(tests: list[dict]) -> list[dict]:
    """The tests switched off, most severe first."""
    rows = [_test_row(t) for t in tests if t.get("status") != "ENABLED"]
    return sorted(rows, key=lambda r: -(_as_float(r["severity_score"]) or 0))


def vulnerable_tests(tests: list[dict]) -> list[dict]:
    """Tests that confirmed at least one vulnerable service, most affected first."""
    rows = [_test_row(t) for t in tests if _as_float(t.get("count_vulnerable_services"))]
    return sorted(rows, key=lambda r: -(_as_float(r["vulnerable_services"]) or 0))


# --------------------------------------------------------------------------
# Services, pulled whole
# --------------------------------------------------------------------------


def _services_page(
    client: CortexClient, lo: int, hi: int, page_size: int
) -> tuple[list[dict], int]:
    reply = client.post(
        SERVICES_ENDPOINT,
        {
            "search_from": 0,
            "search_to": page_size,
            "sort": SERVICES_SORT,
            "filters": [
                {"field": "first_observed", "operator": "gte", "value": lo},
                {"field": "first_observed", "operator": "lte", "value": hi},
            ],
        },
    )["reply"]
    return reply.get("external_services") or [], int(reply.get("total_count") or 0)


def _bounds(client: CortexClient, lo: int) -> tuple[int, int]:
    """The oldest and newest `first_observed` on the tenant, from one page each way.

    Bisecting from 1970 to now spends dozens of calls halving empty decades
    before the first populated window appears; two sorted probes replace them.
    """
    edges = []
    for keyword in ("asc", "desc"):
        reply = client.post(
            SERVICES_ENDPOINT,
            {
                "search_from": 0,
                "search_to": 1,
                "sort": {"field": "first_observed", "keyword": keyword},
            },
        )["reply"]
        rows = reply.get("external_services") or []
        stamp = _as_float(rows[0].get("first_observed")) if rows else None
        edges.append(int(stamp) if stamp is not None else None)
    oldest, newest = edges
    if oldest is None or newest is None:
        return lo, int(datetime.now(UTC).timestamp() * 1000)
    return max(lo, oldest), newest


def fetch_services(
    client: CortexClient,
    *,
    page_size: int = PAGE_SIZE,
    lo: int = 0,
    hi: int | None = None,
    progress: Any = None,
) -> list[dict]:
    """Every external service, by bisecting `first_observed` until each window fits one page.

    A window whose ``total_count`` exceeds the page is split at its midpoint;
    a window of one millisecond that still overflows is fetched with paging and
    deduplicated, which is the only case where the pull leans on the endpoint's
    ordering (services created within the same millisecond are rare enough that
    this has not been observed).
    """
    if hi is None:
        lo, hi = _bounds(client, lo)
    services: list[dict] = []
    stack = [(lo, hi)]
    while stack:
        a, b = stack.pop()
        batch, total = _services_page(client, a, b, page_size)
        if total > page_size and b > a:
            mid = (a + b) // 2
            stack.append((mid + 1, b))
            stack.append((a, mid))
            continue
        if total > page_size:  # one millisecond, still too many: page it and dedupe
            start = page_size
            while len(batch) < total:
                reply = client.post(
                    SERVICES_ENDPOINT,
                    {
                        "search_from": start,
                        "search_to": start + page_size,
                        "sort": SERVICES_SORT,
                        "filters": [
                            {"field": "first_observed", "operator": "gte", "value": a},
                            {"field": "first_observed", "operator": "lte", "value": b},
                        ],
                    },
                )["reply"]
                more = reply.get("external_services") or []
                if not more:
                    break
                batch.extend(more)
                start += page_size
        services.extend(batch)
        if progress:
            progress(len(services))
    seen: set[str] = set()
    unique = []
    for s in services:
        if s.get("service_id") in seen:
            continue
        seen.add(s.get("service_id"))
        unique.append(s)
    return unique


def summarise_coverage(services: list[dict]) -> list[dict]:
    """How much of the estate Attack Surface Testing has actually touched."""
    active = [
        s for s in services if str(s.get("is_active", "")).lower() in ("active", "yes", "true")
    ]
    direct = [s for s in active if s.get("discovery_type") == "DirectlyDiscovered"]
    status = Counter(str(s.get("vulnerability_test_status") or "not tested") for s in services)
    rows = [
        {"measure": "services (all)", "services": len(services)},
        {"measure": "services active", "services": len(active)},
        {
            "measure": "services active and directly discovered (the only eligible targets)",
            "services": len(direct),
        },
    ]
    rows += [
        {"measure": f"vulnerability_test_status = {k}", "services": n}
        for k, n in status.most_common()
    ]
    rows += [
        {
            "measure": "with test results recorded",
            "services": sum(1 for s in services if s.get("vulnerability_test_results")),
        },
        {
            "measure": "confirmed vulnerable (>= 1 CVE)",
            "services": sum(1 for s in services if s.get("confirmed_vulnerable_cve_ids")),
        },
        {
            "measure": "confirmed not vulnerable (>= 1 CVE)",
            "services": sum(1 for s in services if s.get("confirmed_not_vulnerable_cve_ids")),
        },
        {
            "measure": "with inferred CVEs (banner-based, untested)",
            "services": sum(1 for s in services if s.get("externally_inferred_cves")),
        },
    ]
    return rows


def confirmed_vulnerable_services(services: list[dict]) -> list[dict]:
    """The services a test actually broke into, for the page that matters most."""
    rows = []
    for s in services:
        cves = s.get("confirmed_vulnerable_cve_ids") or []
        if not cves:
            continue
        rows.append(
            {
                "service": s.get("service_name"),
                "type": s.get("service_type"),
                "confirmed_cves": ", ".join(cves),
                "test_status": s.get("vulnerability_test_status"),
                "active": s.get("is_active"),
                "last_observed": s.get("last_observed"),
            }
        )
    return sorted(rows, key=lambda r: -len(r["confirmed_cves"]))
