"""Call one Cortex endpoint and print what comes back. A scratchpad, not a tool.

    python scripts/sample_call.py quota
    python scripts/sample_call.py /public_api/v1/xql/get_quota
    python scripts/sample_call.py /public_api/v1/xql/lookups/get_data '{"dataset_name": "x"}'

Add your own routes to ENDPOINTS below and call them by name, or pass any path
and a JSON payload straight on the command line.

Deliberately bare: no endpoint probing, no error classification, no dry run, no
output guarding. When you are finding out what a route does, that machinery is
in the way. When you have found out and want to rely on it, write a real script
— pull_lookups.py and run_xql.py are what these turn into.

Two things it will not do for you:

* Every call is a POST, and a POST can write. `add_data` is one typo from
  `get_data`. Read the endpoint before you run it.
* Whatever comes back is tenant data and lands in your scrollback. Redirect it
  somewhere sensible if it matters — and not into this repository.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from xsoar_dev.client import CortexApiError, CortexClient  # noqa: E402
from xsoar_dev.config import load_profile  # noqa: E402

# Shorthands. The key is yours to pick; the payload is the request_data body,
# which CortexClient wraps for you.
ENDPOINTS: dict[str, tuple[str, dict]] = {
    "quota": ("/public_api/v1/xql/get_quota", {}),
    "datasets": ("/public_api/v1/xql/get_datasets", {}),
    "lookup": ("/public_api/v1/xql/lookups/get_data", {"dataset_name": "CHANGE_ME"}),
    "alerts": ("/public_api/v1/alerts/get_alerts", {"search_from": 0, "search_to": 5}),
    "rules": ("/public_api/v1/correlations/get", {"search_from": 0, "search_to": 5}),
}

LIMIT = 4000  # printed characters; the whole reply is still returned


def main() -> int:
    args = sys.argv[1:]
    # `--help` is caught before anything else because this script has no
    # argparse: the first argument is an endpoint, and without this line
    # `sample_call.py --help` is an authenticated POST to a route named
    # "--help". Harmless on the tenant, surprising on the laptop.
    if not args or args[0] in ("-h", "--help"):
        print(__doc__)
        print("names:", ", ".join(ENDPOINTS))
        return 2

    endpoint, payload = ENDPOINTS.get(args[0], (args[0], {}))
    if len(args) > 1:
        payload = json.loads(args[1])

    client = CortexClient(load_profile(None), timeout=90)
    print(f"POST {endpoint}")
    print(f"     {json.dumps(payload)}\n")

    try:
        reply = client.post(endpoint, payload)
    except CortexApiError as exc:
        print(f"HTTP {exc.status}")
        print((exc.body or "")[:LIMIT])
        return 1

    text = json.dumps(reply, indent=2, default=str)
    print(text[:LIMIT])
    if len(text) > LIMIT:
        print(f"\n… {len(text) - LIMIT} more characters. Raise LIMIT, or pipe to a file.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
