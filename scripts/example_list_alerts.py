"""Example: pull recent alerts from Cortex XSIAM via the public_api.

Run it:
    python scripts/example_list_alerts.py
or against a specific profile:
    python scripts/example_list_alerts.py --profile prod

This is a template to copy from — it shows the request_data shape and paging.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

# src/ is put on the path here rather than relying on `pip install -e .`: the
# editable install's .pth file is skipped by CPython >= 3.11 when macOS marks it
# hidden, which managed Macs do. Every other script in scripts/ does the same.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from xsoar_dev import CortexClient  # noqa: E402


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("-p", "--profile", default=None)
    ap.add_argument("-n", "--limit", type=int, default=10)
    args = ap.parse_args()

    client = CortexClient.from_profile(args.profile)

    # Cortex public_api paging + filtering lives under request_data; CortexClient
    # wraps the dict you pass into {"request_data": {...}} automatically.
    resp = client.post(
        "/public_api/v1/alerts/get_alerts",
        {
            "filters": [],
            "search_from": 0,
            "search_to": args.limit,
            "sort": {"field": "creation_time", "keyword": "desc"},
        },
    )

    reply = resp.get("reply", {})
    total = reply.get("total_count", 0)
    alerts = reply.get("alerts", [])
    print(f"total alerts matching filter: {total}; showing {len(alerts)}")
    for a in alerts:
        print(f"  [{a.get('severity', '?'):<8}] {a.get('alert_id', '?')}  {a.get('name', '')}")


if __name__ == "__main__":
    main()
