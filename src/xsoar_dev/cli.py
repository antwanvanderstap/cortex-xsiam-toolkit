"""Minimal CLI: verify configuration and connectivity.

    python -m xsoar_dev.cli whoami        # show which profile/URL is loaded
    python -m xsoar_dev.cli test          # live auth probe against the tenant
    python -m xsoar_dev.cli test --profile prod

Use this as the first thing you run after creating ~/.xsoar/credentials.yaml.
"""

from __future__ import annotations

import argparse
import sys

from .client import CortexApiError, CortexClient
from .config import credentials_path, load_profile


def _mask(secret: str) -> str:
    if len(secret) <= 8:
        return "*" * len(secret)
    return f"{secret[:4]}…{secret[-4:]}"


def cmd_whoami(args: argparse.Namespace) -> int:
    profile = load_profile(args.profile)
    print(f"config file : {credentials_path()}")
    print(f"profile     : {profile.name}")
    print(f"base_url    : {profile.public_api_url}")
    print(f"api_key_id  : {profile.api_key_id}")
    print(f"api_key     : {_mask(profile.api_key)}")
    print(f"auth_type   : {profile.auth_type}")
    return 0


def cmd_test(args: argparse.Namespace) -> int:
    profile = load_profile(args.profile)
    print(f"→ probing {profile.public_api_url} as profile '{profile.name}' …")
    try:
        CortexClient(profile).health_check()
    except CortexApiError as exc:
        print(f"✗ auth/connectivity failed: {exc}", file=sys.stderr)
        return 1
    except Exception as exc:  # network, DNS, etc.
        print(f"✗ could not reach tenant: {exc}", file=sys.stderr)
        return 1
    print("✓ authenticated successfully — tenant reachable.")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="xsoar_dev", description=__doc__)
    parser.add_argument("-p", "--profile", default=None, help="profile name (default: 'default')")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("whoami", help="show the loaded profile (secrets masked)")
    sub.add_parser("test", help="live auth probe against the tenant")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return {"whoami": cmd_whoami, "test": cmd_test}[args.command](args)


if __name__ == "__main__":
    raise SystemExit(main())
