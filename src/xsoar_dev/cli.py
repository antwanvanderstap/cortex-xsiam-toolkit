"""Minimal CLI: verify configuration and connectivity.

    python -m xsoar_dev.cli whoami        # show which profile/URL is loaded
    python -m xsoar_dev.cli test          # live auth probe against the tenant
    python -m xsoar_dev.cli -p prod test  # a different profile

There are deliberately no connection flags. Proxy and TLS settings live in the
profile (`~/.xsoar/credentials.yaml`), so what a run will do is answered by
reading one file rather than by working out how flags, environment variables
and system settings rank against each other.

If the connection fails in a way that looks like the network rather than the
tenant, `scripts/diagnose_proxy.py` investigates macOS proxy/PAC configuration.
It is a separate, optional tool; nothing here imports it.
"""

from __future__ import annotations

import argparse
import sys
import textwrap

import requests

from .client import CortexApiError, CortexClient
from .config import credentials_path, load_profile, tenant_url_warning


def _mask(secret: str) -> str:
    if len(secret) <= 8:
        return "*" * len(secret)
    return f"{secret[:4]}…{secret[-4:]}"


def _wrap(text: str, indent: str = "  ", hang: str = "") -> str:
    return textwrap.fill(text, width=78, initial_indent=indent, subsequent_indent=indent + hang)


def _err(text: str) -> None:
    """Write to stderr, flushing stdout first.

    Piped or redirected, stdout is block-buffered while stderr is not, so
    without this the diagnosis arrives before the line saying what was being
    diagnosed. That only shows up once someone captures the output into a
    ticket, which is exactly when the ordering matters.
    """
    sys.stdout.flush()
    print(text, file=sys.stderr)
    sys.stderr.flush()


def cmd_whoami(args: argparse.Namespace) -> int:
    profile = load_profile(args.profile)
    print(f"config file : {credentials_path()}")
    print(f"profile     : {profile.name}")
    print(f"base_url    : {profile.public_api_url}")
    print(f"api_key_id  : {profile.api_key_id}")
    print(f"api_key     : {_mask(profile.api_key)}")
    print(f"auth_type   : {profile.auth_type}")
    print(f"proxy       : {profile.proxy or 'none (direct, or HTTPS_PROXY from the environment)'}")
    print(f"tls         : {_describe_tls(profile)}")
    return 0


def _describe_tls(profile) -> str:
    if profile.ca_bundle:
        return f"verified against {profile.ca_bundle}"
    if profile.insecure:
        return "NOT VERIFIED (insecure: true)"
    return "verified against the system trust store"


def cmd_test(args: argparse.Namespace) -> int:
    profile = load_profile(args.profile)
    print(f"→ probing {profile.public_api_url} as profile '{profile.name}' …")

    # Cheapest check first: a base_url that cannot be right will fail as a DNS
    # or proxy error, and be debugged as one.
    warning = tenant_url_warning(profile.public_api_url)
    if warning:
        _err(_wrap(f"⚠️  {warning}", hang="   "))

    if profile.proxy:
        print(f"→ via proxy {profile.proxy}")
    if profile.verify is False:
        _err("⚠️  TLS verification disabled by the profile — dev use only.")

    try:
        CortexClient(profile).health_check()
    except CortexApiError as exc:
        _err(f"✗ auth/connectivity failed: {exc}")
        return 1
    except requests.exceptions.SSLError as exc:
        _err(f"✗ TLS handshake failed: {exc}")
        _err(
            _wrap(
                "Set ca_bundle in the profile to the CA that signed what you "
                "are actually talking to. Prefer that over insecure: true — "
                "with a proxy in the path this is usually TLS interception, "
                "and the proxy's own CA is the thing to trust."
            )
        )
        return 1
    except requests.exceptions.ProxyError as exc:
        _err(f"✗ proxy refused the connection: {exc}")
        _err(
            _wrap(
                "Check the proxy value in the profile. A 502 on CONNECT often "
                "means the proxy could not resolve the target rather than that "
                "the proxy is broken — re-read base_url first."
            )
        )
        return 1
    except (requests.exceptions.ConnectTimeout, requests.exceptions.ConnectionError) as exc:
        _err(f"✗ could not reach tenant: {exc}")
        if not profile.proxy:
            _err(
                _wrap(
                    "No proxy is set in the profile. On a corporate network a "
                    "silent stall is usually egress filtering rather than an "
                    "unreachable tenant — macOS PAC settings are invisible to "
                    "this client. Run: python scripts/diagnose_proxy.py --probe"
                )
            )
        return 1
    except Exception as exc:  # anything else
        _err(f"✗ could not reach tenant: {exc}")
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
