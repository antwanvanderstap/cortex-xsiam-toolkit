"""Minimal CLI: verify configuration and connectivity.

    python -m xsoar_dev.cli whoami        # show which profile/URL is loaded
    python -m xsoar_dev.cli test          # live auth probe against the tenant
    python -m xsoar_dev.cli test --profile prod
    python -m xsoar_dev.cli test --insecure            # skip TLS verification (dev only)
    python -m xsoar_dev.cli test --ca-bundle ca.pem    # trust a specific CA instead
    python -m xsoar_dev.cli test --proxy http://127.0.0.1:8080

Behind a corporate proxy, start with the proxy diagnostic — macOS PAC settings
are invisible to `requests`, so a misconfigured egress looks like a dead tenant:

    python -m xsoar_dev.cli proxy             # what macOS is really doing
    python -m xsoar_dev.cli proxy --probe     # test each PAC candidate for real
    eval "$(python -m xsoar_dev.cli proxy --export)"   # put it in the environment
    python -m xsoar_dev.cli test --auto-proxy          # or resolve it inline

Use this as the first thing you run after creating ~/.xsoar/credentials.yaml.
"""

from __future__ import annotations

import argparse
import sys

import requests

from . import proxy as proxymod
from .client import CortexApiError, CortexClient
from .config import credentials_path, load_base_url, load_profile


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


def cmd_proxy(args: argparse.Namespace) -> int:
    """Diagnose egress: what macOS is configured to do, and what actually works.

    Deliberately does not require working credentials — a proxy problem
    presents long before the API key is ever exercised.
    """
    target = args.url or load_base_url(args.profile)
    if not target:
        print(
            "✗ no target URL: set base_url in "
            f"{credentials_path()} or pass --url https://api-<tenant>.xdr.<region>"
            ".paloaltonetworks.com",
            file=sys.stderr,
        )
        return 1
    system = proxymod.read_system_proxy()
    res = proxymod.resolve(target, system)

    # --export is meant for `eval "$(...)"`, so stdout must carry nothing but
    # shell. Every human-readable line goes to stderr.
    out = sys.stderr if args.export else sys.stdout

    print(f"target        : {target}", file=out)
    print(f"dns           : {proxymod.resolve_hostname(target)}", file=out)

    # The single most common self-inflicted proxy failure: the setting exists,
    # in a file nothing reads.
    inert = proxymod.dotenv_proxy_vars()
    if inert:
        print("── ⚠️  .env ──", file=out)
        for key, value in inert.items():
            print(f"  {key}={value}  ← declared in .env but NOT in the environment", file=out)
        print(
            "  This toolkit does not load .env. `requests` reads the process\n"
            "  environment, so these settings are currently doing nothing.\n"
            "  Export them for real:  set -a; source .env; set +a",
            file=out,
        )

    print("── macOS system configuration ──", file=out)
    if not system.configured:
        print("  no proxy configured (System Settings → Network → Proxies)", file=out)
    if system.pac_url:
        print(f"  PAC file    : {system.pac_url}", file=out)
    for label, value in (("HTTP", system.http), ("HTTPS", system.https), ("SOCKS", system.socks)):
        if value:
            print(f"  {label:<11} : {value}", file=out)
    if system.exceptions:
        print(f"  bypass      : {', '.join(system.exceptions)}", file=out)

    print("── resolution ──", file=out)
    print(f"  source      : {res.source}", file=out)
    print(f"  proxy       : {res.proxy or 'DIRECT'}", file=out)
    if res.note:
        print(f"  note        : {res.note}", file=out)
    if len(res.candidates) > 1:
        print(f"  candidates  : {', '.join(res.candidates)}", file=out)

    chosen = res.proxy
    if args.probe and res.candidates:
        print("── probing candidates ──", file=out)
        results = proxymod.probe_candidates(target, res.candidates, timeout=args.timeout)
        chosen = None
        for candidate, ok, detail in results:
            print(f"  {'✓' if ok else '✗'} {candidate:<34} {detail}", file=out)
            if ok and chosen is None:
                chosen = candidate
        if chosen:
            print(f"  → working proxy: {chosen}", file=out)
        else:
            print("  → no candidate reached the tenant", file=out)
    elif args.probe:
        print("── probing ──", file=out)
        print("  nothing to probe: no PAC candidates were found", file=out)

    if args.export:
        lines = proxymod.render_exports(chosen, res.no_proxy)
        if not lines:
            print("# no proxy resolved — nothing to export", file=sys.stderr)
            return 1
        for line in lines:
            print(line)
        return 0

    if not res.certain and not args.probe:
        print(
            "\nThe PAC was read but not evaluated, so the proxy above is the most "
            "likely candidate rather than a confirmed one.\nRe-run with --probe to "
            "test each candidate against the tenant, or install pypac for real "
            "PAC evaluation:\n  pip install pypac",
            file=out,
        )
    return 0


def cmd_test(args: argparse.Namespace) -> int:
    profile = load_profile(args.profile)
    print(f"→ probing {profile.public_api_url} as profile '{profile.name}' …")
    # --ca-bundle wins over --insecure: if you named a CA, you want it checked.
    verify: bool | str = args.ca_bundle or not args.insecure
    if verify is False:
        print("⚠️  TLS verification disabled (--insecure) — dev use only.", file=sys.stderr)

    # --proxy is explicit and always wins; --auto-proxy only fills a gap.
    active_proxy = args.proxy
    if args.auto_proxy and not active_proxy:
        res = proxymod.resolve(profile.public_api_url)
        active_proxy = res.proxy
        if active_proxy:
            print(f"→ auto-detected proxy ({res.source}): {active_proxy}")
            if not res.certain:
                print(
                    "  ⚠️  from PAC source without evaluation — if this fails, run "
                    "`proxy --probe` to find the right one.",
                    file=sys.stderr,
                )
        else:
            print(f"→ no proxy detected ({res.note}); connecting direct")
    elif args.proxy:
        print(f"→ via proxy {args.proxy}")
    try:
        CortexClient(profile, verify=verify, proxy=active_proxy).health_check()
    except CortexApiError as exc:
        print(f"✗ auth/connectivity failed: {exc}", file=sys.stderr)
        return 1
    except requests.exceptions.SSLError as exc:
        print(f"✗ TLS handshake failed: {exc}", file=sys.stderr)
        print(
            "  If the tenant's cert is expired or self-signed, retry with "
            "--ca-bundle <path> (preferred) or --insecure (dev tenants only).",
            file=sys.stderr,
        )
        if active_proxy:
            print(
                "  You are going through a proxy, so this is more likely TLS "
                "interception than a bad tenant cert. Export the proxy's own CA "
                "and pass it with --ca-bundle rather than using --insecure.",
                file=sys.stderr,
            )
        return 1
    except requests.exceptions.ProxyError as exc:
        print(f"✗ proxy refused the connection: {exc}", file=sys.stderr)
        print(
            "  Run `python -m xsoar_dev.cli proxy --probe` to find a working one.", file=sys.stderr
        )
        return 1
    except (requests.exceptions.ConnectTimeout, requests.exceptions.ConnectionError) as exc:
        print(f"✗ could not reach tenant: {exc}", file=sys.stderr)
        # A silent stall on a corporate network is nearly always egress
        # filtering, and nearly always looks like the tenant being down.
        if not active_proxy:
            print(
                "  No proxy was in use. On a corporate network this is usually "
                "egress filtering rather than an unreachable tenant — macOS PAC "
                "settings are invisible to this client unless you ask for them:\n"
                "    python -m xsoar_dev.cli proxy --probe",
                file=sys.stderr,
            )
        return 1
    except Exception as exc:  # anything else
        print(f"✗ could not reach tenant: {exc}", file=sys.stderr)
        return 1
    print("✓ authenticated successfully — tenant reachable.")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="xsoar_dev", description=__doc__)
    parser.add_argument("-p", "--profile", default=None, help="profile name (default: 'default')")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("whoami", help="show the loaded profile (secrets masked)")
    test = sub.add_parser("test", help="live auth probe against the tenant")
    test.add_argument(
        "-k",
        "--insecure",
        action="store_true",
        help="skip TLS certificate verification (dev tenants with expired/self-signed certs only)",
    )
    test.add_argument(
        "--ca-bundle",
        metavar="PATH",
        default=None,
        help="verify against this CA bundle instead of the system trust store",
    )
    test.add_argument(
        "--proxy",
        metavar="URL",
        default=None,
        help="route requests through this proxy, e.g. http://127.0.0.1:8080",
    )
    test.add_argument(
        "--auto-proxy",
        action="store_true",
        help="detect the proxy from macOS system/PAC settings (ignored if --proxy is given)",
    )

    prox = sub.add_parser("proxy", help="diagnose macOS proxy/PAC settings for this tenant")
    prox.add_argument(
        "--probe",
        action="store_true",
        help="open a real connection through each PAC candidate to find the one that works",
    )
    prox.add_argument(
        "--export",
        action="store_true",
        help='emit shell exports only, for: eval "$(… proxy --export)"',
    )
    prox.add_argument(
        "--timeout", type=int, default=8, metavar="SECS", help="per-candidate probe timeout"
    )
    prox.add_argument(
        "--url",
        metavar="URL",
        default=None,
        help="diagnose against this URL instead of the profile's base_url",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return {"whoami": cmd_whoami, "test": cmd_test, "proxy": cmd_proxy}[args.command](args)


if __name__ == "__main__":
    raise SystemExit(main())
