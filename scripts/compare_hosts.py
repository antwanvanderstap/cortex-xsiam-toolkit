"""Compare how two hosts are reached, to find what actually differs.

    python scripts/compare_hosts.py host.example.com host2.example.com
    python scripts/compare_hosts.py --proxy http://zproxy:80 a.example b.example

The question this answers
------------------------
"One host works in the browser and the other does not — are they going through
different proxies?" That is a comparison, and comparing is the only way to
answer it: a failing host on its own tells you it failed, not what is different
about it. Probe both identically and the differing line is the finding.

What is checked, and why each earns its own row
-----------------------------------------------
* **resolution** — split-horizon corporate DNS answers for some names and not
  others. That looks like a proxy problem and no proxy change will fix it.
* **PAC verdict** — a PAC is code, and `FindProxyForURL` routinely returns
  different proxies for different hosts. This is the likeliest answer to the
  question, and it needs `pypac` to answer properly; see below.
* **interface** — which interface the kernel routes the destination through.
  A VPN split tunnel carries some destinations and not others, and a request
  can succeed while leaving by an interface you did not intend. Computed for
  the address actually dialled: with a proxy configured that is the *proxy*,
  since the tenant's own route is never consulted.
* **CONNECT** — the same proxy giving different verdicts is policy, not
  routing. A category-blocked host gets `403` from the very proxy that relays
  its neighbour happily.
* **public trust** — corporate proxies keep SSL-inspection bypass lists, so two
  hosts through one proxy can still differ: one re-signed by the corporate CA,
  the other passed through untouched. That changes which CA has to be trusted,
  and is a common reason one host "just works".

Finding versus information
--------------------------
Two different hosts legitimately have different IP addresses and different
public CAs. Diffing those strings manufactures findings out of nothing, so the
rows are split: some are compared and interpreted, others are printed because
they are useful context and never treated as a difference on their own. The
interception signal is *public trust*, not issuer inequality — the issuer is
shown so you can see who signed it, not so a string comparison can guess.

On pypac
--------
Without it the PAC can only be scraped for the proxy literals it mentions —
every proxy it could ever return, for any host. That cannot answer "which one
does *this* host get", so this says so plainly rather than guessing.
`pip install pypac` evaluates `FindProxyForURL` per host and makes the proxy
row a real answer.
"""

from __future__ import annotations

import argparse
import re
import shutil
import socket
import ssl
import subprocess
import sys
from pathlib import Path
from urllib.parse import urlparse

sys.path.insert(0, str(Path(__file__).resolve().parent))

import diagnose_proxy  # noqa: E402
from trace_request import describe_certificate, open_tunnel, validates_against  # noqa: E402

# (key, label) pairs. VERDICT rows are compared and interpreted; INFO rows are
# shown for context and never counted as a difference — see the module docstring.
VERDICT_ROWS = [
    ("resolution", "resolution"),
    ("proxy", "proxy"),
    ("proxy_source", "proxy decided by"),
    ("interface", "leaves via"),
    ("connect", "CONNECT"),
    ("public_trust", "public trust"),
]
INFO_ROWS = [
    ("address", "address"),
    ("pac_candidates", "PAC could return"),
    ("routed_to", "route computed for"),
    ("gateway", "gateway"),
    ("tls", "TLS"),
    ("issuer", "cert issuer"),
]
ALL_ROWS = VERDICT_ROWS + INFO_ROWS

# macOS names VPN tunnels utun*; Linux tun*/tap*/wg*. Used only to phrase the
# explanation, never to decide whether a difference exists.
_TUNNEL_IFACE = re.compile(r"^(utun|tun|tap|wg|ipsec|ppp)\d*$")


def route_for(address: str) -> dict:
    """Which interface the kernel will actually use to reach `address`.

    This is the routing table's own answer, not an inference from a successful
    connection — a request can succeed while leaving by an interface you did
    not intend, which is exactly the GlobalProtect split-tunnel case.
    """
    if sys.platform == "darwin" and shutil.which("route"):
        argv, iface_re, gw_re = (
            ["route", "-n", "get", address],
            re.compile(r"^\s*interface:\s*(\S+)", re.M),
            re.compile(r"^\s*gateway:\s*(\S+)", re.M),
        )
    elif shutil.which("ip"):
        argv, iface_re, gw_re = (
            ["ip", "route", "get", address],
            re.compile(r"\bdev\s+(\S+)"),
            re.compile(r"\bvia\s+(\S+)"),
        )
    else:
        return {"interface": "unknown (no route/ip command)", "gateway": "—"}

    try:
        out = subprocess.run(  # noqa: S603 - fixed argv, no shell
            argv, capture_output=True, text=True, timeout=10, check=False
        ).stdout
    except (subprocess.TimeoutExpired, OSError) as exc:
        return {"interface": f"lookup failed: {exc}", "gateway": "—"}

    iface = (iface_re.search(out) or [None, "unknown"])[1]
    gateway = (gw_re.search(out) or [None, "on-link"])[1]
    if _TUNNEL_IFACE.match(iface or ""):
        iface = f"{iface}  (tunnel)"
    return {"interface": iface, "gateway": gateway}


def probe_host(host: str, port: int, forced_proxy: str | None, timeout: float) -> dict:
    url = f"https://{host}" if port == 443 else f"https://{host}:{port}"
    found: dict = {"host": host}

    try:
        found["address"] = socket.gethostbyname(host)
        found["resolution"] = "resolved"
    except OSError as exc:
        found["address"] = "—"
        found["resolution"] = f"FAILED: {exc}"

    if forced_proxy:
        found["proxy"], found["proxy_source"] = forced_proxy, "--proxy"
    else:
        resolution = diagnose_proxy.resolve(url, discover_candidates=True)
        found["proxy"] = resolution.proxy or "DIRECT"
        found["proxy_source"] = resolution.source
        if resolution.source == "pac-guess":
            # Do not present a scrape as an evaluation. Per-host routing is the
            # entire question, and it is the one thing a scrape cannot answer.
            found["proxy"] = "UNKNOWN — PAC read but not evaluated"
            found["pac_candidates"] = ", ".join(resolution.candidates)

    proxy = forced_proxy or (
        None if str(found["proxy"]).startswith(("DIRECT", "UNKNOWN")) else found["proxy"]
    )

    # Route the destination actually dialled. With an explicit proxy your
    # packets go to the proxy and it connects onward, so the tenant's own route
    # is not consulted at all — reporting it would answer a question nobody
    # asked and hide the one that matters.
    if proxy:
        proxy_host = urlparse(proxy).hostname or proxy
        try:
            route_address = socket.gethostbyname(proxy_host)
            found["routed_to"] = f"proxy {proxy_host} ({route_address})"
        except OSError as exc:
            route_address = None
            found["routed_to"] = f"proxy {proxy_host} — will not resolve: {exc}"
    elif found["address"] != "—":
        route_address = found["address"]
        found["routed_to"] = f"host {host} ({route_address})"
    else:
        route_address = None
        found["routed_to"] = "nothing — the name did not resolve"

    if route_address:
        found.update(route_for(route_address))
    else:
        found["interface"] = found["gateway"] = "not determined"

    if proxy:
        sock, transcript = open_tunnel(proxy, host, port, timeout)
        reply = next((line for line in transcript if line.lstrip().startswith("←")), "")
        failure = next((line for line in transcript if "✗" in line), "")
        found["connect"] = reply.replace("  ← ", "").strip() or failure.strip() or "no reply"
    else:
        try:
            sock = socket.create_connection((host, port), timeout)
            found["connect"] = "direct, TCP open"
        except OSError as exc:
            sock = None
            found["connect"] = f"direct, FAILED: {exc}"

    if sock is None:
        found["tls"] = found["issuer"] = found["public_trust"] = "not reached"
        return found

    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    try:
        with context.wrap_socket(sock, server_hostname=host) as tls:
            der = tls.getpeercert(True)
            found["tls"] = tls.version() or "?"
            found["issuer"] = describe_certificate(der)[1] if der else "?"
    except (ssl.SSLError, OSError) as exc:
        found["tls"] = f"handshake FAILED: {exc}"
        found["issuer"] = found["public_trust"] = "not reached"
        return found

    trusted, detail = validates_against(host, port, proxy, timeout)
    found["public_trust"] = "yes" if trusted else f"NO — {detail}"
    return found


def prune_cascade(differing: list[str], a: dict, b: dict) -> tuple[list[str], list[str]]:
    """Split findings from consequences of an earlier failure.

    The layers are sequential: a name that will not resolve is never connected
    to, and a connection never made presents no certificate. Reporting those
    downstream rows as differences turns one fault into three, and the
    explanations attached to them are not merely redundant but wrong — "this
    host is being TLS-intercepted" is a bad thing to tell someone whose real
    problem is a typo. So the first failing layer is the finding, and
    everything after it is reported as not assessed.
    """
    findings, unassessed = list(differing), []
    blocked_from: int | None = None

    if any("FAILED" in str(row.get("resolution", "")) for row in (a, b)):
        blocked_from = 1
    elif any(
        "FAILED" in str(row.get("connect", "")) or "not reached" in str(row.get("connect", ""))
        for row in (a, b)
    ):
        # Index of "connect" + 1: routing is known even when the connection
        # fails, so the interface row survives while trust does not.
        blocked_from = 4

    if blocked_from is not None:
        downstream = {key for key, _ in VERDICT_ROWS[blocked_from:]}
        unassessed = [key for key in findings if key in downstream]
        findings = [key for key in findings if key not in downstream]
    return findings, unassessed


def report(a: dict, b: dict) -> tuple[list[str], list[str]]:
    """Print the comparison; return (findings, rows not assessed)."""
    label_width = max(len(label) for _, label in ALL_ROWS)
    host_width = max(len(a["host"]), len(b["host"]))
    raw = [key for key, _ in VERDICT_ROWS if str(a.get(key, "—")) != str(b.get(key, "—"))]
    differing, unassessed = prune_cascade(raw, a, b)

    for key, label in ALL_ROWS:
        if key not in a and key not in b:
            continue
        marker = "≠" if key in differing else ("·" if key in unassessed else " ")
        print(f"\n{marker} {label:>{label_width}}")
        for row in (a, b):
            print(f"    {row['host']:<{host_width}}  {row.get(key, '—')}")
    return differing, unassessed


def interpret(differing: list[str], unassessed: list[str], a: dict, b: dict) -> None:
    print("\n── what differs ──")
    if not differing and unassessed:
        print("  The first failing layer is above; everything after it could not be")
        print("  assessed, so there is nothing else to conclude yet. Fix that and")
        print("  re-run — the later rows may well agree once both hosts are reached.")
        return
    if not differing:
        print("  Nothing in the network path. Both hosts resolve, route through the")
        print("  same proxy, get the same CONNECT verdict and the same trust result.")
        print("  Whatever you are seeing is above this layer — the application, its")
        print("  authentication, or the browser's own configuration.")
        return

    for key in differing:
        print(f"\n  {dict(VERDICT_ROWS)[key]}:")
        print(EXPLANATIONS[key])

    if unassessed:
        labels = ", ".join(dict(VERDICT_ROWS)[key] for key in unassessed)
        print(f"\n  Not assessed (marked ·): {labels} — the layer above failed first,")
        print("  so any difference there is a consequence rather than a cause.")

    if "public_trust" in differing:
        intercepted = [r["host"] for r in (a, b) if str(r.get("public_trust", "")).startswith("NO")]
        if intercepted:
            print(f"\n  Intercepted: {', '.join(intercepted)}")
            print(
                f"  Issuer to trust: {[r for r in (a, b) if r['host'] in intercepted][0]['issuer']}"
            )


EXPLANATIONS = {
    "resolution": (
        "    One name does not resolve and the other does. That is name\n"
        "    resolution, not proxying — a split-horizon resolver or a typo.\n"
        "    No proxy change fixes it."
    ),
    "proxy": (
        "    The two hosts are routed to different proxies. This is the answer\n"
        "    you were looking for: the PAC sends them different ways, so they\n"
        "    are subject to different egress rules."
    ),
    "proxy_source": (
        "    The routing decision is made in a different place for each — one\n"
        "    from the environment, the other from the PAC or system settings."
    ),
    "interface": (
        "    The two destinations leave the machine by different interfaces. If\n"
        "    one is a tunnel (utun/tun) and the other is not, that is the VPN\n"
        "    split-tunnel policy: only one of them is being carried into the\n"
        "    corporate network, and the other is going out your local link.\n"
        "    Whether that is wrong depends on which side the destination is\n"
        "    meant to be reached from — but it is not something you fix in this\n"
        "    client. It is the gateway's route list."
    ),
    "connect": (
        "    Different CONNECT verdicts. If the proxy row is identical, this is\n"
        "    policy rather than routing: a 403 beside a 200 from the same proxy\n"
        "    is a category block, and no amount of proxy reconfiguration will\n"
        "    move it. That is a request to whoever owns the policy."
    ),
    "public_trust": (
        "    One host's certificate validates against the public trust store and\n"
        "    the other's does not. The one that fails is being TLS-intercepted\n"
        "    and re-signed; the other is on an SSL-inspection bypass list. They\n"
        "    need different CAs trusted, which is why one 'just works'."
    ),
}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="compare_hosts",
        description="Probe two hosts identically and show what differs about reaching them.",
        epilog="Needs no credentials. Nothing is sent beyond a TLS handshake.",
    )
    parser.add_argument("host_a")
    parser.add_argument("host_b")
    parser.add_argument("--port", type=int, default=443)
    parser.add_argument(
        "--proxy",
        default=None,
        metavar="URL",
        help="force both through this proxy instead of asking the system",
    )
    parser.add_argument("--timeout", type=float, default=10.0, metavar="SECS")
    args = parser.parse_args(argv)

    print(f"probing {args.host_a} and {args.host_b} on port {args.port} …")
    a = probe_host(args.host_a, args.port, args.proxy, args.timeout)
    b = probe_host(args.host_b, args.port, args.proxy, args.timeout)
    interpret(*report(a, b), a, b)

    if any(str(r.get("proxy", "")).startswith("UNKNOWN") for r in (a, b)):
        print(
            "\n  ⚠️  The PAC was read but not evaluated, so the proxy rows are not\n"
            "      answers. Per-host routing is the likeliest cause of what you are\n"
            "      seeing, and the one thing this cannot determine without:\n"
            "        .venv/bin/pip install pypac"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
