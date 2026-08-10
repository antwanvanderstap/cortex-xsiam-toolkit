"""Print every layer of the call: proxy CONNECT, TLS, then the HTTP request.

    python scripts/trace_request.py                    # trace the default profile
    python scripts/trace_request.py -p lab
    python scripts/trace_request.py --show-secrets     # unmask credentials

Why not tcpdump
---------------
The traffic is TLS, so a capture shows ciphertext. Extracting headers means
exporting session keys into a dissector you have not been allowed to install.
Everything worth seeing is plaintext inside this process a moment before it is
encrypted, and that is where this reads it — no capture, no privileges, no
software to install.

The three layers, and why each gets its own section
---------------------------------------------------
An HTTPS request through a proxy is not one conversation, it is three, and they
fail differently:

1. **CONNECT to the proxy.** Plaintext, and it is its own request/response
   before any tunnel exists. `502 Bad Gateway` and `407 Proxy Authentication
   Required` live here — and a `PreparedRequest` never shows them, because at
   that point there is no HTTP request to the tenant yet. Reading only the
   request headers, as this script first did, misses the layer where corporate
   egress actually breaks.
2. **The TLS handshake.** Whose certificate came back decides whether you need
   `ca_bundle`. Inspected without validating, deliberately: the moment you most
   need to see the certificate is the moment validation is failing.
3. **The HTTP request**, as `requests` finally assembled it.

On secrets
----------
For `auth_type: standard` the Authorization header *is* the API key. A proxy URL
may carry `user:password`. This output gets pasted into tickets, so both are
masked unless you pass --show-secrets.

For `auth_type: advanced` Authorization is a SHA-256 of key+nonce+timestamp —
not reversible, single-use — so it prints in full. You need it in full to
compare against a server-side log, which is the point of having it.
"""

from __future__ import annotations

import argparse
import contextlib
import json
import socket
import ssl
import sys
from pathlib import Path
from urllib.parse import urlparse

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

import requests  # noqa: E402

from xsoar_dev.auth import auth_headers  # noqa: E402
from xsoar_dev.config import load_profile, tenant_url_warning  # noqa: E402

ENDPOINT = "/public_api/v1/alerts/get_alerts"
_SECRET_HEADERS = {"authorization", "proxy-authorization"}


def mask(value: str) -> str:
    if len(value) <= 12:
        return "*" * len(value)
    return f"{value[:6]}…{value[-4:]}  [{len(value)} chars, masked]"


def mask_proxy_url(proxy: str, show_secrets: bool) -> str:
    """Hide credentials embedded in a proxy URL (http://user:pass@host:port)."""
    parsed = urlparse(proxy)
    if not parsed.password or show_secrets:
        return proxy
    return proxy.replace(f":{parsed.password}@", ":********@")


# --------------------------------------------------------------------------
# Layer 1 — the proxy CONNECT
# --------------------------------------------------------------------------


def open_tunnel(
    proxy: str, host: str, port: int, timeout: float
) -> tuple[socket.socket | None, list[str]]:
    """CONNECT through `proxy`, returning the socket and a transcript.

    Written by hand rather than left to urllib3 because the transcript *is* the
    output. A 502 here is the single most misread failure in this toolkit: it
    looks like a broken proxy and usually means the proxy could not resolve the
    target you gave it.
    """
    parsed = urlparse(proxy)
    proxy_host, proxy_port = parsed.hostname, parsed.port or 8080
    transcript: list[str] = []

    request = f"CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n\r\n"
    transcript += [f"    {line}" for line in request.split("\r\n") if line]

    try:
        sock = socket.create_connection((proxy_host, proxy_port), timeout)
    except OSError as exc:
        transcript.append(f"  ✗ could not reach the proxy itself: {exc}")
        return None, transcript

    sock.sendall(request.encode())
    raw = b""
    try:
        while b"\r\n\r\n" not in raw:
            chunk = sock.recv(4096)
            if not chunk:
                break
            raw += chunk
    except OSError as exc:
        transcript.append(f"  ✗ proxy closed the connection: {exc}")
        sock.close()
        return None, transcript

    head = raw.split(b"\r\n\r\n", 1)[0].decode("utf-8", "replace")
    lines = head.split("\r\n")
    transcript.append("")
    transcript += [f"  ← {lines[0]}"] + [f"    {line}" for line in lines[1:] if line]

    if " 200 " not in lines[0]:
        transcript.append(f"\n  ✗ the proxy refused to tunnel: {lines[0]}")
        transcript.append(_connect_advice(lines[0]))
        sock.close()
        return None, transcript

    transcript.append(
        "\n  ✓ tunnel open — the proxy relayed. Failures past this point are not its fault."
    )
    return sock, transcript


def _connect_advice(status_line: str) -> str:
    if "502" in status_line or "503" in status_line:
        return (
            "    502/503 on CONNECT usually means the proxy could not resolve or\n"
            "    reach your target, not that the proxy is broken. Re-read base_url\n"
            "    before touching the proxy setting."
        )
    if "407" in status_line:
        return (
            "    407 means the proxy wants credentials. Put them in the proxy URL:\n"
            '    proxy: "http://user:password@host:port"'
        )
    if "403" in status_line:
        return "    403 means proxy policy blocked the destination outright."
    return "    Check the proxy value in the profile."


# --------------------------------------------------------------------------
# Layer 2 — the certificate
# --------------------------------------------------------------------------


def describe_certificate(der: bytes) -> tuple[str, str]:
    """(subject, issuer) from a DER certificate.

    Under CERT_NONE, `getpeercert()` returns nothing parsed — Python only
    decodes a certificate it validated — so the DER has to be decoded here.
    """
    try:
        from cryptography import x509
    except ImportError:  # pragma: no cover - depends on the environment
        return "(install `cryptography` to decode)", "(install `cryptography` to decode)"
    cert = x509.load_der_x509_certificate(der)
    return cert.subject.rfc4514_string(), cert.issuer.rfc4514_string()


def inspect_tls(sock: socket.socket, host: str) -> dict:
    """Handshake without validating, purely to see what the peer presents.

    Verification is off on purpose. This runs precisely when validation is
    failing, and a check that refuses to tell you who signed the certificate
    when the certificate is the problem is no use at all. Nothing is sent over
    this connection.
    """
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    try:
        with context.wrap_socket(sock, server_hostname=host) as tls:
            der = tls.getpeercert(True)
            subject, issuer = describe_certificate(der) if der else ("(none)", "(none)")
            return {
                "version": tls.version(),
                "cipher": (tls.cipher() or ("?",))[0],
                "subject": subject,
                "issuer": issuer,
            }
    except (ssl.SSLError, OSError) as exc:
        return {"error": str(exc)}


def validates_against(
    host: str, port: int, proxy: str | None, timeout: float, cafile: str | None = None
) -> tuple[bool, str]:
    """Would this certificate pass verification against `cafile` (or the system store)?

    Run twice — once against public trust, once against the profile's own
    ca_bundle — because the two answers together are what identify
    interception. "Not publicly trusted" alone says nothing: a lab certificate
    and a corporate MITM certificate both fail that check, and only one of them
    is a problem.
    """
    sock = None
    try:
        if proxy:
            sock, _ = open_tunnel(proxy, host, port, timeout)
            if sock is None:
                return False, "could not open a tunnel to test"
        else:
            sock = socket.create_connection((host, port), timeout)
        context = (
            ssl.create_default_context(cafile=cafile) if cafile else ssl.create_default_context()
        )
        with context.wrap_socket(sock, server_hostname=host):
            return True, f"trusted by {'your ca_bundle' if cafile else 'the system store'}"
    except ssl.SSLCertVerificationError as exc:
        return False, exc.verify_message or str(exc)
    except (ssl.SSLError, OSError) as exc:
        return False, str(exc)
    finally:
        if sock is not None:
            with contextlib.suppress(OSError):
                sock.close()


# --------------------------------------------------------------------------
# Layer 3 — the HTTP request, and the whole report
# --------------------------------------------------------------------------


def trace(profile_name: str | None, show_secrets: bool, body_limit: int, timeout: float) -> int:
    profile = load_profile(profile_name)
    url = f"{profile.public_api_url}{ENDPOINT}"
    parsed = urlparse(url)
    host = parsed.hostname or ""
    port = parsed.port or 443

    print("── target ──")
    print(f"  profile     : {profile.name}")
    print(f"  url         : {url}")
    try:
        print(f"  dns         : {socket.gethostbyname(host)}")
    except OSError as exc:
        print(f"  dns         : FAILED — {exc}")
        print("                (normal on split-horizon DNS if a proxy resolves for you)")
    warning = tenant_url_warning(profile.public_api_url)
    if warning:
        print(f"  ⚠️  {warning}")

    # Which proxy will actually be used — the profile's, or the environment's.
    session = requests.Session()
    session.verify = profile.verify
    if profile.proxy:
        session.proxies = {"http": profile.proxy, "https": profile.proxy}
    env_proxies = session.rebuild_proxies(requests.Request("POST", url).prepare(), session.proxies)
    proxy = profile.proxy or env_proxies.get("https")
    source = "profile" if profile.proxy else ("environment" if proxy else "none")

    print("── connection ──")
    print(f"  proxy       : {mask_proxy_url(proxy, show_secrets) if proxy else 'DIRECT'}")
    print(f"  proxy source: {source}")
    print(f"  verify      : {profile.verify}")

    if proxy:
        print("── 1. proxy CONNECT (plaintext, before any tunnel exists) ──")
        sock, transcript = open_tunnel(proxy, host, port, timeout)
        for line in transcript:
            print(line)
    else:
        print("── 1. proxy CONNECT ──")
        print("  skipped: connecting direct")
        try:
            sock = socket.create_connection((host, port), timeout)
        except OSError as exc:
            print(f"  ✗ could not reach {host}:{port} — {exc}")
            sock = None

    print("── 2. TLS ──")
    if sock is None:
        print("  skipped: no connection to handshake over")
    else:
        tls = inspect_tls(sock, host)
        if "error" in tls:
            print(f"  ✗ handshake failed: {tls['error']}")
        else:
            print(f"  version     : {tls['version']}  {tls['cipher']}")
            print(f"  subject     : {tls['subject']}")
            print(f"  issuer      : {tls['issuer']}")
            public, detail = validates_against(host, port, proxy, timeout)
            print(f"  public trust: {'yes' if public else 'NO'} — {detail}")
            if not public and profile.ca_bundle:
                mine, mine_detail = validates_against(
                    host, port, proxy, timeout, cafile=profile.ca_bundle
                )
                print(f"  your ca_bundle: {'yes' if mine else 'NO'} — {mine_detail}")
                if mine:
                    print(
                        "                Not publicly trusted but matching your ca_bundle is\n"
                        "                exactly right for a lab cert or an intercepting proxy\n"
                        "                whose CA you have already imported."
                    )
                else:
                    print(
                        "                Trusted by nothing you have configured — this\n"
                        "                request will fail. The issuer above is what\n"
                        "                ca_bundle must point at."
                    )
            elif not public:
                print(
                    "                No ca_bundle is set, so this request will fail. If the\n"
                    "                issuer above is a corporate CA, you are behind an\n"
                    "                intercepting proxy: export that CA and set ca_bundle to\n"
                    "                it rather than setting insecure: true."
                )

    print("── 3. HTTP request ──")
    prepared = session.prepare_request(
        requests.Request(
            "POST",
            url,
            headers={
                "Content-Type": "application/json",
                "Accept": "application/json",
                **auth_headers(profile),
            },
            json={"request_data": {"filters": [], "limit": 1}},
        )
    )
    digest_auth = profile.auth_type == "advanced"
    print(f"    {prepared.method} {parsed.path} HTTP/1.1")
    print(f"    Host: {parsed.netloc}")
    for name, value in prepared.headers.items():
        if name.lower() in _SECRET_HEADERS and not show_secrets and not digest_auth:
            value = mask(str(value))
        print(f"    {name}: {value}")
    print(f"\n    {(prepared.body or b'').decode('utf-8', 'replace')}")
    if digest_auth:
        print("\n  Authorization is sha256(api_key + nonce + timestamp) — not the key.")
    elif not show_secrets:
        print("\n  Authorization is the raw API key; masked. --show-secrets to reveal.")

    print("── 4. response ──")
    try:
        response = session.send(prepared, timeout=timeout)
    except requests.exceptions.RequestException as exc:
        print(f"  ✗ {type(exc).__name__}: {exc}")
        return 1

    print(f"  status      : {response.status_code} {response.reason}")
    for name, value in response.headers.items():
        print(f"    {name}: {value}")

    rendered = response.text
    with contextlib.suppress(ValueError):  # a non-JSON body prints as-is
        rendered = json.dumps(response.json(), indent=2)
    print(f"\n  body ({len(response.content)} bytes):")
    for line in rendered[:body_limit].splitlines():
        print(f"    {line}")
    if len(rendered) > body_limit:
        print(f"    … truncated at {body_limit} chars (--body-limit to raise)")
    return 0 if response.ok else 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="trace_request",
        description="Show every layer of the Cortex API call: CONNECT, TLS, request, reply.",
        epilog="Output is meant to be pasteable — credentials are masked by default.",
    )
    parser.add_argument("-p", "--profile", default=None, help="profile name")
    parser.add_argument(
        "--show-secrets",
        action="store_true",
        help="unmask the Authorization header and any proxy password",
    )
    parser.add_argument("--body-limit", type=int, default=4000, metavar="CHARS")
    parser.add_argument("--timeout", type=float, default=30.0, metavar="SECS")
    args = parser.parse_args(argv)
    return trace(args.profile, args.show_secrets, args.body_limit, args.timeout)


if __name__ == "__main__":
    raise SystemExit(main())
