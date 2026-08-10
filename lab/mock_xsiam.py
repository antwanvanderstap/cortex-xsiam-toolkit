"""A stand-in Cortex XSIAM `public_api` for a lab tenant you fully control.

    python lab/mock_xsiam.py                          # http://0.0.0.0:8443
    python lab/mock_xsiam.py --cert lab/certs/server.pem --key lab/certs/server.key
    python lab/mock_xsiam.py --mode 401               # start in a failure mode

Why this exists
---------------
`make test` exercises a chain — profile loading, auth header construction,
proxy and TLS settings, error classification — that you can otherwise only
observe against a real tenant, on a network you do not control, with a
credential you cannot deliberately break. That makes the failure modes the
least-rehearsed part of the toolkit, which is backwards: they are the ones you
meet at 9am on a managed laptop.

This serves the same endpoints with the same auth scheme and the same response
shapes, and will produce any failure you ask it for on demand.

What it verifies
----------------
Advanced auth, as Cortex documents it:

    Authorization = sha256(api_key + nonce + timestamp_ms)

sent alongside `x-xdr-nonce`, `x-xdr-timestamp` and `x-xdr-auth-id`. The raw
key never crosses the wire, so the server must recompute the hash from its own
copy of the key and compare.

The check here is written from that description rather than by importing
:mod:`xsoar_dev.auth`. That is deliberate. A mock that authenticates by calling
the same function it is meant to be testing will accept a wrong answer as
readily as a right one — it would agree with the client about a bug. Two
independent implementations that agree are evidence; one implementation
checking itself is not.

Scope
-----
A lab fixture, not a tenant. `/lab/*` control endpoints are unauthenticated by
design so a test script can flip failure modes, which means this must not be
reachable from anything but your lab network. It stores its key in plain
memory, logs the credentials it is handed, and implements no authorisation
model whatsoever.
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import ssl
import sys
import threading
import time
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

# A lab credential, published in the source on purpose: it authenticates
# nothing but this server, and a fixture you have to invent before you can use
# it is a fixture people skip.
#
# "example" is inside the value deliberately. The repo's pre-commit guard blocks
# secret-shaped strings and exempts ones that say they are examples — so a real
# key pasted here still gets caught, while this one reads as a fixture to the
# guard and to anyone skimming the file.
DEFAULT_API_KEY = "labkey_example_" + "a1b2c3d4e5f6" * 4
DEFAULT_KEY_ID = "42"

# Cortex rejects a stale timestamp; mirroring that catches a clock-skewed
# container, which otherwise presents as an inexplicable 401.
DEFAULT_MAX_SKEW_SECONDS = 300

MODES = ("ok", "401", "403", "404", "500", "slow", "hang")

# The most common real 401, and the one the status code alone never explains.
_AUTH_TYPE_MISMATCH = (
    "auth_type mismatch: the client sent {sent} auth, this tenant expects "
    "{expected}. Set auth_type: {expected} in the profile — it must match how "
    "the key was created."
)


@dataclass
class LabTenant:
    """The credential this server accepts, and how it is currently behaving."""

    api_key: str = DEFAULT_API_KEY
    api_key_id: str = DEFAULT_KEY_ID
    auth_type: str = "advanced"  # "advanced" | "standard"
    max_skew_seconds: int = DEFAULT_MAX_SKEW_SECONDS
    mode: str = "ok"
    slow_seconds: float = 2.0
    hang_seconds: float = 60.0
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False)

    def set_mode(self, mode: str) -> None:
        if mode not in MODES:
            raise ValueError(f"unknown mode {mode!r}; expected one of {', '.join(MODES)}")
        with self._lock:
            self.mode = mode

    def expected_advanced_hash(self, nonce: str, timestamp: str) -> str:
        """The Authorization value a correct client would send.

        Written from the published scheme, not by calling the client's own
        header builder — see the module docstring.
        """
        return hashlib.sha256(f"{self.api_key}{nonce}{timestamp}".encode()).hexdigest()

    def authenticate(self, headers, now_ms: int | None = None) -> tuple[bool, str]:
        """Return (ok, reason). `reason` explains a rejection, for the log."""
        auth_id = headers.get("x-xdr-auth-id")
        authorization = headers.get("Authorization")

        if not auth_id or not authorization:
            return False, "missing x-xdr-auth-id or Authorization"
        if auth_id != self.api_key_id:
            return False, f"auth id {auth_id!r} is not {self.api_key_id!r}"

        nonce = headers.get("x-xdr-nonce")
        timestamp = headers.get("x-xdr-timestamp")

        if self.auth_type == "standard":
            # The key is sent verbatim; compare in constant time regardless.
            if hmac.compare_digest(authorization, self.api_key):
                return True, "standard auth ok"
            if nonce and timestamp:
                return False, _AUTH_TYPE_MISMATCH.format(sent="advanced", expected="standard")
            return False, "standard auth: key mismatch"

        if not nonce or not timestamp:
            # Advanced auth without a nonce is not a malformed request, it is a
            # client configured for the other scheme. Naming that is the whole
            # value of the lab: this is the 401 people spend an hour on.
            return False, _AUTH_TYPE_MISMATCH.format(sent="standard", expected="advanced")
        try:
            sent_ms = int(timestamp)
        except ValueError:
            return False, f"x-xdr-timestamp {timestamp!r} is not an integer"

        now_ms = int(time.time() * 1000) if now_ms is None else now_ms
        skew = abs(now_ms - sent_ms) / 1000
        if skew > self.max_skew_seconds:
            return False, f"timestamp is {skew:.0f}s out (limit {self.max_skew_seconds}s)"

        if hmac.compare_digest(authorization, self.expected_advanced_hash(nonce, timestamp)):
            return True, f"advanced auth ok (skew {skew:.1f}s)"
        return False, "advanced auth: hash mismatch (wrong key, or auth_type should be standard)"


# --------------------------------------------------------------------------
# Response shapes — as Cortex sends them, so error text reads the same
# --------------------------------------------------------------------------


def error_body(code: int, message: str) -> dict:
    return {"reply": {"err_code": code, "err_msg": message, "err_extra": None}}


UNAUTHORIZED = error_body(
    401,
    "Unauthorized access. An issue occurred during authentication. This can "
    "indicate an incorrect key, id, or other invalid authentication parameters.",
)
FORBIDDEN = error_body(
    403,
    "Forbidden. The provided API key does not have the required RBAC permissions to run this API.",
)
NOT_FOUND = error_body(404, "Not found.")
SERVER_ERROR = error_body(500, "Internal server error.")


def alerts_reply(limit: int = 1) -> dict:
    """A get_alerts response with plausible fields and nothing sensitive."""
    alerts = [
        {
            "alert_id": str(1000 + i),
            "name": "Lab test alert",
            "severity": "low",
            "category": "Lab",
            "source": "mock_xsiam",
            "description": "Synthetic alert served by the lab tenant.",
        }
        for i in range(max(0, limit))
    ]
    return {"reply": {"total_count": len(alerts), "result_count": len(alerts), "alerts": alerts}}


# --------------------------------------------------------------------------
# HTTP
# --------------------------------------------------------------------------

ALERT_ENDPOINTS = {
    "/public_api/v1/alerts/get_alerts",
    "/public_api/v1/alerts/get_alerts_multi_events",
}


class Handler(BaseHTTPRequestHandler):
    tenant: LabTenant  # set by serve()
    server_version = "MockXSIAM/1.0"
    sys_version = ""

    # ---- plumbing ----

    def _send(self, status: int, payload: dict) -> None:
        body = json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _read_json(self) -> dict:
        length = int(self.headers.get("Content-Length") or 0)
        if not length:
            return {}
        try:
            return json.loads(self.rfile.read(length) or b"{}")
        except json.JSONDecodeError:
            return {}

    def log_message(self, fmt: str, *args) -> None:  # noqa: A003 - stdlib signature
        sys.stderr.write(f"  {fmt % args}\n")

    def _note(self, text: str) -> None:
        sys.stderr.write(f"  {text}\n")

    # ---- routes ----

    def do_GET(self) -> None:  # noqa: N802 - stdlib naming
        if self.path == "/lab/health":
            return self._send(200, {"ok": True, "mode": self.tenant.mode})
        if self.path == "/lab/mode":
            return self._send(200, {"mode": self.tenant.mode, "modes": list(MODES)})
        self._send(404, NOT_FOUND)

    def do_POST(self) -> None:  # noqa: N802 - stdlib naming
        if self.path == "/lab/mode":
            return self._set_mode()

        if self.path not in ALERT_ENDPOINTS:
            self._note(f"→ {self.path}: no such endpoint")
            return self._send(404, NOT_FOUND)

        ok, reason = self.tenant.authenticate(self.headers)
        self._note(f"→ {self.path}  auth: {'✓' if ok else '✗'} {reason}")
        if not ok:
            return self._send(401, UNAUTHORIZED)

        # Auth passed. Anything below is deliberate failure injection, which is
        # the point of the lab: exercise the client's error branches on demand.
        mode = self.tenant.mode
        if mode == "403":
            return self._send(403, FORBIDDEN)
        if mode == "404":
            return self._send(404, NOT_FOUND)
        if mode == "401":
            self._note("   (mode=401: rejecting a request that actually authenticated)")
            return self._send(401, UNAUTHORIZED)
        if mode == "500":
            return self._send(500, SERVER_ERROR)
        if mode == "slow":
            time.sleep(self.tenant.slow_seconds)
        if mode == "hang":
            # Outlast any sane client timeout, then answer, so the socket is
            # never reset — a hang and a refusal are different failures.
            time.sleep(self.tenant.hang_seconds)

        request_data = (self._read_json() or {}).get("request_data") or {}
        limit = request_data.get("limit", 1)
        self._send(200, alerts_reply(limit if isinstance(limit, int) else 1))

    def _set_mode(self) -> None:
        mode = (self._read_json() or {}).get("mode", "")
        try:
            self.tenant.set_mode(mode)
        except ValueError as exc:
            return self._send(400, {"error": str(exc)})
        self._note(f"→ mode set to {mode}")
        self._send(200, {"mode": mode})


def serve(tenant: LabTenant, host: str, port: int, cert: str | None, key: str | None) -> None:
    handler = type("BoundHandler", (Handler,), {"tenant": tenant})
    httpd = ThreadingHTTPServer((host, port), handler)

    scheme = "http"
    if cert:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(certfile=cert, keyfile=key or cert)
        httpd.socket = context.wrap_socket(httpd.socket, server_side=True)
        scheme = "https"

    # flush=True throughout: stdout is block-buffered when this runs under
    # systemd, in a container, or with output redirected — which is every way
    # it will actually be run. An unflushed banner means `journalctl` shows a
    # server that appears never to have started.
    print(f"lab tenant on {scheme}://{host}:{port}", flush=True)
    print(f"  auth_type   : {tenant.auth_type}", flush=True)
    print(f"  api_key_id  : {tenant.api_key_id}", flush=True)
    print(f"  api_key     : {tenant.api_key}", flush=True)
    print(f'  mode        : {tenant.mode}  (change: POST /lab/mode {{"mode": "401"}})', flush=True)
    print(f"  modes       : {', '.join(MODES)}", flush=True)
    print("  Ctrl-C to stop. Requests and auth verdicts are logged below.\n", flush=True)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nstopped")
    finally:
        httpd.server_close()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="mock_xsiam",
        description="A stand-in Cortex XSIAM public_api for lab use.",
        epilog="Lab fixture only — /lab/* endpoints are unauthenticated.",
    )
    parser.add_argument("--host", default="0.0.0.0", help="bind address (default: all interfaces)")  # noqa: S104
    parser.add_argument("--port", type=int, default=8443)
    parser.add_argument("--api-key", default=DEFAULT_API_KEY)
    parser.add_argument("--api-key-id", default=DEFAULT_KEY_ID)
    parser.add_argument("--auth-type", choices=("advanced", "standard"), default="advanced")
    parser.add_argument("--mode", choices=MODES, default="ok", help="failure mode to start in")
    parser.add_argument(
        "--max-skew",
        type=int,
        default=DEFAULT_MAX_SKEW_SECONDS,
        help="reject advanced-auth timestamps further out than this (seconds)",
    )
    parser.add_argument("--cert", default=None, help="PEM certificate; enables TLS")
    parser.add_argument("--key", default=None, help="PEM private key (defaults to --cert)")
    args = parser.parse_args(argv)

    tenant = LabTenant(
        api_key=args.api_key,
        api_key_id=args.api_key_id,
        auth_type=args.auth_type,
        max_skew_seconds=args.max_skew,
        mode=args.mode,
    )
    serve(tenant, args.host, args.port, args.cert, args.key)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
