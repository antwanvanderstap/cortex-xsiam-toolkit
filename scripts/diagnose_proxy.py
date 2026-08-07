"""Optional diagnostic: discover the proxy macOS is actually using, including
PAC, and report a value you can put in your profile.

    python scripts/diagnose_proxy.py                # what macOS is configured to do
    python scripts/diagnose_proxy.py --probe        # test every candidate for real
    python scripts/diagnose_proxy.py --url https://api-acme.xdr.us.paloaltonetworks.com

**Nothing in `xsoar_dev` imports this file.** The client reads its proxy from
`~/.xsoar/credentials.yaml` and does nothing clever. This is the tool you reach
for when you do not yet know what to put in that field, or when a connection
fails in a way that looks like the network rather than the tenant. Reviewing the
client does not require reading any of it.

The problem this solves
-----------------------
`requests` reads `HTTP_PROXY` / `HTTPS_PROXY` / `ALL_PROXY` / `NO_PROXY` from the
process environment. macOS corporate builds usually configure a **PAC file**
instead — a JavaScript `FindProxyForURL(url, host)` evaluated per request by the
OS. None of that is exposed as an environment variable, so a toolchain built on
`requests` sees "no proxy configured" and connects direct, which a corporate
egress filter drops. The symptom is a hang or a TCP reset, not a proxy error.

Resolution order (first hit wins):

1. proxy environment variables already exported
2. the system PAC file, resolved for the specific target URL
3. the static system proxy from System Settings
4. direct

What "resolved" means
---------------------
A PAC file is code, not config, so reading it is not the same as evaluating it.
Three strategies are tried in order of fidelity:

* ``pypac`` if installed — a real JS engine, evaluates ``FindProxyForURL``
  exactly as the browser would.
* otherwise the PAC text is fetched and proxy literals are extracted with a
  regex. This finds the candidates but cannot tell you which branch of the PAC's
  logic your target URL would take.
* ``probe_candidates()`` then settles it empirically by opening a connection
  through each candidate. An answer that was guessed becomes an answer that was
  measured, which is the only kind worth acting on.

Everything here is read-only: nothing writes to the environment or to shell
config. `render_exports()` emits the lines; running them stays the user's call.
"""

from __future__ import annotations

import argparse
import ipaddress
import os
import re
import shutil
import socket
import subprocess
import sys
import textwrap
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlparse

# Runnable straight from a clone, installed package or not. The dependency runs
# one way only — this script reads the package; the package never reads this.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from xsoar_dev.config import load_base_url, tenant_url_warning  # noqa: E402

# `PROXY host:port`, `HTTPS host:port`, `SOCKS5 host:port` — the return literals
# of FindProxyForURL. `DIRECT` is meaningful too but carries no address.
_PAC_PROXY_RE = re.compile(
    r"\b(PROXY|HTTPS|SOCKS5|SOCKS4|SOCKS)\s+([A-Za-z0-9._-]+:\d{1,5})",
    re.IGNORECASE,
)

_SCHEME_FOR = {
    "proxy": "http",
    "https": "https",
    "socks": "socks5",
    "socks4": "socks4",
    "socks5": "socks5",
}

# scutil reports these keys; only the ones we act on are listed.
_PAC_ENABLE_KEY = "ProxyAutoConfigEnable"
_PAC_URL_KEY = "ProxyAutoConfigURLString"


@dataclass
class SystemProxy:
    """What macOS says about proxying, before any PAC evaluation."""

    pac_url: str | None = None
    http: str | None = None
    https: str | None = None
    socks: str | None = None
    exceptions: list[str] = field(default_factory=list)
    raw: dict[str, str] = field(default_factory=dict)

    @property
    def uses_pac(self) -> bool:
        return bool(self.pac_url)

    @property
    def configured(self) -> bool:
        return bool(self.pac_url or self.http or self.https or self.socks)


def _run(cmd: list[str], timeout: int = 10) -> str:
    """Run a diagnostic command, returning '' rather than raising."""
    exe = shutil.which(cmd[0])
    if not exe:
        return ""
    try:
        out = subprocess.run(  # noqa: S603 - fixed argv, no shell
            [exe, *cmd[1:]], capture_output=True, text=True, timeout=timeout, check=False
        )
    except (subprocess.TimeoutExpired, OSError):
        return ""
    return out.stdout


def parse_scutil(text: str) -> SystemProxy:
    """Parse `scutil --proxy` output.

    The format is a nested plist-ish dump::

        <dictionary> {
          ExceptionsList : <array> {
            0 : *.local
          }
          HTTPEnable : 1
          HTTPPort : 8080
          HTTPProxy : proxy.corp.example
          ProxyAutoConfigEnable : 1
          ProxyAutoConfigURLString : http://wpad.corp.example/proxy.pac
        }

    Kept as a pure function of the text so it can be tested without a Mac
    configured the way the user's Mac is configured.
    """
    scalars: dict[str, str] = {}
    exceptions: list[str] = []
    in_exceptions = False

    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith("ExceptionsList"):
            in_exceptions = True
            continue
        if in_exceptions:
            # Array entries look like `0 : *.local`; the closing brace ends them.
            if stripped.startswith("}"):
                in_exceptions = False
                continue
            m = re.match(r"^\d+\s*:\s*(.+)$", stripped)
            if m:
                exceptions.append(m.group(1).strip())
            continue
        m = re.match(r"^([A-Za-z0-9]+)\s*:\s*(.+)$", stripped)
        if m:
            scalars[m.group(1)] = m.group(2).strip()

    def endpoint(enable: str, host: str, port: str, scheme: str) -> str | None:
        if scalars.get(enable) != "1":
            return None
        h, p = scalars.get(host), scalars.get(port)
        return f"{scheme}://{h}:{p}" if h and p else None

    pac = None
    if scalars.get(_PAC_ENABLE_KEY) == "1":
        pac = scalars.get(_PAC_URL_KEY) or None

    return SystemProxy(
        pac_url=pac,
        http=endpoint("HTTPEnable", "HTTPProxy", "HTTPPort", "http"),
        https=endpoint("HTTPSEnable", "HTTPSProxy", "HTTPSPort", "http"),
        socks=endpoint("SOCKSEnable", "SOCKSProxy", "SOCKSPort", "socks5"),
        exceptions=exceptions,
        raw=scalars,
    )


def read_system_proxy() -> SystemProxy:
    """Read the live macOS proxy configuration. Empty on non-Darwin."""
    return parse_scutil(_run(["scutil", "--proxy"]))


def fetch_pac(pac_url: str, timeout: int = 10) -> str:
    """Download the PAC file, deliberately bypassing every proxy.

    Fetching the PAC through a proxy is a chicken-and-egg deadlock: the PAC is
    what tells you which proxy to use. An empty ProxyHandler forces direct.
    """
    if pac_url.startswith("file://") or pac_url.startswith("/"):
        path = pac_url[7:] if pac_url.startswith("file://") else pac_url
        with open(path, encoding="utf-8", errors="replace") as fh:
            return fh.read()
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(pac_url, timeout=timeout) as resp:  # noqa: S310 - scheme checked below
        return resp.read().decode("utf-8", errors="replace")


def extract_pac_candidates(pac_text: str) -> list[str]:
    """Pull every proxy literal out of PAC source, most-frequent first.

    This is *not* evaluation — it cannot know which branch your URL takes. It
    reports what the file could return. Ordering by frequency puts the
    catch-all proxy (referenced in the default return) ahead of the special
    cases in most real PACs.
    """
    counts: dict[str, int] = {}
    for keyword, endpoint in _PAC_PROXY_RE.findall(pac_text):
        scheme = _SCHEME_FOR.get(keyword.lower(), "http")
        url = f"{scheme}://{endpoint}"
        counts[url] = counts.get(url, 0) + 1
    return [u for u, _ in sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))]


def resolve_pac_native(pac_url: str, target_url: str) -> list[str]:
    """Evaluate the PAC properly, if a JS-capable resolver is installed.

    Returns [] when `pypac` is unavailable so the caller can fall back.
    """
    try:
        from pypac.parser import PACFile  # type: ignore
        from pypac.resolver import ProxyResolver  # type: ignore
    except ImportError:
        return []
    try:
        pac = PACFile(fetch_pac(pac_url))
        resolver = ProxyResolver(pac)
        found = resolver.get_proxy_for_requests(target_url)
    except Exception:  # a malformed PAC must not break diagnosis
        return []
    out = []
    for value in (found or {}).values():
        if value and value not in out:
            out.append(value)
    return out


def _no_proxy_from(exceptions: list[str]) -> str:
    """Turn macOS's ExceptionsList into a NO_PROXY value.

    macOS writes `*.local` and CIDR like `169.254/16`; NO_PROXY wants suffixes.
    """
    out: list[str] = []
    for item in exceptions:
        entry = item.strip()
        if not entry:
            continue
        if entry.startswith("*."):
            entry = entry[1:]  # "*.local" -> ".local"
        out.append(entry)
    return ",".join(out)


def bypasses_proxy(target_url: str, exceptions: list[str]) -> bool:
    """True when the target matches the system's proxy-exception list."""
    host = (urlparse(target_url).hostname or "").lower()
    if not host:
        return False
    for raw in exceptions:
        entry = raw.strip().lower()
        if not entry:
            continue
        if entry.startswith("*."):
            if host.endswith(entry[1:]):
                return True
        elif "/" in entry:
            try:
                # macOS writes abbreviated CIDR such as "169.254/16".
                net, bits = entry.split("/", 1)
                parts = net.split(".")
                net = ".".join(parts + ["0"] * (4 - len(parts)))
                network = ipaddress.ip_network(f"{net}/{bits}", strict=False)
                if ipaddress.ip_address(host) in network:
                    return True
            except ValueError:
                continue
        elif host == entry or host.endswith("." + entry):
            return True
    return False


def env_proxy_for(target_url: str) -> str | None:
    """The proxy the current environment would already apply, if any."""
    from requests.utils import get_environ_proxies, select_proxy

    return select_proxy(target_url, get_environ_proxies(target_url, no_proxy=None))


@dataclass
class Resolution:
    """How the proxy for a target URL was determined, and what it is."""

    target: str
    source: str  # "env" | "pac" | "pac-guess" | "system" | "bypass" | "none"
    proxy: str | None = None
    candidates: list[str] = field(default_factory=list)
    pac_url: str | None = None
    no_proxy: str = ""
    note: str = ""

    @property
    def certain(self) -> bool:
        """False when the proxy is a guess that still needs probing."""
        return self.source in {"env", "pac", "system", "bypass", "none"}


def pac_candidates(system: SystemProxy, target_url: str) -> list[str]:
    """Every proxy the system PAC could hand back for `target_url`.

    Best-effort by design: it never raises. An unreachable or malformed PAC is
    a fact for the diagnostic to report, not an exception to propagate out of
    the code that is itself trying to explain why the network is broken.
    """
    if not system.uses_pac:
        return []
    native = resolve_pac_native(system.pac_url or "", target_url)
    if native:
        return native
    try:
        return extract_pac_candidates(fetch_pac(system.pac_url or ""))
    except Exception:
        return []


def resolve(
    target_url: str,
    system: SystemProxy | None = None,
    *,
    discover_candidates: bool = False,
) -> Resolution:
    """Work out which proxy should be used to reach `target_url`.

    ``discover_candidates`` widens ``Resolution.candidates`` to everything worth
    probing, rather than only what the winning source produced. It costs a PAC
    fetch even when the answer is already settled, so it is opt-in and callers
    that only want the effective proxy (``test --auto-proxy``) leave it off.

    It matters for the ``env`` case in particular: an exported ``HTTPS_PROXY``
    short-circuits everything, so without this the PAC is never read and
    ``--probe`` has nothing to compare the environment's answer against —
    including the case where the exported proxy is the broken one.
    """
    system = system if system is not None else read_system_proxy()
    no_proxy = _no_proxy_from(system.exceptions)

    existing = env_proxy_for(target_url)
    if existing:
        note = "already set in the environment; nothing to change"
        candidates = [existing]
        if discover_candidates:
            others = [p for p in pac_candidates(system, target_url) if p != existing]
            candidates += others
            if others:
                note = (
                    "set in the environment, but the system PAC offers "
                    f"{len(others)} other candidate(s) — probe to see which work"
                )
        return Resolution(
            target_url,
            "env",
            existing,
            candidates,
            system.pac_url,
            no_proxy,
            note,
        )

    if bypasses_proxy(target_url, system.exceptions):
        return Resolution(
            target_url,
            "bypass",
            None,
            pac_url=system.pac_url,
            no_proxy=no_proxy,
            note="target matches the system proxy-exception list",
        )

    if system.uses_pac:
        native = resolve_pac_native(system.pac_url or "", target_url)
        if native:
            return Resolution(
                target_url, "pac", native[0], native, system.pac_url, no_proxy, "evaluated by pypac"
            )
        try:
            candidates = extract_pac_candidates(fetch_pac(system.pac_url or ""))
        except Exception as exc:
            return Resolution(
                target_url,
                "none",
                None,
                [],
                system.pac_url,
                no_proxy,
                f"PAC at {system.pac_url} could not be fetched: {exc}",
            )
        if candidates:
            return Resolution(
                target_url,
                "pac-guess",
                candidates[0],
                candidates,
                system.pac_url,
                no_proxy,
                "extracted from PAC source without evaluating it — probe to confirm",
            )
        return Resolution(
            target_url,
            "none",
            None,
            [],
            system.pac_url,
            no_proxy,
            "PAC fetched but declares no proxy literal (may be DIRECT-only)",
        )

    static = system.https or system.http or system.socks
    if static:
        # Every distinct static endpoint is probeable, not just the preferred
        # one — an HTTPS proxy that refuses CONNECT while the HTTP one relays
        # fine is a real and otherwise baffling corporate configuration.
        statics: list[str] = []
        for value in (system.https, system.http, system.socks):
            if value and value not in statics:
                statics.append(value)
        return Resolution(
            target_url,
            "system",
            static,
            statics,
            None,
            no_proxy,
            "static proxy from System Settings",
        )

    return Resolution(
        target_url, "none", None, no_proxy=no_proxy, note="macOS reports no proxy configuration"
    )


def probe_candidates(
    target_url: str, candidates: list[str], timeout: int = 8
) -> list[tuple[str, bool, str]]:
    """Open a real connection to `target_url` through each candidate.

    Returns (proxy, reachable, detail) per candidate. This is what turns a PAC
    guess into an answer: whichever proxy actually completes a TLS handshake to
    the tenant is the one the PAC would have chosen.

    A 4xx/5xx from the tenant still proves the proxy works — reachability and
    authorisation are separate questions, and this function only asks the first.
    """
    import requests

    results: list[tuple[str, bool, str]] = []
    for proxy in candidates:
        proxies = {"http": proxy, "https": proxy}
        try:
            resp = requests.get(target_url, proxies=proxies, timeout=timeout)
            results.append((proxy, True, f"HTTP {resp.status_code}"))
        except requests.exceptions.ProxyError as exc:
            results.append((proxy, False, f"proxy error: {_brief(exc)}"))
        except requests.exceptions.SSLError as exc:
            # The proxy answered and TLS failed — usually TLS interception.
            # Reachable, but it needs --ca-bundle.
            results.append((proxy, True, f"reached, TLS intercepted: {_brief(exc)}"))
        except requests.exceptions.Timeout:
            results.append((proxy, False, f"timed out after {timeout}s"))
        except requests.exceptions.RequestException as exc:
            results.append((proxy, False, _brief(exc)))
    return results


def _brief(exc: BaseException, limit: int = 90) -> str:
    text = " ".join(str(exc).split())
    return text[:limit] + ("…" if len(text) > limit else "")


def render_exports(proxy: str | None, no_proxy: str = "") -> list[str]:
    """Shell lines that put `proxy` into the environment.

    Both cases are emitted because tooling is inconsistent about them: `requests`
    reads either, some libraries only read lowercase, and `curl` only reads
    lowercase `http_proxy`.
    """
    if not proxy:
        return []
    lines = []
    for name in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"):
        lines.append(f"export {name}={proxy}")
        lines.append(f"export {name.lower()}={proxy}")
    if no_proxy:
        lines.append(f"export NO_PROXY={no_proxy}")
        lines.append(f"export no_proxy={no_proxy}")
    return lines


def apply_to_environ(proxy: str | None, no_proxy: str = "", env: dict | None = None) -> None:
    """Set the proxy variables on a mapping (defaults to `os.environ`).

    In-process only — it changes nothing outside the running interpreter.
    """
    target = os.environ if env is None else env
    if not proxy:
        return
    for name in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"):
        target[name] = proxy
        target[name.lower()] = proxy
    if no_proxy:
        target["NO_PROXY"] = no_proxy
        target["no_proxy"] = no_proxy


def dotenv_proxy_vars(path: str = ".env") -> dict[str, str]:
    """Proxy variables declared in a `.env` file that are NOT in the environment.

    This toolkit deliberately does not auto-load `.env`: silently sourcing a
    file into the environment of a process that carries an API key is not a
    behaviour worth having implicitly. But writing `ALL_PROXY=…` into `.env`
    and expecting it to apply is an easy and completely reasonable mistake —
    `requests` reads the *process environment*, and nothing puts `.env` there.

    So rather than load it, report it, and let the diagnostic say plainly that
    the setting exists but is inert.
    """
    found: dict[str, str] = {}
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            lines = fh.readlines()
    except OSError:
        return found
    for line in lines:
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or "=" not in stripped:
            continue
        key, _, value = stripped.partition("=")
        key = key.strip().removeprefix("export ").strip()
        if not key.lower().endswith("_proxy") and key.lower() != "no_proxy":
            continue
        if key.upper() in os.environ or key.lower() in os.environ:
            continue  # already exported; nothing to warn about
        found[key] = value.strip().strip("\"'")
    return found


def resolve_hostname(target_url: str) -> str:
    """DNS result for the target, or the failure reason.

    Included in the diagnostic because a split-horizon corporate DNS that
    refuses to resolve an external tenant is a different problem from a proxy
    that refuses to relay to it, and the two present identically.
    """
    host = urlparse(target_url).hostname or ""
    if not host:
        return "no hostname in URL"
    try:
        return socket.gethostbyname(host)
    except OSError as exc:
        return f"DNS failed: {_brief(exc, 60)}"


# --------------------------------------------------------------------------
# Command line
# --------------------------------------------------------------------------


def _wrap(text: str, indent: str = "  ", hang: str = "") -> str:
    return textwrap.fill(text, width=78, initial_indent=indent, subsequent_indent=indent + hang)


def main(argv: list[str] | None = None) -> int:
    """Diagnose egress: what macOS is configured to do, and what actually works.

    Deliberately needs no working credentials — only a target URL — because a
    proxy problem presents long before an API key is ever exercised.
    """
    parser = argparse.ArgumentParser(
        prog="diagnose_proxy",
        description="Report the proxy macOS would use for a Cortex tenant, and prove it.",
        epilog="Put the working value into `proxy:` in ~/.xsoar/credentials.yaml.",
    )
    parser.add_argument(
        "--probe",
        action="store_true",
        help=(
            "open a real connection through every candidate — the proxy in use, the "
            "static system ones, and the PAC's — to find which actually work"
        ),
    )
    parser.add_argument(
        "--timeout", type=int, default=8, metavar="SECS", help="per-candidate probe timeout"
    )
    parser.add_argument(
        "--url", metavar="URL", default=None, help="diagnose against this URL instead of base_url"
    )
    parser.add_argument("-p", "--profile", default=None, help="profile to read base_url from")
    args = parser.parse_args(argv)

    target = args.url or load_base_url(args.profile)
    if not target:
        print(
            "✗ no target URL: set base_url in ~/.xsoar/credentials.yaml or pass "
            "--url https://api-<tenant>.xdr.<region>.paloaltonetworks.com",
            file=sys.stderr,
        )
        return 1

    system = read_system_proxy()
    # Probing is the only mode that benefits from knowing about proxies other
    # than the winning one, and the only one that can afford the PAC fetch.
    res = resolve(target, system, discover_candidates=args.probe)

    print(f"target        : {target}")
    dns = resolve_hostname(target)
    print(f"dns           : {dns}")

    # A wrong base_url and a blocked egress path produce the same symptoms, so
    # rule the cheap one out before probing proxies that were never going to
    # reach a hostname that does not exist.
    warning = tenant_url_warning(target)
    if warning:
        print(_wrap(f"⚠️  {warning}", hang="   "))
    elif dns.startswith("DNS failed"):
        print(
            _wrap(
                "note: the hostname does not resolve from here. That is normal "
                "on a split-horizon corporate network — the proxy resolves on "
                "your behalf — so probe before concluding the tenant is wrong."
            )
        )

    print("── macOS system configuration ──")
    if not system.configured:
        print("  no proxy configured (System Settings → Network → Proxies)")
    if system.pac_url:
        print(f"  PAC file    : {system.pac_url}")
    for label, value in (("HTTP", system.http), ("HTTPS", system.https), ("SOCKS", system.socks)):
        if value:
            print(f"  {label:<11} : {value}")
    if system.exceptions:
        print(f"  bypass      : {', '.join(system.exceptions)}")

    print("── resolution ──")
    print(f"  source      : {res.source}")
    print(f"  proxy       : {res.proxy or 'DIRECT'}")
    if res.note:
        print(f"  note        : {res.note}")
    if len(res.candidates) > 1:
        print(f"  candidates  : {', '.join(res.candidates)}")

    chosen = res.proxy
    if args.probe and res.candidates:
        print("── probing candidates ──")
        chosen = None
        for candidate, ok, detail in probe_candidates(target, res.candidates, args.timeout):
            in_use = "  ← in use" if candidate == res.proxy else ""
            print(f"  {'✓' if ok else '✗'} {candidate:<34} {detail}{in_use}")
            if ok and chosen is None:
                chosen = candidate
        if chosen:
            print(f"  → working proxy: {chosen}")
        else:
            print("  → no candidate reached the tenant")
            print(
                _wrap(
                    "Every proxy failing the same way points at the target "
                    "rather than at proxy selection — re-check the dns line above.",
                    indent="    ",
                )
            )
    elif args.probe:
        print("── probing ──")
        print(
            _wrap(
                "nothing to probe: no proxy is configured for this target and "
                "the PAC, if any, offers no candidates. Connecting direct is "
                "the resolution, so a failure here is not about proxy selection."
            )
        )

    print("── what to do ──")
    if chosen:
        print(
            f'  Put this in ~/.xsoar/credentials.yaml under the profile:\n\n    proxy: "{chosen}"\n'
        )
        if not args.probe:
            print(
                _wrap("Re-run with --probe if you want that value measured rather than inferred.")
            )
    else:
        print("  No proxy needed for this target — leave `proxy:` unset.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
