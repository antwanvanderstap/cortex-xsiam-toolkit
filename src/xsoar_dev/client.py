"""API clients for Cortex XSIAM / XSOAR 8.

Two complementary surfaces are exposed:

  * CortexClient    — the Cortex "public_api" (alerts, incidents, endpoints,
                      indicators, ...). Raw REST + advanced/standard auth.
  * xsoar_client()  — a configured demisto-py client for the XSOAR REST API
                      surface (playbooks, war room, automations, content).

Pick whichever matches the endpoint you need; both authenticate from the same
home-folder profile.
"""

from __future__ import annotations

import os
import warnings
from typing import Any

import requests
import urllib3

from .auth import auth_headers
from .config import Profile, load_profile

# The probe endpoint: authenticated, tiny, static, and it reads no tenant data.
# See CortexClient.health_check for why it is not an alerts query.
HEALTH_ENDPOINT = "/public_api/v1/distributions/get_versions"


class InsecureConnection(UserWarning):
    """Emitted when TLS verification is turned off for a client."""


class CortexApiError(RuntimeError):
    """Raised when a Cortex public_api call returns a non-2xx response."""

    def __init__(self, status: int, body: str, url: str) -> None:
        super().__init__(f"Cortex API {status} for {url}: {body[:500]}")
        self.status = status
        self.body = body
        self.url = url


class CortexClient:
    """Thin, dependency-light client over the Cortex public_api.

    Example::

        client = CortexClient.from_profile("default")
        alerts = client.post("/public_api/v1/alerts/get_alerts_multi_events", {})
    """

    def __init__(self, profile: Profile, *, timeout: int = 30) -> None:
        """Args:
        profile: tenant connection details, including how to get out of the
            network. ``proxy``, ``insecure`` and ``ca_bundle`` are read from
            it rather than passed here, so the connection a given profile
            makes is fully described by the profile — reading
            ``credentials.yaml`` tells you what this will do.
        timeout: per-request timeout in seconds.

        When ``profile.proxy`` is unset, requests still honours the standard
        HTTPS_PROXY/NO_PROXY environment variables.
        """
        self.profile = profile
        self.timeout = timeout
        self._session = requests.Session()
        self._session.verify = profile.verify
        if profile.proxy:
            self._session.proxies = {"http": profile.proxy, "https": profile.proxy}
        if profile.verify is False:
            # Warned once here rather than letting urllib3 warn per request.
            warnings.warn(
                f"TLS verification is DISABLED for {profile.public_api_url} "
                f"(insecure: true in profile '{profile.name}'). Credentials "
                "are sent over a connection nothing has vouched for.",
                InsecureConnection,
                stacklevel=2,
            )
            urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

    @classmethod
    def from_profile(cls, name: str | None = None, **kwargs: Any) -> CortexClient:
        return cls(load_profile(name), **kwargs)

    def _url(self, endpoint: str) -> str:
        return f"{self.profile.public_api_url}/{endpoint.lstrip('/')}"

    def post(self, endpoint: str, payload: dict | None = None) -> dict:
        """POST a JSON request-data payload. Most Cortex endpoints are POST.

        Cortex expects bodies shaped as ``{"request_data": {...}}``; if you pass
        a dict that doesn't already have that key we wrap it for you.
        """
        body = payload or {}
        if "request_data" not in body:
            body = {"request_data": body}
        return self._request("POST", endpoint, json=body)

    def get(self, endpoint: str, params: dict | None = None) -> dict:
        return self._request("GET", endpoint, params=params)

    def post_json(self, endpoint: str, body: Any) -> Any:
        """POST a body exactly as given, with no ``request_data`` wrapper.

        The ``/xsoar/public/v1`` routes are XSOAR's own and take the object
        itself; wrapped, they read an object with every field missing.
        """
        return self._request("POST", endpoint, json=body)

    def post_text(self, endpoint: str, payload: dict | None = None) -> str:
        """POST like :meth:`post`, but hand back the body unparsed.

        The XQL results-stream endpoint answers with newline-delimited JSON —
        one object per line, not one document — so ``resp.json()`` raises on it.
        Everything else about the request is identical.
        """
        body = payload or {}
        if "request_data" not in body:
            body = {"request_data": body}
        return self._send("POST", endpoint, json=body).text

    def _request(self, method: str, endpoint: str, **kwargs: Any) -> dict:
        resp = self._send(method, endpoint, **kwargs)
        if not resp.content:
            return {}
        return resp.json()

    def _send(self, method: str, endpoint: str, **kwargs: Any) -> Any:
        url = self._url(endpoint)
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json",
            **auth_headers(self.profile),  # fresh per request (advanced auth)
        }
        resp = self._session.request(method, url, headers=headers, timeout=self.timeout, **kwargs)
        if not resp.ok:
            raise CortexApiError(resp.status_code, resp.text, url)
        return resp

    def health_check(self) -> bool:
        """Cheap connectivity + auth probe.

        Any 2xx means the URL, key id and auth scheme all line up. Raises
        CortexApiError on auth/URL problems.

        Deliberately **not** ``alerts/get_alerts``. That endpoint is available
        on every tenant, which made it a tempting probe, but an unfiltered
        alert query is not cheap — it searches the alert store, and `limit: 1`
        bounds what comes back rather than what is examined. Measured against a
        production tenant it did not answer within 90 seconds, while
        ``get_versions`` on the same tenant, key and connection answered in
        1.5s. A connectivity check that hangs reports "cannot reach tenant" for
        a tenant that is reachable, authenticated and healthy — the worst thing
        a diagnostic can do, because it sends you to debug the network.

        ``get_versions`` returns a short static list, touches no tenant data,
        and is still behind authentication, which is everything a probe needs.
        """
        try:
            self.post(HEALTH_ENDPOINT, {})
        except CortexApiError as exc:
            # 403 is a pass. The question is whether we can reach the tenant
            # and authenticate to it, and being told "you are not allowed this
            # endpoint" answers both — you were identified in order to be
            # refused. Only 401 means the credential itself did not work.
            if exc.status == 403:
                return True
            raise
        return True


def xsoar_client(name: str | None = None):
    """Return a configured demisto-py client for the XSOAR API surface.

    demisto-py is imported lazily so that the lightweight CortexClient path has
    no hard dependency on the (heavier) demisto ecosystem.

    TLS and proxy settings come from the same profile CortexClient uses, so the
    two clients cannot disagree about how to reach the tenant.
    """
    import demisto_client  # type: ignore

    profile = load_profile(name)
    if profile.verify is False:
        warnings.warn(
            f"TLS verification is DISABLED for {profile.public_api_url} "
            f"(insecure: true in profile '{profile.name}'). Credentials are "
            "sent over a connection nothing has vouched for.",
            InsecureConnection,
            stacklevel=2,
        )
        urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
    if profile.proxy:
        # demisto-py has no proxy argument; it inherits the process environment.
        os.environ.setdefault("HTTPS_PROXY", profile.proxy)
        os.environ.setdefault("HTTP_PROXY", profile.proxy)
    # For XSOAR 8 / XSIAM, auth_id maps to the x-xdr-auth-id header.
    #
    # The key goes in under whichever name matches the profile's auth_type, and
    # the two are not interchangeable. `api_key=` sends the key verbatim;
    # `advanced_api_key=` makes demisto-py hash (key + nonce + timestamp) per
    # request, which is the same scheme auth.py implements for CortexClient.
    # Sending an advanced key verbatim is answered by the tenant with
    #   401 {"err_code": 401, "err_msg": "Public API request unauthorized"}
    # on every endpoint — which reads as a permissions problem, or as the
    # XSOAR API not being available on the tenant, and is neither.
    key_argument = (
        {"advanced_api_key": profile.api_key}
        if profile.auth_type == "advanced"
        else {"api_key": profile.api_key}
    )
    return demisto_client.configure(
        base_url=profile.public_api_url,
        auth_id=profile.api_key_id,
        verify_ssl=profile.verify,
        **key_argument,
    )
