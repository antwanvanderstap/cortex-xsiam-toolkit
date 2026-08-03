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

import warnings
from typing import Any

import requests
import urllib3

from .auth import auth_headers
from .config import Profile, load_profile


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

    def __init__(
        self,
        profile: Profile,
        *,
        timeout: int = 30,
        verify: bool | str = True,
        proxy: str | None = None,
    ) -> None:
        """Args:
        profile: tenant connection details.
        timeout: per-request timeout in seconds.
        verify: TLS verification. ``True`` (default) uses the system trust
            store; a path to a CA bundle trusts that instead; ``False``
            disables verification entirely. Only pass ``False`` against a
            dev tenant you control — it defeats MITM protection, so the API
            key travels over a connection you cannot vouch for.
        proxy: proxy URL for both http and https, e.g.
            ``http://127.0.0.1:8080``. When ``None`` (default) requests
            still honours the standard HTTPS_PROXY/NO_PROXY env vars.
            An intercepting proxy presents its own cert — prefer pointing
            ``verify`` at that proxy's CA bundle over disabling it.
        """
        self.profile = profile
        self.timeout = timeout
        self._session = requests.Session()
        self._session.verify = verify
        if proxy:
            self._session.proxies = {"http": proxy, "https": proxy}
        if verify is False:
            # We warn once here rather than letting urllib3 warn per request.
            warnings.warn(
                f"TLS verification is DISABLED for {profile.public_api_url}. "
                "Credentials are sent over an unverified connection.",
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

    def _request(self, method: str, endpoint: str, **kwargs: Any) -> dict:
        url = self._url(endpoint)
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json",
            **auth_headers(self.profile),  # fresh per request (advanced auth)
        }
        resp = self._session.request(method, url, headers=headers, timeout=self.timeout, **kwargs)
        if not resp.ok:
            raise CortexApiError(resp.status_code, resp.text, url)
        if not resp.content:
            return {}
        return resp.json()

    def health_check(self) -> bool:
        """Cheap connectivity + auth probe.

        Hits a low-cost endpoint; any 2xx means the URL, key id and key/auth
        scheme all line up. Raises CortexApiError on auth/URL problems.
        """
        # get_alerts is universally available and accepts an empty filter.
        self.post("/public_api/v1/alerts/get_alerts", {"filters": [], "limit": 1})
        return True


def xsoar_client(name: str | None = None, *, verify: bool = True):
    """Return a configured demisto-py client for the XSOAR API surface.

    demisto-py is imported lazily so that the lightweight CortexClient path has
    no hard dependency on the (heavier) demisto ecosystem.

    ``verify=False`` disables TLS verification — same caveat as CortexClient:
    dev tenants you control only.
    """
    import demisto_client  # type: ignore

    profile = load_profile(name)
    if not verify:
        warnings.warn(
            f"TLS verification is DISABLED for {profile.public_api_url}. "
            "Credentials are sent over an unverified connection.",
            InsecureConnection,
            stacklevel=2,
        )
        urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
    # For XSOAR 8 / XSIAM, auth_id maps to the x-xdr-auth-id header.
    return demisto_client.configure(
        base_url=profile.public_api_url,
        api_key=profile.api_key,
        auth_id=profile.api_key_id,
        verify_ssl=verify,
    )
