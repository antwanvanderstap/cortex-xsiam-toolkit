"""Cortex XSIAM / XDR authentication header construction.

Two schemes, matching how the API key was created in the tenant:

  * "standard" — the key is sent verbatim in the Authorization header.
  * "advanced" — a per-request SHA-256 hash of (key + nonce + timestamp),
    which never puts the raw key on the wire. Recommended by Palo Alto.

Reference: Cortex XSIAM / XDR "Get Started with the API" documentation.
"""

from __future__ import annotations

import hashlib
import secrets
import string
from datetime import UTC, datetime

from .config import Profile

_NONCE_ALPHABET = string.ascii_letters + string.digits


def _nonce(length: int = 64) -> str:
    return "".join(secrets.choice(_NONCE_ALPHABET) for _ in range(length))


def auth_headers(profile: Profile) -> dict[str, str]:
    """Return the auth headers for a single Cortex public_api request.

    For "advanced" auth these are per-request (nonce + timestamp), so call this
    freshly for every request rather than caching the result.
    """
    if profile.auth_type == "standard":
        return {
            "x-xdr-auth-id": profile.api_key_id,
            "Authorization": profile.api_key,
        }

    # advanced
    nonce = _nonce()
    timestamp = int(datetime.now(UTC).timestamp()) * 1000
    to_hash = f"{profile.api_key}{nonce}{timestamp}".encode()
    api_key_hash = hashlib.sha256(to_hash).hexdigest()
    return {
        "x-xdr-timestamp": str(timestamp),
        "x-xdr-nonce": nonce,
        "x-xdr-auth-id": profile.api_key_id,
        "Authorization": api_key_hash,
    }
