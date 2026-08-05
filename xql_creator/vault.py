"""
vault.py — keyed pseudonym derivation and the local plaintext<->token map.

SECURITY NOTE (read this):
    Do NOT use a bare hash (sha256("PROD-DB-01")) as a pseudonym. Hostnames,
    usernames, ticket IDs and company names are LOW-ENTROPY. Anyone holding the
    hash can brute-force the preimage from a wordlist in seconds. A bare hash is
    NOT de-identification.

    Two safe options are provided:

      MODE "hmac"     - HMAC-SHA256 under a locally-generated 32-byte secret.
                        The secret never leaves the machine. Tokens are stable
                        across sessions, so Claude can reason about "the same
                        host" over time.

      MODE "counter"  - Sequential opaque labels (HOST_001, HOST_002) with an
                        in-memory map. Carries literally zero information about
                        the plaintext. Safest, but tokens are not stable across
                        runs.

    Default is "hmac". Use "counter" if you want maximum deniability and don't
    need cross-session continuity.
"""

from __future__ import annotations

import base64
import hmac
import json
import os
import secrets
import stat
import subprocess
import threading
from hashlib import sha256
from pathlib import Path

DEFAULT_STATE_DIR = Path(os.environ.get("XQL_CREATOR_HOME", Path.home() / ".xql_creator"))
KEYCHAIN_SERVICE = "xql-creator-pseudonym-key"


# --------------------------------------------------------------------------
# secret key management
# --------------------------------------------------------------------------
def _keychain_get() -> bytes | None:
    """Read the pseudonym key from the macOS Keychain, if present."""
    try:
        out = subprocess.run(
            ["security", "find-generic-password", "-s", KEYCHAIN_SERVICE, "-w"],
            capture_output=True,
            text=True,
            timeout=10,
        )
        if out.returncode == 0 and out.stdout.strip():
            return base64.b64decode(out.stdout.strip())
    except (FileNotFoundError, subprocess.SubprocessError):
        pass
    return None


def _keychain_put(key: bytes) -> bool:
    try:
        out = subprocess.run(
            [
                "security",
                "add-generic-password",
                "-U",
                "-s",
                KEYCHAIN_SERVICE,
                "-a",
                os.getlogin(),
                "-w",
                base64.b64encode(key).decode(),
            ],
            capture_output=True,
            text=True,
            timeout=10,
        )
        return out.returncode == 0
    except (FileNotFoundError, subprocess.SubprocessError, OSError):
        return False


def load_or_create_key(state_dir: Path = DEFAULT_STATE_DIR) -> bytes:
    """Prefer the macOS Keychain; fall back to a 0600 file on other platforms."""
    key = _keychain_get()
    if key:
        return key

    state_dir.mkdir(parents=True, exist_ok=True)
    keyfile = state_dir / "pseudonym.key"

    if keyfile.exists():
        mode = stat.S_IMODE(keyfile.stat().st_mode)
        if mode & 0o077:
            raise PermissionError(
                f"{keyfile} is group/world readable (mode {mode:o}). Run: chmod 600 {keyfile}"
            )
        return keyfile.read_bytes()

    key = secrets.token_bytes(32)
    if _keychain_put(key):
        return key

    fd = os.open(keyfile, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(key)
    return key


# --------------------------------------------------------------------------
# the vault
# --------------------------------------------------------------------------
class Vault:
    """Maps plaintext entities to opaque tokens and back again.

    The forward map (plaintext -> token) is used at scrub time.
    The reverse map (token -> plaintext) is used to rehydrate Claude's reply
    locally, so the answer is actually readable.

    The reverse map is the crown jewels. It is held in memory by default. If
    you persist it (persist=True) it is written to a 0600 file inside the
    state dir -- never sync that directory to iCloud/Dropbox/OneDrive.
    """

    def __init__(
        self,
        mode: str = "hmac",
        state_dir: Path = DEFAULT_STATE_DIR,
        persist: bool = False,
        token_len: int = 6,
    ):
        if mode not in ("hmac", "counter"):
            raise ValueError("mode must be 'hmac' or 'counter'")
        self.mode = mode
        self.token_len = token_len
        self.state_dir = Path(state_dir)
        self.persist = persist
        self._lock = threading.Lock()
        self._forward: dict[tuple[str, str], str] = {}
        self._reverse: dict[str, str] = {}
        self._counters: dict[str, int] = {}
        self._key = load_or_create_key(self.state_dir) if mode == "hmac" else b""
        self._mapfile = self.state_dir / "vault.json"
        if persist:
            self._load()

    # -- persistence -------------------------------------------------------
    def _load(self) -> None:
        if not self._mapfile.exists():
            return
        mode = stat.S_IMODE(self._mapfile.stat().st_mode)
        if mode & 0o077:
            raise PermissionError(f"{self._mapfile} has unsafe permissions {mode:o}")
        data = json.loads(self._mapfile.read_text())
        self._reverse = data.get("reverse", {})
        self._forward = {tuple(k.split("\x00", 1)): v for k, v in data.get("forward", {}).items()}
        self._counters = data.get("counters", {})

    def _save(self) -> None:
        if not self.persist:
            return
        self.state_dir.mkdir(parents=True, exist_ok=True)
        payload = {
            "reverse": self._reverse,
            "forward": {"\x00".join(k): v for k, v in self._forward.items()},
            "counters": self._counters,
        }
        tmp = self._mapfile.with_suffix(".tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as fh:
            json.dump(payload, fh)
        tmp.replace(self._mapfile)

    # -- token derivation --------------------------------------------------
    def _derive(self, kind: str, normalized: str) -> str:
        if self.mode == "counter":
            self._counters[kind] = self._counters.get(kind, 0) + 1
            return f"{kind}_{self._counters[kind]:03d}"
        mac = hmac.new(self._key, f"{kind}\x1f{normalized}".encode(), sha256).digest()
        suffix = base64.b32encode(mac).decode().rstrip("=")[: self.token_len]
        return f"{kind}_{suffix}"

    # -- public API --------------------------------------------------------
    def tokenize(self, kind: str, plaintext: str) -> str:
        """Return the stable opaque token for `plaintext` of type `kind`."""
        normalized = plaintext.strip().lower()
        key = (kind, normalized)
        with self._lock:
            if key in self._forward:
                return self._forward[key]
            token = self._derive(kind, normalized)
            # Collision guard: distinct plaintexts must never share a token.
            salt = 0
            while token in self._reverse and self._reverse[token] != plaintext:
                salt += 1
                token = self._derive(kind, f"{normalized}#{salt}")
            self._forward[key] = token
            self._reverse[token] = plaintext
            self._save()
            return token

    def rehydrate(self, text: str) -> str:
        """Replace tokens in Claude's reply with the original local values."""
        with self._lock:
            # Longest first so HOST_ABC12 isn't clobbered by a prefix match.
            for token in sorted(self._reverse, key=len, reverse=True):
                # Bracketed form FIRST. The bare-token replacement below would
                # otherwise match inside "<TOKEN>" and leave the angle brackets
                # wrapped around the rehydrated plaintext.
                bracketed = f"<{token}>"
                if bracketed in text:
                    text = text.replace(bracketed, self._reverse[token])
                if token in text:
                    text = text.replace(token, self._reverse[token])
        return text

    def summary(self) -> dict[str, int]:
        counts: dict[str, int] = {}
        for token in self._reverse:
            kind = token.rsplit("_", 1)[0]
            counts[kind] = counts.get(kind, 0) + 1
        return counts

    def burn(self) -> None:
        """Wipe the in-memory map and delete any persisted copy."""
        with self._lock:
            self._forward.clear()
            self._reverse.clear()
            self._counters.clear()
            if self._mapfile.exists():
                size = self._mapfile.stat().st_size
                with open(self._mapfile, "r+b") as fh:
                    fh.write(secrets.token_bytes(size))
                    fh.flush()
                    os.fsync(fh.fileno())
                self._mapfile.unlink()
