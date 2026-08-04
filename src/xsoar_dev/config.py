"""Credential loading — strictly from the user's home folder, never the repo.

Resolution order for the config directory:
    1. $XSOAR_CONFIG_DIR                (explicit override)
    2. Path.home() / ".xsoar"          (default, cross-platform)

The credentials file is ``<config_dir>/credentials.yaml`` and holds one or more
named profiles (see config/credentials.example.yaml). Nothing about credentials
is ever read from, or written to, the source tree.
"""

from __future__ import annotations

import os
import stat
from dataclasses import dataclass
from pathlib import Path

import yaml

CREDENTIALS_FILENAME = "credentials.yaml"


def config_dir() -> Path:
    """Return the directory holding credentials, honouring XSOAR_CONFIG_DIR."""
    override = os.environ.get("XSOAR_CONFIG_DIR")
    if override:
        return Path(override).expanduser()
    return Path.home() / ".xsoar"


def credentials_path() -> Path:
    return config_dir() / CREDENTIALS_FILENAME


@dataclass(frozen=True)
class Profile:
    """A single tenant's connection details."""

    name: str
    base_url: str
    api_key: str
    api_key_id: str
    auth_type: str = "advanced"  # "advanced" | "standard"

    def __post_init__(self) -> None:
        if self.auth_type not in ("advanced", "standard"):
            raise ValueError(
                f"profile '{self.name}': auth_type must be 'advanced' or 'standard', "
                f"got {self.auth_type!r}"
            )
        missing = [
            f
            for f in ("base_url", "api_key", "api_key_id")
            if not getattr(self, f) or str(getattr(self, f)).startswith("REPLACE")
        ]
        if missing:
            raise ValueError(
                f"profile '{self.name}' is missing/placeholder values for: "
                f"{', '.join(missing)}. Edit {credentials_path()}."
            )

    @property
    def public_api_url(self) -> str:
        """Base URL for Cortex public_api calls, without a trailing slash."""
        return self.base_url.rstrip("/")


def _warn_on_loose_permissions(path: Path) -> None:
    """On POSIX, nudge the user if the creds file is group/world readable."""
    if os.name != "posix":
        return
    mode = path.stat().st_mode
    if mode & (stat.S_IRWXG | stat.S_IRWXO):
        print(
            f"⚠️  {path} is readable by group/others. Run: chmod 600 {path}",
        )


def load_profile(name: str | None = None) -> Profile:
    """Load a named profile from the home-folder credentials file.

    Profile precedence: explicit arg > $XSOAR_PROFILE > "default".
    """
    name = name or os.environ.get("XSOAR_PROFILE") or "default"
    path = credentials_path()

    if not path.exists():
        raise FileNotFoundError(
            f"No credentials file at {path}.\n"
            f"Create it by copying config/credentials.example.yaml there, e.g.:\n"
            f"  mkdir -p {path.parent} && "
            f"cp config/credentials.example.yaml {path} && chmod 600 {path}"
        )

    _warn_on_loose_permissions(path)

    with path.open("r", encoding="utf-8") as fh:
        data = yaml.safe_load(fh) or {}

    if name not in data:
        available = ", ".join(sorted(data)) or "(none)"
        raise KeyError(f"Profile '{name}' not found in {path}. Available profiles: {available}")

    entry = data[name]
    return Profile(
        name=name,
        base_url=entry["base_url"],
        api_key=entry["api_key"],
        api_key_id=str(entry["api_key_id"]),
        auth_type=entry.get("auth_type", "advanced"),
    )


def load_base_url(name: str | None = None) -> str | None:
    """Read just a profile's ``base_url``, skipping credential validation.

    Network diagnostics need somewhere to connect to, not the ability to
    authenticate once they get there — and the moment you most need to diagnose
    egress is usually *before* the API key has been filled in. Returns None if
    the file, profile, or key is absent, so callers can fall back to a flag.
    """
    name = name or os.environ.get("XSOAR_PROFILE") or "default"
    path = credentials_path()
    if not path.exists():
        return None
    try:
        with path.open("r", encoding="utf-8") as fh:
            data = yaml.safe_load(fh) or {}
        url = (data.get(name) or {}).get("base_url")
    except (yaml.YAMLError, OSError, AttributeError):
        return None
    if not url or str(url).startswith("REPLACE"):
        return None
    return str(url).rstrip("/")
