"""xsoar_dev — a small framework for Cortex XSIAM / XSOAR 8 development.

Public surface:
    load_profile()        -> read a credential profile from the user's home dir
    CortexClient          -> thin client over the Cortex public_api (advanced auth)
    xsoar_client()        -> configured demisto-py client for the XSOAR API surface
"""

from .client import CortexClient, xsoar_client
from .config import Profile, load_profile

__all__ = ["Profile", "load_profile", "CortexClient", "xsoar_client"]
__version__ = "0.1.0"
