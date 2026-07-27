"""xql_creator — local OCR, local redaction, Claude API, local rehydration.

Screenshots never leave the machine. Only redacted text is transmitted, and the
mapping back to real values stays on the host.

Public surface:
    Vault            -> keyed pseudonym derivation and the token<->plaintext map
    Scrubber         -> layered detectors plus fail-closed verification
    RedactionFailure -> raised by verify() when anything survives redaction
"""

from .scrub import RedactionFailure, Scrubber
from .vault import Vault

__all__ = ["Vault", "Scrubber", "RedactionFailure"]
__version__ = "0.1.0"
