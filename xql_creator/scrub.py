"""
scrub.py — layered redaction of OCR text before it leaves the machine.

Layers, applied in order (order matters: specific before generic):

  0. HARD KILL   secrets/credentials -> destroyed, never tokenized, never
                 rehydrated. There is no legitimate reason to round-trip these.
  1. DENYLIST    org-specific literals from policy.yaml (company names, product
                 names, people, internal app names). Matched with obfuscation
                 tolerance.
  2. STRUCTURED  regex for emails, FQDNs, URLs, IPs, MACs, UNC paths, ticket
                 IDs, sys_ids, GUIDs, asset tags, phone numbers.
  3. NER         optional local spaCy pass for PERSON / ORG the rules missed.
  4. VERIFY      re-scan the output. If ANY denylist literal survived, raise.
                 Fail closed. Never "send it anyway with a warning".
"""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass, field

from .vault import Vault


class RedactionFailure(Exception):
    """Raised when the scrubbed text still contains identifying material."""


# fmt: off
# The detector tables below are deliberately one regex per line, with the label
# column aligned. `ruff format` would explode each entry into a nested-paren
# block, turning a 7-line table you can scan for a gap into 25 lines you cannot
# — the same trade pyproject.toml already refuses for E501 on this file, and for
# the same reason: this is where a mistake means an identifier leaks. Formatting
# resumes at the `# fmt: on` after CLEANUP_PATTERNS.
# --------------------------------------------------------------------------
# Layer 0 — credentials. Destroyed, not tokenized.
# --------------------------------------------------------------------------
SECRET_PATTERNS: list[tuple[str, re.Pattern]] = [
    ("AWS_KEY",      re.compile(r"\b(?:AKIA|ASIA|AGPA|AIDA|AROA)[A-Z0-9]{16}\b")),
    ("PRIVATE_KEY",  re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", re.S)),
    ("JWT",          re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")),
    ("BEARER",       re.compile(r"(?i)\b(?:bearer|authorization:\s*bearer)\s+[A-Za-z0-9._\-]{20,}")),
    ("GENERIC_SECRET", re.compile(
        r"(?i)\b(?:api[_-]?key|secret|passwd|password|pwd|token|client[_-]?secret)"
        r"\s*[:=]\s*[\"']?([^\s\"']{8,})[\"']?")),
    ("SSN",          re.compile(r"\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b")),
    ("PAN",          re.compile(r"\b(?:4\d{3}|5[1-5]\d{2}|3[47]\d{2}|6011)[ -]?\d{4}[ -]?\d{4}[ -]?\d{2,4}\b")),
]


# --------------------------------------------------------------------------
# Layer 2 — structured identifiers. Tokenized (reversible locally).
# --------------------------------------------------------------------------
# PRE pass: whole-unit identifiers. These MUST be matched before the denylist,
# otherwise a company name inside an email or URL gets tokenized first and the
# surrounding identifier is left half-redacted and ugly.
PRE_PATTERNS: list[tuple[str, re.Pattern]] = [
    ("EMAIL",   re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b")),
    ("URL",     re.compile(r"\bhttps?://[^\s<>\"')\]]+")),
    ("UNC",     re.compile(r"\\\\[A-Za-z0-9._\-]+\\[^\s\"'<>|]*")),
    # bare FQDN, matched whole so "acme.atlassian.net" stays one token
    ("HOST",    re.compile(r"\b(?:[A-Za-z0-9](?:[A-Za-z0-9\-]{0,61}[A-Za-z0-9])?\.)+"
                           r"(?:com|net|org|io|ai|local|internal|corp|lan|intranet|gov|edu|co|us)\b")),
]

STRUCTURED_PATTERNS: list[tuple[str, re.Pattern]] = [
    ("SYSID",   re.compile(r"\b[0-9a-f]{32}\b")),
    ("GUID",    re.compile(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
                           r"[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b")),
    # ServiceNow-style records
    ("TICKET",  re.compile(r"\b(?:RITM|INC|CHG|TASK|REQ|PRB|SCTASK|KB)\d{5,}\b")),
    # Jira-style keys. Tightened to avoid eating things like "CVE-2024".
    ("TICKET",  re.compile(r"\b(?!CVE\b|ISO\b|SHA\b|RFC\b|TLS\b)[A-Z][A-Z0-9]{1,9}-\d{1,6}\b")),
    ("MAC",     re.compile(r"\b(?:[0-9A-Fa-f]{2}[:\-]){5}[0-9A-Fa-f]{2}\b")),
    ("IPV6",    re.compile(r"\b(?:[0-9A-Fa-f]{1,4}:){2,7}[0-9A-Fa-f]{1,4}\b")),
    ("IPV4",    re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}"
                           r"(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b")),
    ("PHONE",   re.compile(r"(?<![\d-])(?:\+1[ -]?)?\(?\d{3}\)?[ .-]\d{3}[ .-]\d{4}(?![\d-])")),
    # DOMAIN\user
    ("USER",    re.compile(r"\b[A-Za-z0-9\-]{2,20}\\[A-Za-z0-9._\-]{2,32}\b")),
]

# Cleanup pass. Runs LAST, after everything else has been tokenized. Catches
# the residue left when one half of a compound identifier was already replaced
# -- e.g. "<ORG_ABC123>\jsmith" leaves the username exposed.
CLEANUP_PATTERNS: list[tuple[str, re.Pattern]] = [
    ("USER", re.compile(r"(?<=>)\\([A-Za-z0-9._\-]{2,32})\b")),
    ("USER", re.compile(r"\b([A-Za-z0-9._\-]{2,32})@(?=<)")),
    ("HOST", re.compile(r"(?<=>)\.([A-Za-z0-9\-]{2,32})\b")),
    ("HOST", re.compile(r"\b([A-Za-z0-9\-]{2,32})\.(?=<)")),
]
# fmt: on

# Public/vendor terms that must survive scrubbing or the question stops making
# sense. Anything here is exempt from the HOST and ORG detectors.
DEFAULT_ALLOWLIST = {
    "github.com",
    "microsoft.com",
    "google.com",
    "python.org",
    "docs.python.org",
    "stackoverflow.com",
    "anthropic.com",
    "docs.claude.com",
    "npmjs.com",
    "ollama.com",
    "ollama.ai",
    "registry.ollama.ai",
    "huggingface.co",
    "paloaltonetworks.com",
    "tenable.com",
    "servicenow.com",
    "atlassian.com",
    "localhost",
    "example.com",
    "127.0.0.1",
    "0.0.0.0",
    "8.8.8.8",
}


@dataclass
class ScrubReport:
    """What was removed. Safe to log — contains counts and tokens, no plaintext."""

    counts: dict[str, int] = field(default_factory=dict)
    tokens_issued: list[str] = field(default_factory=list)
    secrets_destroyed: int = 0
    chars_in: int = 0
    chars_out: int = 0
    ner_used: bool = False

    def bump(self, kind: str) -> None:
        self.counts[kind] = self.counts.get(kind, 0) + 1

    def render(self) -> str:
        lines = [
            f"redacted {sum(self.counts.values())} entities "
            f"({self.chars_in} -> {self.chars_out} chars)"
        ]
        for kind, n in sorted(self.counts.items(), key=lambda kv: -kv[1]):
            lines.append(f"  {kind:<10} {n}")
        if self.secrets_destroyed:
            lines.append(f"  {'SECRET':<10} {self.secrets_destroyed} (destroyed, not recoverable)")
        return "\n".join(lines)


def _fold(s: str) -> str:
    """Aggressive normalization for denylist verification.

    Collapses the tricks OCR noise and casual obfuscation introduce:
    unicode confusables, spacing, punctuation, zero-width chars.
    """
    s = unicodedata.normalize("NFKD", s)
    s = "".join(c for c in s if not unicodedata.combining(c))
    s = s.lower()
    s = re.sub(r"[\s\-_.·•|/\\]+", "", s)
    return s


class Scrubber:
    def __init__(
        self,
        vault: Vault,
        denylist: dict[str, list[str]] | None = None,
        allowlist: set[str] | None = None,
        use_ner: bool = False,
    ):
        """
        denylist: {"ORG": ["acme corp", ...], "PERSON": [...], "APP": [...],
                   "HOST": [...], "PROJECT": [...]}
        """
        self.vault = vault
        self.denylist = {k: [v for v in vals if v.strip()] for k, vals in (denylist or {}).items()}
        self.allowlist = {a.lower() for a in (allowlist or set()) | DEFAULT_ALLOWLIST}
        self.use_ner = use_ner
        self._nlp = None
        # Longest literals first so "acme financial group" beats "acme".
        self._deny_compiled: list[tuple[str, re.Pattern, str]] = []
        for kind, literals in self.denylist.items():
            for lit in sorted(literals, key=len, reverse=True):
                # tolerate arbitrary whitespace/punct between words
                parts = [re.escape(p) for p in re.split(r"\s+", lit.strip())]
                pat = r"[\s\-_.]{0,3}".join(parts)
                self._deny_compiled.append(
                    (kind, re.compile(rf"(?i)(?<![A-Za-z0-9]){pat}(?![A-Za-z0-9])"), lit)
                )

    # ------------------------------------------------------------------
    def _load_ner(self):
        if self._nlp is not None:
            return self._nlp
        try:
            import spacy

            self._nlp = spacy.load("en_core_web_lg")
        except Exception:
            self._nlp = False
        return self._nlp

    def _allowed(self, value: str) -> bool:
        v = value.lower().strip()
        return v in self.allowlist or any(v.endswith("." + a) or v == a for a in self.allowlist)

    # ------------------------------------------------------------------
    def scrub(self, text: str) -> tuple[str, ScrubReport]:
        report = ScrubReport(chars_in=len(text))
        out = text

        # ---- Layer 0: destroy credentials --------------------------------
        for label, pat in SECRET_PATTERNS:

            def _kill(m, _l=label):
                report.secrets_destroyed += 1
                return f"[{_l}_DESTROYED]"

            out, n = pat.subn(_kill, out)

        # ---- Layer 1a: whole-unit identifiers, BEFORE the denylist ---------
        # An email or URL containing the company name must be tokenized as one
        # unit, or the denylist splits it into "<ORG_X>@<ORG_X>.com" garbage.
        for kind, pat in PRE_PATTERNS:

            def _pre(m, _k=kind):
                raw = m.group(0)
                if self._allowed(raw):
                    return raw
                report.bump(_k)
                tok = self.vault.tokenize(_k, raw)
                report.tokens_issued.append(tok)
                return f"<{tok}>"

            out = pat.sub(_pre, out)

        # ---- Layer 1b: org denylist ---------------------------------------
        for kind, pat, literal in self._deny_compiled:

            def _sub(m, _k=kind, _lit=literal):
                report.bump(_k)
                tok = self.vault.tokenize(_k, _lit)
                report.tokens_issued.append(tok)
                return f"<{tok}>"

            out = pat.sub(_sub, out)

        # ---- Layer 2: structured identifiers ------------------------------
        for kind, pat in STRUCTURED_PATTERNS:

            def _sub(m, _k=kind):
                raw = m.group(0)
                if self._allowed(raw):
                    return raw
                # don't re-tokenize something already inside a token
                if raw.startswith("<") or "_DESTROYED" in raw:
                    return raw
                report.bump(_k)
                tok = self.vault.tokenize(_k, raw)
                report.tokens_issued.append(tok)
                return f"<{tok}>"

            out = pat.sub(_sub, out)

        # ---- Layer 3: optional local NER ----------------------------------
        if self.use_ner:
            nlp = self._load_ner()
            if nlp:
                report.ner_used = True
                doc = nlp(out)
                spans = [e for e in doc.ents if e.label_ in ("PERSON", "ORG", "GPE", "FAC")]
                for ent in sorted(spans, key=lambda e: e.start_char, reverse=True):
                    val = ent.text.strip()
                    if not val or self._allowed(val) or val.startswith("<"):
                        continue
                    kind = "PERSON" if ent.label_ == "PERSON" else "ORG"
                    report.bump(kind)
                    tok = self.vault.tokenize(kind, val)
                    report.tokens_issued.append(tok)
                    out = out[: ent.start_char] + f"<{tok}>" + out[ent.end_char :]

        # ---- Layer 3b: compound-identifier residue -------------------------
        for kind, pat in CLEANUP_PATTERNS:

            def _clean(m, _k=kind):
                val = m.group(1)
                if self._allowed(val):
                    return m.group(0)
                report.bump(_k)
                tok = self.vault.tokenize(_k, val)
                report.tokens_issued.append(tok)
                return m.group(0).replace(val, f"<{tok}>")

            out = pat.sub(_clean, out)

        # ---- Layer 4: verify, fail closed ---------------------------------
        self.verify(out)

        report.chars_out = len(out)
        return out, report

    # ------------------------------------------------------------------
    def verify(self, scrubbed: str) -> None:
        """Fail closed if anything identifying survived.

        This is deliberately paranoid and uses folded matching, so it catches
        cases the substitution regex missed because OCR mangled the spacing.
        """
        folded = _fold(scrubbed)
        leaks: list[str] = []

        for kind, literals in self.denylist.items():
            for lit in literals:
                f = _fold(lit)
                if len(f) >= 4 and f in folded:
                    leaks.append(f"{kind}:{lit!r}")

        for label, pat in SECRET_PATTERNS:
            if pat.search(scrubbed):
                leaks.append(f"SECRET:{label}")

        if leaks:
            raise RedactionFailure(
                "Refusing to transmit. These survived redaction:\n  "
                + "\n  ".join(sorted(set(leaks)))
                + "\n\nAdd the missed variants to policy.yaml and re-run."
            )

    # ------------------------------------------------------------------
    def residual_risk(self, scrubbed: str) -> list[str]:
        """Advisory-only. Flags proper-noun-shaped leftovers a human should eyeball.

        This does not block. It exists because no rule set is complete and the
        last line of defense is you reading the payload before it goes out.
        """
        # Strip the placeholders first, or we just flag our own token prefixes.
        stripped = re.sub(r"<[A-Z0-9]+_[A-Z0-9]{2,}>", " ", scrubbed)
        stripped = re.sub(r"\[[A-Z_]+_DESTROYED\]", " ", stripped)
        candidates = re.findall(
            r"(?<![.!?]\s)(?<!^)\b[A-Z][a-zA-Z]{2,}(?:\s[A-Z][a-zA-Z]{2,})*", stripped
        )
        common = {
            "The",
            "This",
            "That",
            "Then",
            "When",
            "Cortex",
            "Tenable",
            "ServiceNow",
            "Ollama",
            "Gemma",
            "DeepSeek",
            "Windows",
            "Linux",
            "MacOS",
            "Python",
            "Jira",
            "Description",
            "Acceptance",
            "Criteria",
            "Design",
            "Notes",
            "Create",
            "Build",
            "Using",
            "Execute",
            "Validate",
            "Close",
            "Ingest",
            "Join",
            "Whitelist",
            "Partner",
            "Type",
            "Content",
            "Search",
            "Add",
        }
        seen, flags = set(), []
        for c in candidates:
            head = c.split()[0]
            if head in common or c in seen or c.startswith("<"):
                continue
            seen.add(c)
            flags.append(c)
        return flags[:25]
