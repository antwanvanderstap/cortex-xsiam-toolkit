# xql_creator

Local OCR → local redaction → Claude API → local rehydration.

Screenshots never leave the machine. Only redacted text is transmitted, and the
mapping back to real values stays on your laptop.

---

## Read this first: don't hash

The instinct to "hash it" is the right goal and the wrong primitive.

`sha256("PROD-DB-01")` is **not** de-identification. Hostnames, usernames,
ticket IDs and company names are low-entropy — the whole plausible input space
is small enough to enumerate. Anyone with the hash and a wordlist recovers the
original in seconds. The same is true of any real company name: it is a public
constant, and rainbow tables for exactly this exist.

Two constructions that actually work, both implemented here:

| Mode | How | Trade-off |
|---|---|---|
| `hmac` *(default)* | `HMAC-SHA256(local_secret, kind ‖ value)`, truncated to base32. Secret is 32 random bytes in the macOS Keychain, never transmitted. | Tokens are **stable** across sessions, so the model can reason about "the same host" over time. Requires protecting one key. |
| `counter` | Sequential opaque labels — `HOST_001`, `HOST_002` — with an in-memory map. | Carries **zero** information about the plaintext. Maximum safety. Tokens differ between runs, so no cross-session continuity. |

Either way the model sees `<HOST_3IK3KI>`, and that placeholder is swapped back
to the real hostname locally when the reply comes in — so the answer is still
readable to you without the real value ever crossing the wire.

---

## Pipeline

```
  screenshot / clipboard / file
            │
            ▼
    ┌───────────────┐
    │  OCR (LOCAL)  │  Apple Vision on-device, or Tesseract
    └───────────────┘  image is deleted immediately after
            │
            ▼
    ┌───────────────────────────────────────────────┐
    │  SCRUB (LOCAL)                                │
    │  0  credentials      → DESTROYED, no round-trip│
    │  1a whole-unit IDs   → email, URL, UNC, FQDN   │
    │  1b org denylist     → your literals           │
    │  2  structured regex → ticket, IP, MAC, sys_id │
    │  3  optional NER     → spaCy PERSON / ORG      │
    │  3b compound residue → <ORG_X>\username        │
    │  4  VERIFY           → fail closed             │
    └───────────────────────────────────────────────┘
            │
            ▼
    ┌───────────────┐
    │  HUMAN GATE   │  prints exact bytes, waits for y/N
    └───────────────┘
            │
            ▼
      Claude API  ◄──── the only network egress
            │
            ▼
    ┌───────────────┐
    │  REHYDRATE    │  tokens → real values, locally
    └───────────────┘
```

## Layer 4 is the important one

Substitution alone is not a control, because your regex will miss things.
`verify()` re-scans the finished payload under aggressive normalization — case
folded, unicode-decomposed, all whitespace and punctuation stripped — so for a
denylisted `Acme`, the variants `A c m e`, `a-c-m-e` and `A.C.M.E.` all still
match.

If anything survives, it **raises and nothing is sent**. No "warn and continue".
That's the difference between a redactor and a redaction *control*.

`residual_risk()` is the advisory complement: it flags proper-noun-shaped
leftovers for you to eyeball. In testing it caught a case where OCR had
truncated a denylisted phrase mid-word — `"Detection Content"` came through as
`"Detection Conte"` — so the exact-match layer missed it. That is exactly the
failure mode you cannot regex your way out of, which is why the human gate
defaults to on.

---

## Install

```bash
cd xql_creator
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt

mkdir -p ~/.xql_creator && chmod 700 ~/.xql_creator
cp policy.example.yaml ~/.xql_creator/policy.yaml
$EDITOR ~/.xql_creator/policy.yaml     # fill in YOUR denylist

export ANTHROPIC_API_KEY=sk-ant-...
```

On macOS, grant Screen Recording permission to your terminal:
System Settings → Privacy & Security → Screen Recording.

Optional NER layer:
```bash
pip install spacy && python -m spacy download en_core_web_lg
# then set use_ner: true in policy.yaml
```

## Usage

```bash
# interactive region capture → OCR → scrub → ask
xql-creator -q "What does this correlation rule actually match?"

# from a file
xql-creator --image ~/Desktop/ticket.png -q "Write the XQL for this"

# clipboard image (Cmd-Ctrl-Shift-4 to copy a region)
xql-creator --clipboard -q "Explain this stack trace"

# see the redaction without transmitting anything
xql-creator --image ticket.png --dry-run

# scrub arbitrary text, no OCR
pbpaste | xql-creator --stdin -q "Summarize"
```

Suggested shell alias, since `--dry-run` should be your default until you trust
your policy file:

```bash
alias xc='xql-creator'
alias xcd='xql-creator --dry-run'
```

## Tuning your policy

Start with `--dry-run` on 20–30 real captures and grow `policy.yaml` from what
the residual advisory flags. Things people routinely forget to denylist:

- Internal project and program codenames
- Internal app names visible in browser bookmark bars and tab titles
- Team / squad / distribution list names
- Manager and colleague names (they appear in ticket assignee fields)
- Office locations and building codes
- Vendor names *specific to your org* — a vendor list is itself fingerprinting
- Your Jira project key prefixes and your ServiceNow instance name

The bookmark-bar one matters: a screenshot of a browser leaks org identity
through chrome, not content. Crop before capture where you can.

---

## Threat model — what this does and does not do

**Protects against:** the org's identity, infrastructure, personnel and ticket
references being present in text sent to a third-party API, and against
credentials being pasted by accident.

**Does not protect against:**

- **Semantic fingerprinting.** A sentence like "regional bank, Cortex XSIAM,
  ServiceNow CMDB, Tenable, in-house timesheet app" narrows the field to a
  handful of institutions even with every proper noun removed. Token
  substitution cannot fix this. If the *shape* of the problem is identifying,
  the only real control is not sending it.
- **Screenshot metadata.** Handled here by never transmitting the image, but if
  you ever attach one directly, strip EXIF first.
- **Your own vault file.** If you set `persist_vault: true`,
  `~/.xql_creator/vault.json` is the plaintext mapping. 0600, never in a synced
  folder, never in git. `Vault.burn()` overwrites and deletes it.
- **Policy compliance.** See below.

## The non-technical part

Redaction reduces *what* is disclosed. It does not by itself make the disclosure
authorized. Many organizations — particularly in regulated sectors — have
explicit terms about third-party AI services and about material leaving managed
devices, and those terms usually turn on whether the tool is approved, not on
how well the payload was sanitized.

Worth a short conversation with whoever owns the AI-use policy before this runs
against real work. Two things that make that conversation easier:

1. `~/.xql_creator/audit.jsonl` — append-only, 0600, records timestamps,
   SHA-256 of each transmitted payload, and redaction counts by category.
   No plaintext. It answers "what left the laptop" precisely.
2. Anthropic offers zero-data-retention arrangements on the API for
   organizations that need them, and enterprise agreements are handled through
   sales. If your organization already has an approved path, using it beats a
   personal key.
   → https://docs.claude.com/en/api/overview · https://www.anthropic.com/contact-sales

The strongest version of this is an organizational account with a ZDR
arrangement plus this scrubber in front of it. The scrubber is defense in depth,
not a substitute for authorization.

---

## Files

| File | Purpose |
|---|---|
| [`vault.py`](vault.py) | Keyed pseudonym derivation, Keychain integration, token↔plaintext map |
| [`scrub.py`](scrub.py) | Layered detectors, fail-closed verification, residual advisory |
| [`ocr.py`](ocr.py) | Apple Vision / Tesseract, screenshot and clipboard capture |
| [`agent.py`](agent.py) | Pipeline, human gate, Claude API client, audit log |
| [`policy.example.yaml`](policy.example.yaml) | Denylist / allowlist template — copy, don't commit |
| [`test_scrub.py`](test_scrub.py) | Round-trip, fail-closed and normalization-evasion tests |
