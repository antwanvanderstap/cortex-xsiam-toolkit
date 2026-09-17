# Cortex XSIAM / XSOAR 8 Toolkit

Four things that make provisioning XSIAM correlation rules reviewable instead
of click-and-hope:

| Component                             | What it is                                                                                                                                                                                   |
| ------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| [`rule_creator/`](rule_creator/)     | An intake template that forces dedup key, field mapping, exclusion expiry and acceptance criteria to be written down*before* a rule is built. Plain markdown, no runtime, no dependencies. |
| [`src/xsoar_dev/`](src/xsoar_dev/)   | A thin client over the Cortex`public_api` plus `demisto-py`, so rule state is readable and assertable rather than screenshot-verified.                                                   |
| [`alert_analyzer/`](alert_analyzer/) | Offline profiling of an alert export:`.tsv` in, normalised table plus counts, groupings and time distribution out. Answers "what is actually in this queue?" before a rule gets written.   |
| [`xql_creator/`](xql_creator/)       | Local OCR → local redaction → Claude API → local rehydration, so you can ask an LLM about a console screenshot without the screenshot or its identifiers leaving the machine.             |
| [`asm/`](asm/)                       | The Attack Surface Management module read from the API: the rule configuration (and a snapshot diff of it), and the alerts those rules raised, joined back to the rule that fired.           |

The five are independent. The intake template is useful on its own with nothing
installed; see [docs/DESIGN_RATIONALE.md](docs/DESIGN_RATIONALE.md) for why it
carries most of the value.

**Credentials never live in the repo.** They sit in `~/.xsoar/credentials.yaml`,
outside the source tree, loaded at runtime by [`config.py`](src/xsoar_dev/config.py).

---

## A note on Python versions

`demisto-sdk` officially supports **Python ≤ 3.11**. If your system Python is
newer, create the virtualenv with an explicit 3.11 interpreter rather than
upgrading the SDK past what it supports:

```bash
make venv PYTHON=/opt/homebrew/bin/python3.11    # or any 3.11 you have
```

Everything except `demisto-sdk` runs fine on 3.11+. If you only want the REST
client or `xql_creator`, any Python ≥ 3.11 will do and you can drop
`demisto-sdk` from [requirements.txt](requirements.txt).

---

## Layout

```
.
├── config/credentials.example.yaml   # TEMPLATE only — copy to ~/.xsoar/
├── src/xsoar_dev/    # the client — 557 lines, four files, heavily commented
│   ├── config.py     # loads a profile from ~/.xsoar/credentials.yaml
│   ├── auth.py       # Cortex advanced/standard auth headers
│   ├── client.py     # CortexClient (public_api) + xsoar_client() (demisto-py)
│   ├── xql.py        # submit/poll, cost accounting, and the >1k-row stream
│   └── cli.py        # `whoami` / `test` connectivity commands
├── alert_analyzer/   # offline .tsv export profiler (see its own README)
├── xql_creator/      # redacting OCR→LLM pipeline (see its own README)
├── asm/              # Attack Surface Management: rule config + its alerts
├── searches/         # search-term files for find_references.py (examples only)
├── rule_creator/     # intake template + failure-mode guide
│   └── fixtures/     # example logs + expectations, per correlation rule
├── scripts/          # OPTIONAL tools (see its own README); nothing imports them
│   ├── bootstrap.sh / bootstrap.ps1   # one-time credential setup
│   ├── diagnose_proxy.py              # macOS proxy/PAC discovery
│   ├── compare_hosts.py               # diff how two hosts are reached
│   ├── trace_request.py               # print CONNECT + TLS + request + reply
│   ├── pull_lookups.py                # list/search/read lookups; edit with --commit
│   ├── find_references.py             # where a string appears across tenant content
│   ├── test_correlation.py            # correlation rules vs example logs
│   ├── clone_dataset.py               # PROD dataset -> DEV; diff a rule change over it
│   ├── build_capability_map.py        # docs/atlas.html from each tool's --help (make ui)
│   └── example_list_alerts.py         # copy-me sample
├── lab/              # a stand-in tenant for testing the connection path
│   ├── mock_xsiam.py                  # same endpoints, auth and error shapes
│   └── make_certs.sh                  # lab CA, so ca_bundle is testable
├── Packs/            # demisto-sdk content packs, where the SDK expects them
│   └── <Pack>/ModelingRules/          # raw dataset → XDM mappings (.xif)
├── tests/            # offline unit tests
└── docs/DESIGN_RATIONALE.md
```

---

## Quick start

### macOS / Linux

```bash
make hooks                          # enable the pre-commit guard (once per clone)
make bootstrap                      # creates ~/.xsoar/credentials.yaml (chmod 600)
$EDITOR ~/.xsoar/credentials.yaml   # paste base_url, api_key, api_key_id
make venv                           # virtualenv + dependencies
make test                           # live auth probe against your tenant
```

`make hooks` is first for a reason: git does not clone hooks, so until you run
it the guard in [.githooks/pre-commit](.githooks/pre-commit) is inert and
nothing stops a tenant export from being committed. See
[Handling tenant exports](#handling-tenant-exports).

### Windows (PowerShell)

```powershell
powershell -ExecutionPolicy Bypass -File scripts\bootstrap.ps1
notepad $HOME\.xsoar\credentials.yaml
py -3.11 -m venv .venv
.venv\Scripts\pip install -r requirements.txt -e .
.venv\Scripts\python -m xsoar_dev.cli test
```

Run `make help` for the full target list.

### TLS and proxies

There are no connection flags. Proxy and TLS settings live in the profile
alongside the credentials, so what a run will do is answered by reading one
file rather than by working out how flags, environment variables and macOS
system settings rank against each other:

```yaml
default:
  base_url: "https://api-YOURTENANT.xdr.us.paloaltonetworks.com"
  api_key: "..."
  api_key_id: "..."
  auth_type: "advanced"

  proxy: "http://zproxy.example.com:80"     # optional; needs a scheme
  ca_bundle: "/Users/you/certs/corp-ca.pem" # optional; trust this CA
  # insecure: true                          # optional; skip verification
```

```bash
make test                     # uses whatever the profile says
make whoami                   # shows the proxy and TLS state it will use
XSOAR_PROFILE=prod make test  # a different tenant
```

`insecure: true` sends your API key over a connection that cannot be
authenticated, so anything on the path can read or alter it. Use it against a
dev tenant you control and for first-contact debugging, never in CI or against
production. Verification is on by default, and `ca_bundle` wins if both are set.

Behind an intercepting proxy the certificate you are shown is the proxy's, not
the tenant's — that is what a TLS failure there means. Export the proxy's CA
from Keychain Access and set `ca_bundle`, rather than turning verification off.

### When you do not know what to put in `proxy:`

On a managed Mac the proxy is usually a **PAC file** — JavaScript the OS
evaluates per request. `requests` never sees it, so it connects direct, egress
drops the connection, and the failure looks exactly like an unreachable tenant.
Two things surprise people: **`.env` is not read** (nothing here loads it, so
`ALL_PROXY=…` in it is inert), and **PAC settings are not environment
variables** (nothing exports them for you).

[`scripts/diagnose_proxy.py`](scripts/diagnose_proxy.py) works out what macOS
would actually do and prints a value to paste into the profile:

```bash
make diagnose-proxy                  # what macOS is configured to do
make diagnose-proxy ARGS=--probe     # open a real connection through every candidate
```

It is **not part of the client** — nothing in `src/xsoar_dev/` imports it, and
you can review the client without reading a line of it. It needs no
credentials, only a target, and takes `--url` to diagnose any host.

A PAC file is code, so reading it is not the same as evaluating it. Without a
JS engine the candidates are extracted from the source and reported as
**`pac-guess`**, never as settled. `--probe` settles it empirically by
connecting through each one — including the proxy already in force, marked
`← in use`, since an exported `HTTPS_PROXY` outranks the PAC and would
otherwise be the one value you could not check. For true evaluation,
`pip install pypac` and the result is reported as `pac`.

It also checks the shape of the target URL. A Cortex tenant host is
`api-<tenant>.xdr.<region>.paloaltonetworks.com`; drop the `-<tenant>` segment
and the hostname does not exist, which a proxy reports as `502 Bad Gateway` on
CONNECT — a broken proxy, apparently, rather than a typo.

### Seeing the call itself

```bash
.venv/bin/python scripts/trace_request.py -p lab
```

Prints all three layers of an HTTPS call, because they fail differently and
only one of them appears in a packet capture you could read:

1. the **proxy `CONNECT`** — plaintext, its own request/response before any
   tunnel exists. `502` and `407` live here, and nothing in the HTTP request
   shows them
2. the **TLS handshake** — subject and issuer of what was actually presented,
   inspected without validating, since the moment you most need to see a
   certificate is the moment validation is failing
3. the **HTTP request** as `requests` finally assembled it, plus the reply

This is the answer to "can I tcpdump it?" — the traffic is TLS, so a capture is
ciphertext, and everything worth reading is plaintext in the process a moment
before encryption. Credentials are masked by default, since the output is meant
to be pasted into a ticket.

### Testing all of it without a tenant

[`lab/`](lab/) is a stand-in Cortex `public_api` — same endpoints, same auth
scheme, same error envelopes — that will produce any failure on demand:
401, 403, 500, a hang that outlasts the client timeout, TLS you have no CA for.
Runs in a Proxmox CT on the standard library alone. See
[lab/README.md](lab/README.md).

```bash
./lab/make_certs.sh 127.0.0.1        # once
make lab                             # serve it
XSOAR_PROFILE=lab make test          # from another shell
```

---

## Credentials

Get them from the tenant: **Settings → Configurations → API Keys**.

| Field          | Where it comes from                                                                          |
| -------------- | -------------------------------------------------------------------------------------------- |
| `base_url`   | "Copy URL" on the API Keys page (`https://api-<tenant>.xdr.<region>.paloaltonetworks.com`) |
| `api_key`    | the generated key                                                                            |
| `api_key_id` | the numeric ID beside the key                                                                |
| `auth_type`  | `advanced` (recommended) or `standard` — match how you created the key                  |

Multiple tenants → multiple named profiles in one file. Select with
`--profile <name>` or `XSOAR_PROFILE=<name>`.

**How secrets stay out of the repo:**

- [`.gitignore`](.gitignore) blocks `credentials.*`, `.env`, `*.key`, `*.pem`.
- The real file lives in `~/.xsoar/`, which is never read from the source tree.
- Bootstrap sets `chmod 600` (POSIX) / restrictive ACLs (Windows).
- Nothing in `src/` writes a credential to disk or logs one; `cli whoami` masks.
- `make hooks` adds a pre-commit guard that catches what `.gitignore` cannot —
  a deliberate `git add -f`, or a key pasted into a source file.

---

## Handling tenant exports

An export is not test data. A real `.csv` from the console carries live
hostnames, internal domains, usernames and asset names, and it is the single
most likely thing in this workflow to end up somewhere it should not be.

- `.gitignore` denies `*.csv`, `*.tsv`, `*.xlsx` and `*.json.gz` by default, so
  `git add -A` cannot sweep one in. The synthetic
  [`alert_analyzer/sample_alerts.tsv`](alert_analyzer/sample_alerts.tsv) is the
  one deliberate exception.
- [`.githooks/pre-commit`](.githooks/pre-commit) blocks a force-added export, a
  credential file, and secret-shaped strings in staged diffs. Enable it per
  clone with `make hooks`; bypass a false positive with `git commit --no-verify`.
- Keep exports outside the repo when you can — `make analyze FILE=~/exports/x.csv`
  works fine and removes the question entirely.

This repository is private. If that ever changes, audit the history first:

```bash
git log --all --pretty=format: --name-only --diff-filter=A | sort -u
```

---

## Everyday use

```bash
make whoami       # show the active profile (secrets masked)
make pytest       # offline unit tests
make check        # lint + format-check + tests (CI gate)
make validate     # demisto-sdk validate ./content
make analyze FILE=alerts.tsv    # profile an alert export offline
make correlation  # test correlation rules against example logs (offline)
```

### Profiling an alert export

Before writing a rule, find out what the queue actually contains. This needs no
tenant and no credentials — it reads the `.tsv` the console exported:

```bash
make analyze FILE=alerts.tsv
make analyze FILE=alerts.tsv ARGS="--group-by severity,alert_name --csv alerts.csv"
python -m alert_analyzer alert_analyzer/sample_alerts.tsv    # bundled synthetic example
```

It reports column types and fill rates, value counts per dimension, MITRE
tactic/technique tallies, volume over time, and a short summary of what stands
out — typically that a couple of alert names are carrying most of the volume.
Full flag list in [alert_analyzer/README.md](alert_analyzer/README.md).

### PDF reports

For something you can hand to someone who will not run a CLI:

```bash
make report FILE=alerts.csv PDF=profile.pdf
make report FILE=alerts.csv PDF=profile.pdf ARGS="--landscape --top 30"
python -m alert_analyzer alerts.csv --pdf profile.pdf --title "Q3 posture review"
```

Same facts as the text report, laid out with real geometry — drawn bars instead
of block characters, tables that paginate with repeating headers, severity
coloured by rank. Every page carries the source filename, a page number, and a
sensitivity footer, because a printed page of counts with no provenance is not
evidence of anything.

`reportlab` is pure Python (no cairo, no headless browser) and is imported only
when `--pdf` is passed — drop it from
[requirements.txt](requirements.txt) and every other output still works.

**The PDF is as sensitive as the export.** It lists the same hostnames and asset
names, in a format that is trivially emailable. `*.pdf` is git-ignored and
blocked by the pre-commit guard for that reason — see
[Handling tenant exports](#handling-tenant-exports).

Automation from Python:

```python
from xsoar_dev import CortexClient, xsoar_client

cortex = CortexClient.from_profile()  # public_api surface
cortex.post("/public_api/v1/incidents/get_incidents", {"filters": []})

xsoar = xsoar_client()  # demisto-py surface
xsoar.generic_request("/health", "GET")
```

---

## Scope — what this does not do

- **No correlation-rule CRUD.** [`client.py`](src/xsoar_dev/client.py) exposes
  generic `post()` / `get()` against `public_api`. Creating a rule through it is
  possible but is not implemented, wrapped, or tested.
- **No CI pipeline.** `make check` and `make validate` exist as targets; nothing
  runs them automatically.
- **Thin test coverage** — [`tests/test_config.py`](tests/test_config.py) covers
  config loading, [`xql_creator/test_scrub.py`](xql_creator/test_scrub.py)
  covers redaction, and
  [`alert_analyzer/test_analyzer.py`](alert_analyzer/test_analyzer.py) covers
  parsing and analysis. There are no tests for
  [`auth.py`](src/xsoar_dev/auth.py), which is the component most likely to
  break silently against a live tenant.
- **The analyzer measures, it does not advise.** It will tell you three alert
  names carry 71% of the volume; whether that is noise or the point is yours to
  decide.
- **The only worked example is a read path**
  ([`scripts/example_list_alerts.py`](scripts/example_list_alerts.py)).

This is process discipline plus a foundation for automation, not the automation
itself.

---

## License

MIT — see [LICENSE](LICENSE).
