# Scripts

Standalone tools. Nothing in `xsoar_dev` imports any of them, so each is
independently removable, and each is runnable on its own without the Makefile.

Every script here except `pull_lookups.py --add/--remove` is read-only. That one
exception is called out in every table below, because "which of these can change
production" is the first thing you want to know and the last thing you want to
infer from a `--help`.

## At a glance

| Command | What it does | Reaches |
|---|---|---|
| [`pull_lookups.py`](pull_lookups.py) | List, search, read and edit lookup datasets | Tenant — **read, and write with `--commit`** |
| [`run_xql.py`](run_xql.py) | Run an XQL query; check whether a dataset is modelled into XDM | Tenant (read, **spends quota**) |
| [`run_report.py`](run_report.py) | Run a YAML report of XQL panels; render tables and an HTML dashboard | Tenant (read, **spends quota**) |
| [`build_xsiam_dashboard.py`](build_xsiam_dashboard.py) | Turn the same report YAML into native XSIAM dashboard content | Offline (writes files) |
| [`new_modeling_rule.py`](new_modeling_rule.py) | Scaffold the files of a modeling rule under `Packs/` | Offline (writes files) |
| [`sample_call.py`](sample_call.py) | Call any endpoint with any payload and print the raw reply | Tenant — **whatever the endpoint does** |
| [`trace_request.py`](trace_request.py) | Show every layer of one API call: CONNECT, TLS, request, reply | Tenant (read) |
| [`example_list_alerts.py`](example_list_alerts.py) | Template showing the `request_data` shape and paging | Tenant (read) |
| [`diagnose_proxy.py`](diagnose_proxy.py) | Work out which proxy macOS would use, and prove it | Local settings; the network with `--probe` |
| [`compare_hosts.py`](compare_hosts.py) | Probe two hosts identically and diff what differs | Network (TLS handshake only) |
| [`bootstrap.sh`](bootstrap.sh) / [`bootstrap.ps1`](bootstrap.ps1) | Create `~/.xsoar/credentials.yaml` from the template, 0600 | Offline |
| [`../lab/mock_xsiam.py`](../lab/mock_xsiam.py) | A stand-in tenant you control, including its failure modes | Offline (serves locally) |

Run them as `.venv/bin/python scripts/<name>.py`, or via the `make` target where
one exists (`make help` lists them all).

---

## Before anything works

| Step | Command | Needed by |
|---|---|---|
| Virtualenv + dependencies | `make venv` | everything |
| Credentials file | `make bootstrap`, then edit `~/.xsoar/credentials.yaml` | everything that reaches the tenant |
| Pre-commit guard | `make hooks` | anyone committing (blocks exports/secrets) |

### `pip install -e .` does not work on a managed Mac

`make venv` runs it, and it reports success, but the import still fails with
`ModuleNotFoundError: No module named 'xsoar_dev'`.

An editable install works by dropping a `.pth` file into `site-packages`.
CPython ≥ 3.11 **skips `.pth` files carrying the macOS `UF_HIDDEN` flag**, by
design ([`site.addpackage`](https://github.com/python/cpython/blob/main/Lib/site.py)).
On this machine something re-applies that flag to files in `site-packages`
within seconds — `chflags nohidden` holds for about one command:

```console
$ stat -f "%N %Sf" .venv/lib/python3.11/site-packages/*.pth
…/__editable__.cortex_xsiam_toolkit-0.1.0.pth hidden
…/coloredlogs.pth hidden
…/distutils-precedence.pth hidden
```

So nothing here depends on the editable install. Every script in `scripts/`
inserts `src/` onto the path itself, and the Makefile exports
`PYTHONPATH=$(CURDIR)/src` for the `xsoar_dev.cli` targets. Both work whether or
not the install took.

If you *want* editable installs to work generally, that is an endpoint-management
exclusion for `site-packages`, not something this repo can fix.

Content packs live in `Packs/` at the repository root, which is where
demisto-sdk expects them: it resolves the content root from git and reads
`<root>/Packs` on import, before it looks at `-i`. Any other location needs a
shim, and the shim is the part that breaks on the next SDK release.

---

## `pull_lookups.py`

Lists the tenant's lookup datasets, reads their rows, and adds or removes a row.
Two discovery paths: the `xql/get_datasets` catalogue when the key may use it,
otherwise names inferred from what correlation rules reference — the inferred
list is labelled as inferred everywhere, because it is a floor, not an inventory.

```bash
python scripts/pull_lookups.py                          # what lookups exist
python scripts/pull_lookups.py --match monitored        # find one by name
python scripts/pull_lookups.py --lookup NAME --show     # read its rows
python scripts/pull_lookups.py --lookup NAME --add "Col=value"   # dry run
python scripts/pull_lookups.py --lookup NAME --add "Col=value" --commit
```

### Selecting

| Argument | Description |
|---|---|
| `--lookup NAME` | Just this one, by exact name. Required for `--add`/`--remove`. |
| `--match TEXT` | Only datasets whose **name** contains TEXT, case-insensitive. Searches every dataset, not just lookups, and labels each hit's type. |
| `--regex` | Treat `--match` as a regular expression rather than a substring. |
| `-p, --profile NAME` | Profile from `~/.xsoar/credentials.yaml` (default: the default profile). |
| `--timeout SECS` | Per-request timeout (default 90). |

### Reading

| Argument | Description |
|---|---|
| `--data` | Fetch each selected lookup's rows (prints counts). |
| `--show` | Print the rows as a table. Implies `--data`. |
| `--limit N` | Rows to print with `--show`; default 20, `0` for all. Always says how many it held back. |
| `--width N` | Cut printed values to N chars; default 48, `0` for whole values. |
| `--out [DIR]` | Write JSON. A bare `--out` means `~/xsiam/output`. Directory is 0700, files 0600; writing inside the repo is refused. |

### Changing — dry run by default

| Argument | Description |
|---|---|
| `--add COL=VALUE` | Add a row. Repeat once per column. Refused if the lookup has no such column; a no-op if the row is already there. |
| `--remove VALUE` | Remove the row whose key column equals VALUE, matched whole and case-insensitively. Refused if it matches two rows. |
| `--key COLUMN` | Which column `--remove` matches on. Only needed when the lookup has more than one column. |
| `--commit` | **Actually send it.** Without this, the request body is printed and nothing leaves the machine. |
| `--rows-field NAME` | Payload field carrying the rows (default `data`). Escape hatch if the tenant names it differently. |

A `--commit` backs the lookup up to `~/xsiam/output` *before* the write, then
re-reads the lookup afterwards to confirm the row is actually present or absent —
a 200 means the tenant accepted the request, not that the lookup changed.

Underscore columns (`_insert_time`, `_collector_name`) are the platform's and are
never sent back.

Endpoints used: `xql/get_datasets`, `xql/lookups/get_data`,
`xql/lookups/add_data`, `xql/lookups/remove_data`, `correlations/get`.

---

## `run_xql.py`

Runs an XQL query and reports its results **and what it cost**. XQL is the only
way to ask most questions of a tenant, including whether a dataset is normalised
into XDM and which of its fields actually carry values.

```bash
python scripts/run_xql.py -q "dataset = xdr_data | limit 5"
python scripts/run_xql.py --datamodel vendor_product_raw
python scripts/run_xql.py --quota
```

| Argument | Description |
|---|---|
| `-q, --query XQL` | The query to run. |
| `--file PATH` | Read the query from a file instead. |
| `--datamodel DATASET` | Run `datamodel dataset = …` and report which `xdm.*` fields are populated versus merely declared. |
| `--quota` | Report the tenant's XQL quota and stop. |
| `--minutes N` | Time window to scan; default **60**, `0` for the tenant's default. |
| `--limit N` | Rows to fetch (default 50). Says how many more matched. |
| `--wait SECS` | How long to poll before giving up (default 120). |
| `--width N` | Cut printed values to N chars; `0` for whole values. |
| `--json` | Print raw JSON instead of a table. |
| `--out [DIR]` | Write results; a bare `--out` means `~/xsiam/output`. |
| `-p, --profile`, `--timeout` | As elsewhere. |

A query costs quota measured against what it scans, so every run prints the
charge and what remains, and the window is bounded by default. An unbounded scan
is a reasonable thing to ask for and a bad thing to get by forgetting a flag.

Endpoints: `xql/start_xql_query`, `xql/get_query_results`, `xql/get_quota`.

---

## `run_report.py` and `build_xsiam_dashboard.py`

One report definition, two outputs. A report is a YAML file of XQL panels under
[`reports/`](../reports/); `run_report.py` executes it and renders an HTML
dashboard, `build_xsiam_dashboard.py` turns the same file into native XSIAM
dashboard content. The query is written once and cannot drift between them.

```bash
python scripts/run_report.py reports/entra_service_accounts.yaml --html
python scripts/run_report.py reports/entra_service_accounts.yaml --panel sp_activity
python scripts/build_xsiam_dashboard.py reports/entra_service_accounts.yaml --force
```

A panel is `id`, `title`, `query`, plus optional `note`, `minutes`, `limit`,
`epoch_ms` (columns to render as timestamps) and `view`. **Adding a report is a
new YAML file — no Python.**

| `run_report.py` | Description |
|---|---|
| `--panel ID` | Run one panel, for iterating without paying for the rest. |
| `--minutes N` / `--limit N` | Override every panel's window or row cap. |
| `--max-rows N` | Rows printed per panel (default 25). `--html` always keeps every row. |
| `--max-panels N` | Refuse a report bigger than this; every panel spends quota. |
| `--html` / `--out DIR` | Write a self-contained page; default `~/xsiam/output`. |

`minutes` has no default on purpose. The window is what a query costs, so a
panel that has not set one is an error rather than a surprise bill. Each run
prints the per-panel and total cost.

| `build_xsiam_dashboard.py` | Description |
|---|---|
| `--pack NAME` | Content pack to write into (default `KeyBank`). |
| `--name NAME` | Dashboard file name (default: derived from the report filename). |
| `--force` | Overwrite an existing dashboard. |
| `--creation-time MS` | Fixed by default so rebuilds are byte-identical and diffs stay readable. |

The **wrapper** it writes is built against demisto-sdk's own
`xsiamdashboard.yml` schema and passes `make validate`. The **inner** `data` map
of each widget is `allowempty: true` in that schema, so nothing validates it —
that payload is a reconstruction. To settle it, export a working dashboard from
the console and diff its `widgets_data`. If an uploaded dashboard renders empty,
suspect the payload rather than the queries; the queries are proven by
`run_report.py`.

Deploy with `demisto-sdk upload -i Packs/<Pack>` — there is no content API.

---

## `new_modeling_rule.py`

Scaffolds a **modeling rule** — the content that maps a raw dataset into the
Cortex Data Model. It is not one file but a set that must agree with each other,
which is what the generator is for; the mapping itself is left as TODOs.

```bash
python scripts/new_modeling_rule.py                       # placeholder pack
python scripts/new_modeling_rule.py --pack KeyBank --name CyberArkVault \
    --dataset cyberark_vault_raw
```

| Argument | Description |
|---|---|
| `--pack NAME` | Content pack to write into (default `Placeholder`). |
| `--name NAME` | Modeling rule name, CamelCase (default `PlaceholderRaw`). |
| `--dataset NAME` | Dataset it maps, lower snake case (default `placeholder_raw`). |
| `--root DIR` | Content root (default `content`). |
| `--force` | Overwrite files that already exist. Without it, an edited file is left alone so the generator stays re-runnable. |

It writes `<Rule>.xif` (the mapping), `<Rule>_schema.json` (the raw fields it
reads, typed), `<Rule>.yml` (metadata), and the `pack_metadata.json`,
`README.md`, `.pack-ignore` and `.secrets-ignore` that `demisto-sdk` requires —
a pack missing those is rejected with PA128, naming the pack rather than the
file.

**There is no API for this.** The routes for modeling rules, parsing rules,
content and packs all answer with the gateway's waitress 500; `public_api` is a
data plane. Content reaches a tenant through the console or `demisto-sdk upload`.

Then: `make validate` → `demisto-sdk upload -i Packs/<Pack>` →
`run_xql.py --datamodel <dataset>` to confirm the mapping took. Modeling applies
at ingest, so a new rule governs data arriving after it, not what is stored.

---

## `sample_call.py`

The one to start from. About fifty lines: load the profile, POST, print the
reply. No endpoint probing, no error classification, no dry run, no output
guarding — when you are finding out what a route does, that machinery is in the
way.

```bash
python scripts/sample_call.py quota                     # a name from ENDPOINTS
python scripts/sample_call.py /public_api/v1/xql/get_quota
python scripts/sample_call.py /public_api/v1/xql/lookups/get_data '{"dataset_name": "x"}'
python scripts/sample_call.py                           # lists the known names
```

Positional, no flags: `<name-or-path> [json-payload]`. Add routes to the
`ENDPOINTS` dict at the top to give them a shorthand. Every call is a POST and
`CortexClient` wraps the payload in `request_data` for you.

Errors are printed raw, on purpose. That is how the real payload shapes in this
repo were found:

```console
$ python scripts/sample_call.py /public_api/v1/xql/lookups/get_data '{"lookup_name": "x"}'
HTTP 500
{"reply": {… "err_extra": "Required param is missing - dataset_name"}}
```

Two things it does not do for you. **A POST can write** — `add_data` is one typo
from `get_data`, and there is no confirmation step here. And **the reply is
tenant data** in your scrollback; redirect it somewhere sensible if it matters,
and not into this repository.

When a call is worth relying on rather than exploring, promote it to a real
script. [`pull_lookups.py`](pull_lookups.py) and [`run_xql.py`](run_xql.py) are
what these grow into, and the guardrails they carry were each added because
something went wrong without them.

---

## `trace_request.py`

One API call with every layer shown — proxy CONNECT, TLS handshake, request
headers, response. The thing to reach for when a call fails and the error alone
doesn't say at which layer.

| Argument | Description |
|---|---|
| `-p, --profile NAME` | Profile to use. |
| `--show-secrets` | Unmask the `Authorization` header and any proxy password. Off by default so output is pasteable. |
| `--body-limit CHARS` | Truncate the response body at this many characters. |
| `--timeout SECS` | Request timeout. |

---

## `example_list_alerts.py`

A template to copy from: shows the `request_data` shape and paging against
`alerts/get_alerts`. Needs `pip install -e .` (see above).

| Argument | Description |
|---|---|
| `-p, --profile NAME` | Profile to use. |
| `-n, --limit N` | How many alerts to pull (default 10). |

---

## `diagnose_proxy.py`

Reports which proxy macOS would use for the tenant, resolving PAC files that are
invisible to `curl` and to the environment variables. Its output is what goes
into `proxy:` in the credentials file. `make diagnose-proxy ARGS=--probe`.

| Argument | Description |
|---|---|
| `--probe` | Open a real connection through every candidate — the proxy in use, the static system ones, and the PAC's — to find which actually work. Without it, nothing leaves the machine. |
| `--url URL` | Diagnose against this URL instead of the profile's `base_url`. |
| `-p, --profile NAME` | Profile to read `base_url` from. |
| `--timeout SECS` | Per-candidate probe timeout. |

---

## `compare_hosts.py`

Probes two hosts identically and shows what differs about reaching them — for
"this host works and that one doesn't". Needs no credentials; nothing is sent
beyond a TLS handshake. `make compare-hosts ARGS="a.example b.example"`.

| Argument | Description |
|---|---|
| `host_a host_b` | The two hosts to compare (positional, both required). |
| `--port PORT` | Port to probe (default 443). |
| `--proxy URL` | Force both through this proxy instead of asking the system. |
| `--timeout SECS` | Per-probe timeout. |

---

## `bootstrap.sh` / `bootstrap.ps1`

One-time setup: creates `~/.xsoar/credentials.yaml` from
`config/credentials.example.yaml` if absent, and locks it to 0600 (current user
only, on Windows). Takes no arguments. `make bootstrap`, or on Windows:

```powershell
powershell -ExecutionPolicy Bypass -File scripts\bootstrap.ps1
```

---

## `../lab/mock_xsiam.py`

A local stand-in tenant serving the same endpoints, the same advanced-auth
scheme and the same response shapes as the real thing — including failures on
demand. Lets you rehearse the error paths without a network you don't control.
`make lab`.

| Argument | Description |
|---|---|
| `--host ADDR` | Bind address (default `0.0.0.0`). |
| `--port PORT` | Port (default 8443). |
| `--mode MODE` | Failure mode to start in: `ok`, `401`, `403`, `404`, `500`, `slow`, `hang`. |
| `--auth-type {advanced,standard}` | Which auth scheme the tenant expects. Mismatches produce the real 401 with an explanation. |
| `--api-key`, `--api-key-id` | The credential it accepts. |
| `--cert PEM` | PEM certificate; enables TLS. Generate with `lab/make_certs.sh`. |
| `--key PEM` | PEM private key (defaults to `--cert`). |

---

## Where tenant data is allowed to land

Lookup contents are asset inventories, user lists and exception tables.

- Nothing is written unless you ask: `--out` to write, `--show` to print.
- A bare `--out` writes to `~/xsiam/output` — one known place outside every
  working tree. Created 0700, files 0600.
- Writing inside this repository is refused outright. The pre-commit guard would
  block the commit, but the file would already have been sitting in a working
  tree that may be synced or backed up.
- `--show` puts the same data in your terminal scrollback. That is still tenant
  data.
