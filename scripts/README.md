# Scripts

Standalone tools. Nothing in `xsoar_dev` imports any of them, so each is
independently removable, and each is runnable on its own without the Makefile.

Every script here is read-only except six: `pull_lookups.py --add/--remove`,
which edits lookup rows, `edit_list.py --add/--remove`, which edits XSOAR list
entries, `test_correlation.py --live`, which writes example events into test
datasets, `clone_dataset.py replay --commit`, which writes captured
production events into a second tenant, `update_correlation.py --commit`,
which rewrites a correlation rule, and `sync_correlation.py --commit`, which
copies correlation rules into DEV. Every exception is called out in
every table below, because "which of these can change production" is the first
thing you want to know and the last thing you want to infer from a `--help`.

## At a glance

| Command | What it does | Reaches |
|---|---|---|
| [`pull_lookups.py`](pull_lookups.py) | List, search, read and edit lookup datasets | Tenant — **read, and write with `--commit`** |
| [`edit_list.py`](edit_list.py) | List, read and edit XSOAR lists — where an exemption usually lives | Tenant — **read, and write with `--commit`** |
| [`update_correlation.py`](update_correlation.py) | Read a deployed correlation rule and change its XQL or add alert-field mappings, by round-trip; apply a reviewed CSV, each rule found by name | Tenant — **read, and write with `--commit`** |
| [`sync_correlation.py`](sync_correlation.py) | Copy the enabled rules a reviewed CSV changes from PROD into DEV, by name, so the changes are made there first; `--all` copies the whole rule set so the review itself can run against DEV | Two tenants: read one, **write the other with `--commit`** |
| [`sync_content.py`](sync_content.py) | Copy playbooks and automations from PROD into DEV by id, so DEV runs what PROD runs; compares what runs, refuses to replace a copy DEV changed since, backs up and verifies each import | Two tenants: read one, **write the other with `--commit`** |
| [`audit_correlation_mappings.py`](audit_correlation_mappings.py) | Find alert-field mappings correlation rules are missing; propose them from the tenant's own convention, never a query change; export a CSV for review and check it on the way back | Tenant (read, no quota); offline with `--from-file`; `--csv` writes outside the repo |
| [`create_alert_fields.py`](create_alert_fields.py) | Create the alert fields the convention's `mandatory:` list names and the tenant lacks; only ever new fields, verified by re-reading the catalog. `--rename OLD=NEW` changes the name the console shows for a field, and nothing else about it | Tenant (**writes** with `--commit`; dry run by default); a record of what was sent goes outside the repo |
| [`document_playbooks.py`](document_playbooks.py) | Document every playbook that ran on a tenant in a window, one Markdown page each plus an index, for Confluence: what alerts start it, inputs, the task flow, sub-playbooks, automations, commands, lists and fields it touches, manual steps, recent error points; reads the console's YAML export, which the key's role allows where the JSON routes do not | Tenant (read, **a little quota**); `--out`/`--save-dir` write outside the repo; offline with `--from-dir` |
| [`publish_playbook_docs.py`](publish_playbook_docs.py) | Check the tenant's custom playbooks against the Confluence pages under one parent page and publish what is missing: each playbook is matched to a page by title and is *missing*, *current* or *stale* (the page records the playbook version it was written from); `--apply` creates the missing pages from `document_playbooks.py`'s rendering, `--update` rewrites stale pages this script made, and a hand-made page is left alone without `--force` | Tenant (read, as `document_playbooks.py`); Confluence through the XSIAM DEV integration, **every call leaves a war room entry on DEV issue 9701**; **`--apply` writes Confluence pages**, each read back; `--preview`/`--save-dir` write outside the repo |
| [`audit_playbook_failures.py`](audit_playbook_failures.py) | Why playbooks fail on XSIAM: runs by final status, task errors grouped by playbook, task and message, and the alerts behind them, with where the same task completed instead; text, CSV or PDF | Tenant (read, **spends a little quota**); outputs write outside the repo; offline with `--from-dir` |
| [`audit_context_size.py`](audit_context_size.py) | How big the context each playbook builds is, and what it is made of: the size distribution, the largest issues, playbooks by median size with their heaviest keys, and the nested path where an outlier's bulk sits | Tenant (read, **a little quota**, and **one request per issue**); `--csv`/`--save-dir` write outside the repo; offline with `--from-dir` |
| [`playbook_load_dashboard.py`](playbook_load_dashboard.py) | The `KB CDA - Playbook Context and Long Tasks` dashboard: over-size task outputs, the tasks and issues that keep the most data, endpoint scan timeouts, the slowest tasks and playbooks, over seven days, as twelve XQL widgets | Tenant (**`--commit` writes a dashboard**, DEV unless `--profile default`; `--check` spends **a little quota**); dashboards are backed up to `~/xsiam/output` first |
| [`trace_case.py`](trace_case.py) | Why a XSIAM case never became a XSOAR incident: the playbooks on its issues, the star, each XDR fetch instance's window, the pre-process rules that drop it, and a verdict; one case or `--sweep` | Tenants (read XSIAM with **a little quota**, and XSOAR); `--csv` writes outside the repo |
| [`trap_gap.py`](trap_gap.py) | Proofpoint TRAP incidents that reached XSIAM and never XSOAR: both `Proofpoint Threat Response` fetch instances' settings, XSOAR's quiet stretches, and the TRAP ids XSIAM has an issue for and XSOAR no Key-Trap incident | Tenants (read XSIAM with **a little quota**, and XSOAR); `--csv` writes outside the repo |
| [`audit_field_consumers.py`](audit_field_consumers.py) | Which alert fields tenant-made playbooks and automations read or set, on one tenant or several, against what enabled correlation rules fill — aliases and native columns folded into one value; flags rules mapping two aliases of one field to different columns | Tenants (read, no quota; one request per automation); `--csv`/`--save-dir` write outside the repo; offline with `--from-dir` |
| [`audit_field_demand.py`](audit_field_demand.py) | Which alert fields the playbooks that ran on each rule's issues read, over a window, and whether the rule maps them; the mandatory list is the floor, this is the demand. A review CSV in the mapping audit's shape | Tenant (read, **a little quota**) |
| [`workflow_app.py`](workflow_app.py) | Serve a local page that walks a Jira ticket through *tune a rule*: ticket, deployed rule, alert volume and ADS page are read into a case folder, an evidence pack is written, one of the proposals is chosen, dry run and committed on DEV, and the ADS page and the ticket are updated | Tenants (read; **alert volume spends a little quota**); **writes a DEV rule** through `update_correlation.py`, **a Confluence page and a Jira comment** through the XSIAM DEV integrations (every call leaves a war room entry on DEV issue 9701), each only after its target is typed back; never writes PROD; cases outside the repo |
| [`copy_issue.py`](copy_issue.py) | Recreate an issue from one tenant on another through the create-issue route; custom fields translated to the target's names, everything left behind named, the copy verified | Two tenants: read one, **write the other with `--commit`** (dry run by default) |
| [`field_rosetta.py`](field_rosetta.py) | Every name an alert field goes by, in one row: machine name, the name the console shows, the name key, the key a correlation rule writes, its aliases and the convention's spelling; `--field` for one, `--csv` for all, a column per extra tenant | Tenant (read, no quota); the CSV holds field names only |
| [`run_xql.py`](run_xql.py) | Run an XQL query; check whether a dataset is modelled into XDM | Tenant (read, **spends quota**) |
| [`find_references.py`](find_references.py) | Find a string across tenant *content*: rules, playbooks, lists, lookups | Tenant (read, no quota) |
| [`run_report.py`](run_report.py) | Run a YAML report of XQL panels; render tables and an HTML dashboard | Tenant (read, **spends quota**) |
| [`build_xsiam_dashboard.py`](build_xsiam_dashboard.py) | Turn the same report YAML into native XSIAM dashboard content | Offline (writes files) |
| [`new_modeling_rule.py`](new_modeling_rule.py) | Scaffold the files of a modeling rule under `Packs/` | Offline (writes files) |
| [`test_correlation.py`](test_correlation.py) | Test a correlation rule's query against example logs | Offline; tenant with `--live` (**writes events**) |
| [`regression_report.py`](regression_report.py) | Regression-test one deployed or draft correlation rule on the tenant's own data and write a Markdown report with a PASS / REVIEW / FAIL verdict, for the requester and for triage | Tenant (read, **spends quota**); the report is written outside the repo |
| [`go_live_check.py`](go_live_check.py) | Before correlation rules leave test: who responds, the incident type, the playbook that starts on the rule's alerts and the expected events over 90 days, one Markdown report for all the rules named, each with its open items and a READY / NOT READY verdict | Tenant (read, **spends quota** unless `--no-retro`), and XSOAR for the incidents made from the rule's cases; the report is written outside the repo |
| [`clone_dataset.py`](clone_dataset.py) | Capture a dataset from PROD, replay it into DEV, diff a rule change over it | Two tenants: read one, **write the other with `--commit`** |
| [`build_capability_map.py`](build_capability_map.py) | Build the capability map (`~/xsiam/output/atlas.html`), from `docs/atlas.yaml` and every tool's `--help` | Offline (runs each tool's `--help`; writes one file) |
| [`sample_call.py`](sample_call.py) | Call any endpoint with any payload and print the raw reply | Tenant — **whatever the endpoint does** |
| [`trace_request.py`](trace_request.py) | Show every layer of one API call: CONNECT, TLS, request, reply | Tenant (read) |
| [`example_list_alerts.py`](example_list_alerts.py) | Template showing the `request_data` shape and paging | Tenant (read) |
| [`diagnose_proxy.py`](diagnose_proxy.py) | Work out which proxy macOS would use, and prove it | Local settings; the network with `--probe` |
| [`compare_hosts.py`](compare_hosts.py) | Probe two hosts identically and diff what differs | Network (TLS handshake only) |
| [`bootstrap.sh`](bootstrap.sh) / [`bootstrap.ps1`](bootstrap.ps1) | Create `~/.xsoar/credentials.yaml` from the template, 0600 | Offline |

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

## `clone_dataset.py`

Test a rule change against the events it will actually see. Hand-written
fixtures ([`test_correlation.py`](test_correlation.py)) prove a query is well
formed; they cannot tell you that a tightened filter drops four thousand real
events a day, or that a new exclusion swallows the one alert the rule exists to
raise. That needs production events and a tenant you are allowed to break.

Three steps, three commands, because each reaches a **different tenant** and a
single command taking both profiles is how production data gets pushed back into
production.

```bash
# 1. capture — reads PROD, spends quota, writes a file outside the repo (0600)
python scripts/clone_dataset.py capture --dataset gcp_audit_raw \
    --profile prod --minutes 60 --limit 500 --redact user

# 2. replay — dry run, then the real thing
python scripts/clone_dataset.py replay ~/xsiam/captures/gcp_audit_raw-<id>.ndjson -p dev
python scripts/clone_dataset.py replay ~/xsiam/captures/gcp_audit_raw-<id>.ndjson -p dev --commit

# 3. change the rule in DEV, then ask what the change did
python scripts/clone_dataset.py compare ~/xsiam/captures/gcp_audit_raw-<id>.ndjson \
    -p dev --before current.xql --after changed.xql
```

`compare` prints kept / gained / lost counts and the ids of the individual
events whose classification changed:

```
  before: 214 row(s)
  after:  198 row(s)   (-16)

  kept    198 event(s) matched by both
  gained  0 event(s) the change starts matching
  lost    16 event(s) the change stops matching
    lost    20250101T120000-000042
    lost    20250101T120000-000117
```

`--fail-on-change` exits non-zero when anything moved, which is the form to run
in CI on a rule pull request.

### The capture file

A capture is two files: `<name>.ndjson` (the events) and
`<name>.manifest.json` (where they came from, what was asked for, what was
redacted, and where they were replayed to). Every step reads the manifest, so
"which tenant produced these events" is a fact on disk rather than something you
remember about a filename — and it is what lets `replay` refuse to push a
capture back into its own tenant.

Both are written to `~/xsiam/captures` at 0600, and the output directory
refuses anywhere inside the working tree. A capture is a tenant export; the
[pre-commit guard](../.githooks/pre-commit) is the backstop, not the plan.

### Three things that will bite you

| | What happens | What to do |
|---|---|---|
| **`_time` is assigned at ingest** | A capture spanning six hours replays as one instantaneous burst. Any rule keyed on "N events in M minutes" answers differently in DEV for reasons unrelated to your change. | The original value is preserved on every event as `clone_source_time`. To make the tenant honour it, bind a parsing rule to the replay vendor/product ([`new_modeling_rule.py`](new_modeling_rule.py)). `replay` and `compare` warn when a query looks time-window dependent. |
| **Over ~1,000 rows the tenant streams, and the stream stringifies every scalar** | `443` is captured as `"443"`, replayed as `"443"`, and a rule filtering `port = 443` matches nothing — which looks exactly like a rule bug. | Nothing coerces types back (that is how an account id of `"0012"` becomes `12`). The capture records that it was streamed and every later step says so. Capture under 1,000 rows when types matter. |
| **`target: datamodel` rules have nothing to read** | Events replayed under a new vendor/product arrive unmodelled, so there are no `xdm.` fields. | Scaffold and upload a modelling rule for the replay vendor/product, or compare `target: raw` queries. |

### Redaction

`--redact FIELD` replaces a value with a stable pseudonym — same input, same
output, within one capture — so `count() by user` still counts the right number
of distinct users and a dedup key still dedups. The salt is generated per run
and never written down, so nothing on disk turns a pseudonym back into a name.

It does **not** preserve literal matches: a rule filtering on a named service
account will not fire against a capture that redacted it. `--drop FIELD`
removes a field outright. Both take dotted paths, both are repeatable, and both
report how many events they actually touched — a redaction that matched nothing
is almost always a mistyped field name.

### What it refuses to do

* Replay into the tenant the capture came from (`--allow-same-tenant` overrides).
* Send anything without `--commit`.
* Capture a query containing `comp`, `join` or `transaction` — those return
  groups, not events, and there would be nothing to re-ingest.
* Write a capture anywhere inside the repository.
* Compare against a dataset that holds no events, which would otherwise report
  "your change made no difference" for a replay that had not landed yet. It
  polls for up to `--settle` seconds first.

### Credentials

`capture` and `compare` use the `public_api` key. `replay --commit` needs an
**ingestion token**, which is a different credential — mint it at
Settings → Data Sources → Add Data Source → Custom Integrations → HTTP
Collector, and put it in `~/.xsoar/credentials.yaml` as `ingest_token` under the
DEV profile (or pass `$XSIAM_INGEST_TOKEN`). Same token `test_correlation.py
--live` uses.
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

## `edit_list.py`

Lists the tenant's **XSOAR lists**, reads their entries, and adds or removes one.
The counterpart to `pull_lookups.py` for the other side of the platform: a
correlation rule reads a lookup, a playbook reads a list, and a tuning request
does not say which. Run `find_references.py` first to find out.

The case it exists for: a playbook auto-closes incidents, a named asset is
exempt from that so its tickets stay open, and the request is to remove the
exemption. The exemption is an entry in the list the playbook reads.

```bash
python scripts/edit_list.py                              # what lists exist
python scripts/edit_list.py --match autoclose            # find one by name
python scripts/edit_list.py --list NAME --show           # read its entries
python scripts/edit_list.py --list NAME --remove printscout            # dry run
python scripts/edit_list.py --list NAME --remove printscout --commit
```

### Selecting and reading

| Argument | Description |
|---|---|
| `--list NAME` | The list, by exact name **or** id, matched case-insensitively. Required for `--add`/`--remove`. A near-miss prints the names that contain it rather than reporting absence. |
| `--match TEXT` | Only show lists whose name contains TEXT, case-insensitive. |
| `--show` | Print the list's entries. |
| `--limit N` | Entries to print with `--show`; default 40, `0` for all. |
| `--out DIR` | Write the list as JSON. Directory is 0700, files 0600; writing inside the repo is refused. |
| `-p, --profile NAME` | Profile from `~/.xsoar/credentials.yaml`. |

### Changing — dry run by default

| Argument | Description |
|---|---|
| `--add ENTRY` | Add one entry at the end. A no-op if it is already there. |
| `--remove ENTRY` | Remove the entry equal to ENTRY, matched whole and case-insensitively. Refused if it matches none, or more than one. |
| `--contains` | Match `--remove` as a substring rather than a whole entry. |
| `--force` | Allow removing several entries at once, or emptying the list. |
| `--commit` | **Actually send it.** Without this, the change is shown as a diff and nothing leaves the machine. |
| `--restore FILE` | Write a backup file back over the list it came from. Also a dry run without `--commit`. |

### Why the guards are heavier than the lookup ones

An XSOAR list has no per-row endpoint. There is no `add_entry` or
`remove_entry`: `/lists/save` takes the entire `data` field and replaces what is
there. A whole-object write is a whole-object mistake if the read that preceded
it was wrong, so this never composes a list from scratch — it reads the list,
changes the one line it was asked to change, and sends back what it read with
that single edit applied. Every other line, the list's `type`, its `version` and
any field the script does not understand are passed through untouched.

- **Never a blank list.** A change that would empty the list, or drop more than
  one entry, is refused without `--force`. A playbook reading an empty exemption
  list exempts nothing — which looks exactly like the tuning working.
- **The format is detected, not chosen.** A `plain_text` list is newline-separated
  lines; a `JSON` list is an array or an object, where removing an entry means
  dropping an element or a key. A list whose declared type and actual content
  disagree is refused rather than reconciled — writing a line-edit into a JSON
  list leaves it unparseable to whatever reads it, and the API's reply would not
  tell you.
- **Backup, then verify.** A `--commit` writes the list as it stands to
  `~/xsiam/output` first and prints the `--restore` command that undoes it, then
  re-reads the list afterwards to confirm the entry is actually present or
  absent.

Removing an exemption means tickets for that asset start closing automatically.
Nothing here shows how many that will be — that is a question about events, not
content. Ask `run_xql.py` before you commit.

Endpoints used: `/lists` (GET), `/lists/save` (POST), both through demisto-py
against `<tenant>/xsoar`, with `/public/v1` tried as a fallback spelling. Needs
`demisto-py`; the `public_api` surface does not serve lists.

---

## `update_correlation.py`

Changes the XQL of a correlation rule that is already deployed. The rule is
read whole, one key is changed, and the rule goes back whole.

```bash
make correlation-edit ARGS="--rule 227 --show"          # what it is today
make correlation-edit ARGS="--rule 227 --print-query"   # just the XQL

# add a tuning filter — dry run: prints a diff and the exact payload
make correlation-edit ARGS='--rule 227 \
  --add-filter "| filter sourceAccount != \"OWENLAU\"" \
  --comment "RITM0900001 - cached-credential retry loop" \
  --expires 2026-11-30'

make correlation-edit ARGS="--probe"                    # is there a write route?
```

### Selecting and reading

| Flag | Meaning |
|---|---|
| `--rule ID` | The rule, by `rule_id`. Required unless `--probe`, `--csv` or `--restore` is given. Takes a list for a change given as flags, pasted as the *also fits* line prints it, commas or not: `--rule 565, 571, 602 --add-mapping f=col` shows, backs up, verifies and records each rule in turn, the way `--csv` does. `--show`, `--print-query` and `--csv` take one. |
| `--show` | Print every field, then the query, and stop. |
| `--print-query` | Print only the XQL, for pasting into Query Builder. |
| `-p, --profile NAME` | Profile from `~/.xsoar/credentials.yaml`. The tenant URL is printed on every run. |
| `--timeout SECS` | Per-request timeout (default 90). |

### Changing — dry run by default

| Flag | Meaning |
|---|---|
| `--add-filter XQL` | Insert a filter stage above the aggregation. Needs `--expires` or `--no-expiry`. |
| `--comment TEXT` | Comment line placed above the filter. Put the RITM here — it is the convention the rule already follows. |
| `--expires YYYY-MM-DD` | Review date, folded into the comment. Refused if not in the future. |
| `--no-expiry` | Add a permanent exclusion, labelled `PERMANENT` in the query so it reads as a decision. |
| `--anchor REGEX` | Insert above the first line matching REGEX instead of above the aggregation. |
| `--set-query-file PATH` | Replace the whole query with a file you edited by hand. |
| `--restore FILE` | Write the backup a commit wrote to `~/xsiam/output` back over its rule, whole. Shows the diff against the rule as it is now; a dry run without `--commit`; refused onto a profile other than the one the file names. |
| `--add-mapping FIELD=COLUMN` | Map a query column onto an alert field the rule does not map yet. Repeatable. |
| `--set-mapping FIELD=COLUMN` | Map a column onto a field named as the console names it, replacing what is there. |
| `--rekey-mapping OLD=NEW` | Move a mapping to the key the console writes, keeping its column. |
| `--csv PATH` | Apply what a reviewer approved in the audit's CSV. Each rule is found by the `rule_name` the CSV carries, so a CSV written against PROD applies in DEV, where the ids differ; an id that lands on a rule of another name is refused. |
| `--allow-xql` | Apply the XQL a CSV row carries under `suggested_xql`. Off by default: a mapping change leaves the query alone, and the audit never writes that column. |
| `--ledger PATH` / `--no-ledger` | Where a verified commit records each mapping it made (default [`config/mapping_ledger.json`](../config/mapping_ledger.json)). After the write, the other rules on the tenant whose query ends with the same column and do not map the field are listed: the same decision, waiting to be made there. |
| `--enable` / `--disable` | Flip `is_enabled`. |
| `--commit` | **Actually send it.** |
| `--endpoint PATH` | The write route (default `/public_api/v1/correlations/insert`, confirmed on PROD on 2026-09-21 and on DEV on 2026-09-24). On a tenant this toolkit has not written to, run `--probe` first and pass what it finds. |
| `--rules-field NAME` | Payload field carrying the rules (default `rules`). Escape hatch if the tenant names it differently. |
| `--drop-field KEY` | Strip a key before sending. Repeatable, for read-only fields a write route rejects. |
| `--probe` | Classify write-endpoint candidates without writing; for a tenant this has not written to. |

### Why a round-trip, and why the write endpoint is not assumed

The documented route is *Insert or update Correlation Rules* — one endpoint
deciding by `rule_id` which it is doing. On a route shaped like that, a body
carrying only the field you meant to change is the only field you keep. Rule 227
carries thirteen alert-field mappings, MITRE definitions, suppression config, a
schedule and a timezone; a rule that loses its mappings still fires, it just
stops carrying entities, and the API returns 200 either way. So the whole object
is read and the whole object is written, and the tests assert what *survives* an
edit rather than what changes.

**Nothing in this repository has ever written a correlation rule.** The
candidate paths are inferred from the naming of `correlations/get`, not read
from documentation — the published API pages are JavaScript-rendered and
currently redirect to the portal root. `--probe` settles it against a tenant,
using the distinction `pull_lookups.py` documents: a `403` means the route is
real and the key may not use it, while a `500` mentioning *waitress* is the
gateway saying no such route exists. Probing sends a body that cannot validate,
so a real route answers with a schema complaint rather than writing. Until a
probe has confirmed one, `--commit` refuses to fall back on a guess.

- **The tenant is named on every run.** This script exists because a change is
  destined for dev, and dev-versus-prod is one `--profile` away. A commit
  against a profile that does not look like a test tenant asks for the rule id
  to be typed back before anything is sent.
- **Placement is derived, not appended.** A tuning filter has to land after the
  fields it reads are defined and before the aggregation that consumes them.
  One line too low is valid XQL that silently matches nothing — it reads as a
  successful tuning change until the noise comes back. A query with no
  aggregation stage is refused rather than appended to.
- **Exclusions carry an expiry.** `--add-filter` will not run without a review
  date, or `--no-expiry` saying out loud that this one is permanent. There is
  no expiry field on a correlation rule, so the date goes in the comment or
  nowhere; see [rule_creator/README.md](../rule_creator/README.md) section 6.
- **Backup, then verify.** A `--commit` writes the rule as it stands to
  `~/xsiam/output` first, then re-reads it afterwards and compares the query
  against what was sent. A 200 means the tenant accepted the request, not that
  the rule changed.
- **The key is the one the console writes.** A field named by machine name
  or by the name the console shows (`hostname`, `Host Name`) is written under
  the key the console writes (`agent_hostname`), so the rule editor shows the
  label. A key the tenant has no field for shows as the bare machine name;
  that is refused, and on DEV `sync_correlation.py --create-fields` is the fix.
- **DEV first.** A reviewed CSV is applied on `xsiam_dev` before PROD:
  [`sync_correlation.py`](sync_correlation.py) copies the enabled rules it
  changes there, `--profile xsiam_dev --csv` changes them, and the same CSV on
  the PROD profile is the promotion. The confirmation prompt on a
  production-looking profile says so.

It does not validate XQL. A filter naming a field the query has not defined is
accepted here and fails, or quietly matches nothing, on the tenant. Baseline the
edited query in Query Builder first — `--print-query` gives you it to paste.

Endpoints used: `/public_api/v1/correlations/get` (read, confirmed), and a write
route that `--probe` identifies.

---

## The mapping ledger

[`config/mapping_ledger.json`](../config/mapping_ledger.json) is where every
alert-field mapping committed through `update_correlation.py` is kept, as
`column -> field`, with the rules and profiles it was made on and the date.
A mapping is a decision, and one made for rule 1766 holds for every rule
whose query ends with the same column; the tenant does not connect them, so
the ledger does:

- **On commit**, `update_correlation.py` records the mapping and lists the
  other rules on the tenant that end with the column and lack the field.
- **On the next audit**, `audit_correlation_mappings.py` reads the ledger as
  decided columns, after the convention file's `columns:`, and proposes the
  mapping to every rule it fits, with the ledger as the reason. The summary
  ends with a cross-check: per entry, how many rules it still fits.
- **A contradiction is reported**: one column mapped to two fields decides
  nothing until the convention settles it.

The file holds field and column names, rule ids and profile names, never a
rule's name; it is committed with the convention it extends.

---

## `sync_correlation.py`

Copies correlation rules from PROD into DEV, so that a reviewed mapping change
is made and seen there before it reaches PROD. DEV holds almost none of PROD's
rules, which is why the step exists.

```bash
# which enabled rules the CSV changes, and which of them DEV already has
python scripts/sync_correlation.py --csv ~/xsiam/output/mappings.csv

# copy them; then change them in DEV
python scripts/sync_correlation.py --csv ~/xsiam/output/mappings.csv --commit
python scripts/update_correlation.py --profile xsiam_dev --csv ~/xsiam/output/mappings.csv

# named rules, profiles spelled out
python scripts/sync_correlation.py --rule 1766 --rule 227 --from default --to xsiam_dev

# every enabled rule PROD has, so the review itself can be run against DEV
python scripts/sync_correlation.py --all --create-fields
python scripts/sync_correlation.py --all --create-fields --commit
make review-page ARGS="--profile xsiam_dev"
```

| Flag | Meaning |
|---|---|
| `--csv PATH` | The reviewed CSV: every rule it approves a change for. |
| `--rule ID` | A rule on the source, by `rule_id`. Repeatable; may be combined with `--csv`. |
| `--all` | Every rule on the source, so DEV holds PROD's rule set and the review can be run and applied there without PROD in the loop. Enabled rules unless `--include-disabled`; rules DEV has that PROD does not are left alone. Not combined with `--csv` or `--rule`. |
| `--from NAME` / `--to NAME` | Source and target profiles (default: the default profile, and `xsiam_dev`). |
| `--include-disabled` | Copy rules that are disabled on the source too. By default only enabled rules go: a disabled rule is not running anywhere. |
| `--disabled` | Write every copy with `is_enabled` false. |
| `--drop-field KEY` | Strip a key before sending. Repeatable. |
| `--create-fields` | Create on the target, from the source's own definitions, the alert fields the copied rules map and the target lacks. Tenant-made fields only; a field a content pack ships is the pack's to install. Without it the dry run still lists them. |
| `--endpoint PATH` | The write route (default `/public_api/v1/correlations/insert`, the route that rewrote rule 1766 on PROD on 2026-09-21). |
| `--commit` | **Actually send it.** |

- **A rule is the same rule by its name.** Ids are assigned per tenant. A rule
  the target lacks is inserted without a `rule_id`, so the target assigns one;
  one already there under the same name is backed up to `~/xsiam/output` and
  updated in place under the target's id. `update_correlation.py --csv` then
  finds each rule by the name the CSV carries.
- **A name held more than once is told apart by content.** PROD has 38 enabled
  names on two rules each (`RQ-SM-003954-11 - IP-KVM Device Detected` is 1379
  over processes and 1592 over files), and `--all` copies both. Where either
  tenant holds a name more than once, the target's copy that holds what a
  source rule holds — query, mappings, name, description, `is_enabled` — is
  that rule's and is updated in place; with no copy left the rule is inserted.
  A copy no rule of the name holds is not picked for any of them: those rules
  are skipped and named, and the rest are copied. Delete that copy on the
  target, or bring it back into line, then `--rule` them. Each write is
  verified by id, never by name.
- **The target has to look like a test tenant**, and cannot be the source.
  Nothing here copies into PROD; promoting a change is `update_correlation.py
  --csv` on the PROD profile, which shows the diff and asks for the count.
- **Verified after.** Each written rule is found again by name on the target
  and compared with what was sent; the first that fails or does not verify
  stops the run and the output says which were copied.
- **A key the target has no field for shows as the bare machine name** in its
  rule editor: `sourceaccount` where PROD shows Source Account. The dry run
  lists every such field with the rules that map it; `--create-fields`
  creates them first, and the rules land on a tenant that can show them.
- **What is copied is the rule as PROD holds it**, `is_enabled` included. DEV
  may lack the dataset a rule reads; the rule is copied all the same, and the
  events come from `clone_dataset.py`.

Endpoints used: `/public_api/v1/correlations/get` on both tenants, and the
write route above on the target.

---

## `sync_content.py`

Copies playbooks and automations from PROD into DEV **by id**, so that DEV
runs what PROD runs. DEV and PROD were seeded from the same content — the
playbooks that run on PROD's issues exist on DEV under the same ids, which is
what keeps a playbook's calls to its sub-playbooks and automations wired — and
have drifted since, in both directions.

```bash
make content-sync ARGS="--from-demand ~/xsiam/output/demand-2026-09-23"           # dry run
make content-sync ARGS="--playbook 77652d51-f21b-4144-89ff-bf8d667facad --commit"
make content-sync ARGS="--playbook <id> --overwrite-newer --commit"               # DEV edited it since
make content-sync ARGS="--restore ~/xsiam/output/playbook_<id>_xsiam_dev_<stamp>.json --commit"
```

| Flag | Meaning |
|---|---|
| `--playbook ID` / `--automation ID` | An item, by id. Repeatable. |
| `--from-demand DIR` | Every playbook and automation an `audit_field_demand.py --save-dir` saw running. |
| `--from NAME` / `--to NAME` | Source and target profiles (default: the default profile, and `xsiam_dev`). |
| `--overwrite-newer` | Replace a target copy modified after the source's. Otherwise it is held and said. |
| `--restore FILE` | Put a backup this script wrote back onto `--to`. |
| `--commit` | **Actually send it.** |

- **What is compared is what runs.** Versions, dates, owner and sharing,
  sizes, sequence numbers and each task's inner id are minted per tenant and
  are removed before two copies are compared. `same` sends nothing; `source
  newer` is overwritten after a backup; `target newer` — DEV was edited after
  PROD — is held unless `--overwrite-newer`; `unread` is a playbook PROD would
  not give (the key's role, 403) and is named.
- **Dependencies before dependants.** Automations go first, then playbooks
  with each sub-playbook before its parent; a dependency neither on the
  target nor in the batch is named. Nothing is fetched for you: name it.
- **The write is keyed by id.** An automation goes to `POST /automation`
  inside `{"script": …}`, the console's own save, optimistically locked (the
  import route matches by name and leaves a duplicate). A playbook is the
  console's export and import pair: `GET /playbook/<id>/yaml` on PROD, that
  text to `POST /playbook/save/yaml` on DEV, which replaces the playbook of
  that id. A playbook's backup is that export, so `--restore` puts it back the
  same way. Not the import routes: those
  match by name, and left a second `Key-CDA-SetAlertsJSON` on DEV beside the
  renamed one under PROD's id. Each save is verified by re-reading the target
  by id and searching it by name; a namesake is a failed verification.

## `audit_playbook_failures.py`

Why are playbooks failing on XSIAM? Reads the tenant's own `playbook_runs`,
`playbook_tasks` and `alerts` datasets over a window and lays the evidence out:
runs by playbook and final status, every task-error group with the alerts it
happened on, and errors per day.

```bash
make playbook-failures                                    # last 7 days, default profile
make playbook-failures ARGS="--days 14 --pdf ~/xsiam/output/playbooks.pdf"
make playbook-failures ARGS="--csv ~/xsiam/output/playbook-failures.csv --save-dir ~/xsiam/output/pb"
make playbook-failures ARGS="--from-dir ~/xsiam/output/pb"    # again, without the tenant
```

| Flag | Meaning |
|---|---|
| `--days N` | How far back (default 7). |
| `--contrast N` | For the N largest groups whose error has no message, also fetch the alerts on which the same task completed, and list the names seen only where it errored (default 5; 0 off). |
| `--csv PATH` / `--pdf PATH` | One row per error group; or the whole report as a document. |
| `--json` | The evidence as JSON. |
| `--save-dir DIR` / `--from-dir DIR` | Keep what the tenant answered; rerun from it without the tenant. |
| `-p, --profile`, `--timeout` | As elsewhere. |

- **A run's final status is the newest row per issue and playbook.** A run left
  in `waiting` after a task errored is what an analyst sees as a failed
  playbook on the alert, so `waiting` is counted with `failed`.
- **Scripts record errors with no message.** Built-in and custom scripts leave
  the error text empty; condition tasks and the playbook's own error handling
  carry one. The alert names behind a group, and the contrast with where the
  task completed, are what say why: a task erroring on every alert of one kind
  and completing on every alert of another is a playbook run on the wrong
  alerts.
- **A failed sub-playbook is a cascade.** A task of type `playbook` in `Error`
  is marked as such; the root is the group inside that playbook.
- **The change history is elsewhere.** For a one-off cluster, `search_logs.py
  management` around the window, on XSIAM and on XSOAR where a task reaches
  across, is where the cause of that window lives.

Nothing here decides a root cause; the tables are the evidence and the
conclusion belongs to whoever owns the playbook. Outputs hold alert and rule
names and are refused inside the repository.

Datasets read: `playbook_runs`, `playbook_tasks`, `alerts`, by XQL (a week
costs well under one unit of quota).

---


## `audit_context_size.py`

How big is the context each playbook builds, and what is it made of? Every task
output a playbook keeps lands in the issue's context, and the console shows no
size for it. This lists the issues that ran a playbook in a window, reads each
one's context, and measures it.

```bash
make context-size                                         # last 3 days, every issue
make context-size ARGS="--days 7 --sample 500 --workers 8"
make context-size ARGS="--issue 205498891"                # one issue, with where its bulk sits
make context-size ARGS="--csv ~/xsiam/output/context-size.csv --save-dir ~/xsiam/output/ctx"
make context-size ARGS="--from-dir ~/xsiam/output/ctx"    # again, without the tenant
```

| Flag | Meaning |
|---|---|
| `--days N` | How far back (default 3). |
| `--issue ID` | Measure this issue instead of a window; repeatable. |
| `--sample N`, `--seed` | Read a random N of the window's issues instead of all; a seed makes the choice repeatable. |
| `--workers N` | Contexts read at a time (default 4). |
| `--top N` | Rows in the largest-issues and heaviest-keys lists (default 20). |
| `--drill N` | Show where the bulk sits inside the N largest issues (default 5; 0 off). |
| `--csv PATH` | One row per issue. |
| `--json` | The measurements as JSON. |
| `--save-dir DIR` / `--from-dir DIR` | Keep the measurements; rerun from them without the tenant. |
| `--profile`, `--timeout` | As elsewhere. |

- **Size is the context as compact JSON, in bytes.** The tenant's own storage
  figure is not exposed; this ranks issues and keys the same way.
- **One request per issue.** The listing is XQL over `playbook_runs` (a little
  quota); each context is then a `POST /investigation/<id>/context` with
  `{"query": "${.}"}`. Three days on PROD was 2,864 requests; use `--sample` for
  a long window.
- **No issue is dropped by the listing.** The window is read in six-hour
  slices, and a slice that matches more rows than one fetch brings is halved
  until it fits.
- **The bulk is followed down.** A path is shown when it holds a tenth or more
  of the issue's context, so an outlier reads
  `subplaybook-40.PaloAltoNetworksXQL.GenericQuery[6].results (list[10000])`
  rather than only `subplaybook-40`.
- **`subplaybook-N` is a sub-playbook's private context**, numbered by task
  within its parent; the same number under two playbooks is two different
  things.
- **The context is attributed to the top-level playbook that ran**, though
  every sub-playbook and analyst command on the issue adds to it.

Only sizes and key names are kept, never values. Outputs still hold playbook
and context key names and are refused inside the repository.

---


## `trace_case.py`

Why did a XSIAM case not become a XSOAR incident? A case reaches XSOAR when a
playbook stars it, an XDR fetch instance is looking, its status is one the
instance fetches, and no pre-process rule drops it. This checks each of those
for one case, or for every undelivered case over a window, and gives a verdict.

```bash
make trace-case ARGS="--case 475718"                          # one case, end to end
make trace-case ARGS="--sweep --days 7"                       # every undelivered case
make trace-case ARGS="--sweep --csv ~/xsiam/output/undelivered.csv"
```

| Verdict | Meaning |
|---|---|
| `outside_window` | Starred later after creation than any instance looks back (`starred_incidents_fetch_window` counts from the case's **creation**), or dropped by the instances that do. Happens when a case-worthy issue joins an older case. |
| `status` | An instance could have fetched it, but the case was resolved before the next fetch. |
| `dropped` | Every instance that could fetch it drops it by a pre-process rule (test alerts, sources kept out of an instance). Usually deliberate. |
| `should_have` | In window, open, nothing drops it, and it was not fetched: look at that instance's fetch errors and backlog (`max_fetch`). |
| `playbook_failed` | Not starred; a playbook on its issues ended failed or waiting before the star step. |
| `closed_by_playbook` | Not starred; a task closed the investigation (`closeInvestigation`), leaving the star path waiting. |
| `not_starred` | Not starred; every playbook completed and none stars (by design for issue types handled on XSIAM alone). |
| `pending` / `unclear` / `delivered` | Starred minutes ago; a rule or star time the trace cannot evaluate; XSOAR has it. |

- **The star time is the ledger's.** The star path records a `Star` claim for
  `INCIDENT-<id>` in `actionledger` with the time; a case starred by hand has
  none, and its window check reads "unknown".
- **The claiming issue may have moved.** An issue can be regrouped into another
  case after it starred this one; the trace says where it went.
- **Rules are evaluated for the fields the fetch sets** (name, alertname,
  alertsource, sourceInstance, sourceBrand, type); any other field reads empty,
  as on XSOAR. A condition on a list or another field is "cannot tell".
- **`--xsoar-profile`** (default `xsoar-prod`) is the XSOAR side; `--profile`
  the XSIAM side.

## `trap_gap.py`

Which Proofpoint TRAP incidents reached XSIAM and never XSOAR, and is either
side fetching. XSOAR PROD polls TRAP with a `Proofpoint Threat Response`
instance (type `Key-Trap Alert`, name `ProofPoint_TRAP - ID <n>`, TRAP id in
`proofpointtrapid`); XSIAM PROD has had one since the 2026-10-27 migration
test. The two poll TRAP independently and nothing flows between them, so a
TRAP incident is on XSOAR only if XSOAR's own instance fetched it while it was
still `new`/`open` on TRAP.

```bash
make trap-gap                                            # last 3 days
make trap-gap ARGS="--days 7 --csv ~/xsiam/output/trap-gap.csv"
make trap-gap ARGS="--quiet-hours 2 --ids"
```

What it prints:

1. **Both instances** — enabled, fetching, fetch interval, `fetch_limit`,
   `fetch_delta`, `states`, `first_fetch`, filters, last saved. A toggled
   fetch is the first thing to see.
2. **XSOAR's quiet stretches** — gaps longer than `--quiet-hours` between
   consecutive Key-Trap incidents, with the TRAP ids XSIAM saw inside each.
   A stretch where XSIAM saw ids and XSOAR none is the fetch not keeping up,
   or stalled.
3. **The gap list** — TRAP ids XSIAM has an issue for and XSOAR has no
   Key-Trap incident for, with the XSIAM case and its status (as the `alerts`
   dataset has it; it lags the case by a while).

How to read the gap list:

- **Most of it is TRAP's own doing, not a loss.** XSOAR's instance runs every
  15 minutes (`incidentFetchInterval`) and only sees incidents still
  `new`/`open` on TRAP at that moment; XSIAM's ran every minute. A TRAP
  incident that TRAP closes within the quarter hour is on XSIAM and never on
  XSOAR, by XSOAR's own settings. Measured 2026-10-27 afternoon with both
  fetching: XSOAR got 30 of the 55 ids XSIAM saw.
- **Only a quiet stretch with XSIAM ids in it is evidence of a stall.** On
  2026-10-28 XSOAR fetched nothing from 00:29 to 13:01 UTC while XSIAM saw
  129236, 129240 and 129241; a re-save of the instance at 12:59 UTC was
  followed by the next fetch.
- **Ids on neither tenant are not reported** (`--ids` counts them): XSOAR
  normally holds about a third of the id range.

Recovery, on XSOAR, by someone who can edit the instance:

1. `!proofpoint-tr-get-incident incident_id=<id>` for each id in the list;
   note its TRAP `state`.
2. Ids still `new`/`open`: open the instance, set `first_fetch` to cover the
   stretch, use **Reset the "last run" timestamp**, save. The integration's
   `first_fetch` is read only when its last run is empty, so a save without
   the reset refetches nothing; the reset also refetches every other
   `new`/`open` incident in that span, which the Key-Trap playbook's "Search +
   link similar Trap incidents" step closes as duplicates.
3. Ids closed on TRAP: create a `Key-Trap Alert` incident by hand from the
   command's output, or accept them as handled on TRAP.
4. Run `make trap-gap` again: the ids should have left the list.

- **`--xsoar-profile`** (default `xsoar-prod`) is the XSOAR side; `--profile`
  the XSIAM side.

## `audit_field_demand.py`

Which alert fields do the playbooks that ran on each rule's issues actually
read, and does the rule map them? `audit_correlation_mappings.py` holds every
rule to one mandatory list, a floor. This holds each rule to what its own
playbooks read: `playbook_runs` (one row per issue and playbook, sub-playbooks
included) joined on the tenant to `alerts` for the correlation `rule_id`,
counted per rule and playbook over `--days`; each playbook that ran read by
id; what it and the automations it calls read, folded through the catalog
(`sourceip` and `action_local_ip` are one value); and each rule audited
against that by the mapping audit's own machinery, so a gap is `proposed`
from a column the query already ends with or `missing` with a reason, and
never a query change.

```bash
make field-demand                                             # last 30 days, one block per rule
make field-demand ARGS="--csv ~/xsiam/output/field-demand.csv" # the review CSV
make field-demand ARGS="--save-dir ~/xsiam/output/demand-2026-09-23"
make field-demand ARGS="--from-dir ~/xsiam/output/demand-2026-09-23 --rule 290"
```

| Flag | Meaning |
|---|---|
| `--days N` | How far back (default 30). |
| `--rule ID` | Only this rule; repeatable. |
| `--min-issues N` | Ignore a playbook that ran on fewer of a rule's issues than this (default 1). |
| `--bulk-reads N` | An automation reading more than N fields serialises the alert (`Key-CDA-SetAlertsJSON` reads 119) and is named once, held against no rule (default 25). |
| `--include-packs` | Read the automations content packs ship too, where a playbook calls them. |
| `--convention PATH` | Column decisions and known sources, for the recommended column (default `config/correlation_convention.yaml`). |
| `--csv PATH` | The review CSV, in `audit_correlation_mappings.py`'s columns; outside the repository. |
| `--save-dir DIR` / `--from-dir DIR` | Keep what the tenant answered; rerun from it without the tenant. |
| `--json`, `-p, --profile`, `--timeout` | As elsewhere. |

- **What is said and is not a gap.** A field the platform fills from the rule
  itself (name, description, severity, category, type, source) is listed as
  filled by the platform. A playbook the API key's role may not read — the
  tenant answers 403, and on PROD that is nine of the fifteen that ran, the
  enrichment sub-playbooks among them — is counted, named and marked
  `[unread]`; what it reads is not known until the role can see it. A name
  read that is no field on the tenant is listed once at the end.
- **The CSV goes where the mapping audit's goes.** Mark `apply`, then
  `audit_correlation_mappings.py --check-csv`, `sync_correlation.py --csv
  --commit`, `update_correlation.py --profile xsiam_dev --csv`: DEV first,
  the same three steps.

## `workflow_app.py`

A page for the work that starts with a ticket. `make app` starts a server on
127.0.0.1 and opens the page; a *case* is one Jira ticket going through one
workflow, and each step is a card with its blast radius and a button.

```bash
make app                                   # http://127.0.0.1:8787/
make app ARGS="--port 8790 --no-browser"
```

- **Tune a rule** runs end to end: read the ticket and its comments, the
  deployed rule and the rule of the same name on DEV, the rule's alert volume
  (one XQL query, shown before it is run), and the ADS page; write the evidence
  pack; choose a solution; dry run and commit on DEV; update the ADS page;
  comment on the ticket. *Create a rule* and *Create a report* are listed with
  their commands, to run in a terminal.
- **The case folder** is `~/xsiam/output/cases/<TICKET>/` (`--cases` to move
  it, refused inside the repository). Every step leaves what it read there, so
  a case can be closed and reopened.
- **The app does not write the solutions.** The evidence pack is `evidence.md`
  plus `brief.md`, which asks for three files back in the same folder:
  `proposals.md`, `ads_draft.xhtml` and `jira_comment.md`. Write them, or hand
  the brief to a coding agent; the page shows the line to paste. An option in
  `proposals.md` is a `##` heading, its reasoning, and at most one fenced
  `change` block of JSON whose keys name `update_correlation.py` flags
  (`add_filter`, `comment`, `expires`, `set_severity`, …; `brief.md` lists
  them). A key outside that list, a profile, a route or `commit` makes the
  option unusable, and it says why.
- **Rule writes go to DEV only.** The commit is the command the dry run ran,
  plus `--commit`; choosing another option or re-reading the rule voids the
  dry run. `update_correlation.py` backs up and verifies as always, and the
  page shows the rule as re-read afterwards. `--dev-profile` must look like a
  test tenant. For PROD the page prints the dry-run and commit commands.
- **Every write is typed back**: the DEV profile name, the Confluence page id,
  the ticket key.
- **An ADS update is refused if the page moved.** The page is read again
  before the write, and a version other than the one the draft was made
  against stops it. After the write the page is read back and its text
  compared with the draft.
- **Jira and Confluence** are reached through the integrations of
  `--integration-profile` (DEV), in the war room of `--investigation`; comments
  and page edits are authored by the integrations' service account.
- **The server** checks the Host header and a token made at start-up on every
  call, and the page loads nothing from the network. Ticket text and page
  bodies are put on the page as text, never as markup.

## `copy_issue.py`

Recreate an issue from one tenant on another. The platform's create-issue
route (`POST /public_api/v1/issue`) makes a genuine issue carrying
`normalized_fields` and `custom_fields`, so neither of the older detours is
needed: alert ingestion, which keeps ten fields, or an XSOAR incident, which
makes a case. The two tenants are two credential profiles read and written
from here, so no integration instance has to know the other tenant and the
source cannot be mistaken for the target.

```bash
make copy-issue ARGS="--from xsiam_dev --to default --issue 6056"            # dry run
make copy-issue ARGS="--from xsiam_dev --to default --issue 6056 --commit"   # create
```

- **What crosses.** The create route's own issue fields (name, description,
  observation_time, issue_domain, category, severity, and the optional
  extended_description, impact, remediation, MITRE tactics and techniques);
  normalized fields the target's schema knows; and custom fields the target
  has. The platform's own fields on the source record, its id, assignee,
  status, assets and detection rule, are left behind and the new issue gets
  its own.
- **Custom fields are translated.** The source record keys them by machine
  name (`parsebenign`); the target's schema lists them by the name the
  console shows (`Parse Benign`). Each is looked up in the target's field
  catalog. A field the target lacks is dropped and named: create it first
  with `create_alert_fields.py` or `sync_correlation.py --create-fields`.
  `--custom-keys machine` sends machine names instead.
- **Provenance.** The description gains a first line naming the source
  tenant and issue; `--prefix` marks the name; `--no-provenance` keeps the
  description verbatim. `--drop NAME` leaves a field behind by any of its
  names; `--set KEY=VALUE` overrides an issue field.
- **Guards.** Dry run by default. Source and target must be different
  tenants. A production-looking target asks for the source issue id to be
  typed, because a created issue is a real one: its playbooks run on it. What
  was sent and what came back are recorded in `~/xsiam/output`, and the
  target is searched for the new issue by the external id it returned, with
  the fields that landed compared against the fields sent.

The pack's [PushToDev](../Packs/KeyBank/Scripts/PushToDev/README.md) script
predates the create-issue route and pushes through a Core REST API instance
from inside the tenant; this is the same job from outside, with the route
that keeps the fields.

## `field_rosetta.py`

One alert field has up to five names, and every place uses a different one.
`hostname` is the machine name the API and a playbook use; the console shows
`Host Name`; the definition's `name` key says `Hostname`, which is what a
content pack file or an older export calls it; a correlation rule's
`alert_fields` is keyed `agent_hostname`, the native column the platform
fills it from; and `sourcehostname` and `destinationhostname` are aliases
whose value lands on it. The convention spells it `Host Name` with column
`Host_Name`. This script puts them side by side.

```bash
make field-rosetta                                    # ~/xsiam/output/field_rosetta.csv
make field-rosetta PROFILES="default xsiam_dev xsoar-prod"
python scripts/field_rosetta.py --field "Host Name"   # one field, every name
python scripts/field_rosetta.py --field agent_hostname
```

- **By any name.** `--field` takes the machine name, the console name, the
  name key or the native column, and prints the rest. A name that is none of
  these gets a "did you mean".
- **A column per tenant.** With several `--profile`s the rows come from the
  first and each other tenant gets a column saying what it calls the field,
  that it is an alias there, or that it lacks it. An alias on XSIAM can be a
  field of its own on XSOAR; a tenant-made field exists where somebody made
  it. A field only a later tenant has is listed too, marked absent from the
  first.
- **The name key is shown where it differs.** It is the raw internal name on
  the platform's own fields (`closeNotes` for Resolution Comment) and empty
  on hundreds more; the console name is `pretty_name`, and it is the one the
  rest of this toolkit uses.
- **Offline.** `--fields-file` takes a saved `/xsoar/public/v1/incidentfields`
  reply in place of reading the first profile.

Reads the catalog only. The CSV holds field names, which the convention and
the mapping ledger already hold in the repository, so it may land anywhere;
the default is `~/xsiam/output`, created 0600.

## `find_references.py`

Answers "where else does this string appear?" across the tenant's **content** —
correlation rules, playbooks, automations, lists, jobs, pre-process rules,
classifiers, incident fields and types, report recipients, integration
instances and lookup rows. Not events: nothing here is an XQL query, so it
spends no quota and writes nothing.

The case it was written for: a rule notifies one person and the request is to
notify a group address instead. Change the rule alone and the address is still
in the playbook the rule triggers, in the list the playbook reads and on the
integration instance that sends the mail.

```bash
python scripts/find_references.py --terms searches/group_email.example.yaml
python scripts/find_references.py -t "person@corp.example.com" -t atm
python scripts/find_references.py --terms FILE --surface playbooks --surface lists
python scripts/find_references.py --list-surfaces
```

### Terms are a file, not an edit

```yaml
name: Group-email tuning
terms:
  - text: "person@corp.example.com"
  - text: lastname
  - text: atm
    match: boundary
  - text: "svc_[a-z]+_atm"
    match: regex
surfaces: [correlations, playbooks, lists]   # optional
```

So the next request is a new file, and so the *same* search can be re-run after
the change to prove the individual address is gone. Copy
[`searches/group_email.example.yaml`](../searches/group_email.example.yaml) and
keep the copy out of the history — `.gitignore` denies `searches/*.yaml` except
the examples, because a file of identifiers to hunt for is a file of somebody's
name, login and address.

### Short terms

`atm` as a plain substring matches *automation*, *treatment* and *format*. A
term of three characters or fewer therefore defaults to `match: boundary`:
it matches where the term touches no other letter or digit, so `atm`,
`ATM-Ops`, `atm_alerts@corp` and `svc.atm.prod` hit and *automation* does not.
Underscores and dots count as boundaries, unlike `\b`, because identifiers here
are written `atm_alert_group` rather than `atm alert group`. The report states
the mode every term ran in; `match: substring` forces the wide reading back.

| Argument | Description |
|---|---|
| `--terms FILE` | YAML file of terms (and optionally surfaces). |
| `-t, --term TEXT` | A term, repeatable. Works with or without a file. |
| `--match MODE` | Force every term to `substring`, `boundary` or `regex`. |
| `--surface KEY` | Restrict to a surface, repeatable. `--list-surfaces` lists them. |
| `--skip KEY` | Drop a surface, repeatable. `--skip lookups` is the usual one. |
| `--all-surfaces` | Include the opt-in surfaces (`asm-rules`). |
| `--max-items N` | Per-surface fetch ceiling, default 5000. Says when it bites. |
| `--width N` | Cut the context column; `0` for whole values. |
| `--json` | Raw JSON instead of tables. |
| `--out [DIR]` | Write JSON results; a bare `--out` means `~/xsiam/output`. |
| `-p, --profile`, `--timeout` | As elsewhere. |

### What it costs to run

`correlations` and the XSOAR surfaces answer in seconds. `lookups` is the slow
one: the contents endpoint serves one lookup per request, and a tenant with a
few hundred lookups takes tens of minutes. Drop it with `--skip lookups` when you
only need the rule and playbook answer, and run it on its own when you need the
row-level one.

Two things the tenant does that the output calls out rather than hides:

* **`/automation/search` ignores the page size** and answers every request with
  its full set — measured at 652 records a page whatever `size` said. Records
  are therefore deduplicated by id and the pull stops when a page brings
  nothing new; the run reports the overlap.
* **The lookup contents endpoint caps a single read** (10,000 rows on the
  tenant this was built against). A lookup larger than that is reported as
  partly covered, per lookup, with both numbers.

### Partial coverage is reported as partial

Surfaces come from two APIs and not every key may use every one. A surface that
was refused (`403`) or that does not exist on this tenant (`404`, or the
gateway's waitress `500`) is listed as such and **is not folded into "no
matches"** — a search that could not look and a search that looked and found
nothing are different answers, and only one of them means the address is gone.
The run exits non-zero if no surface could be searched at all.

The XSOAR-side surfaces are reached with demisto-py against `<tenant>/xsoar`,
using the paths demisto-sdk itself uses; the `/public/v1` spelling is tried as a
fallback and the run prints which one answered. On a live tenant the bare paths
answered for playbooks, automations, lists, classifiers, incident fields and
types, integration instances, reports and pre-process rules; `jobs` came back
403, which is the key's role rather than a wrong path.

That surface only works because `xsoar_client()` hands demisto-py the key under
the name matching the profile's `auth_type`. An advanced key passed as a
standard one is answered `401 Public API request unauthorized` on every XSOAR
endpoint — indistinguishable from "no permission" or "not available on this
tenant", and neither.

Endpoints used: `correlations/get`, `xql/get_datasets`, `xql/lookups/get_data`,
`get_attack_surface_rules/` (opt-in), and the XSOAR content endpoints above.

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

A report may carry `params`, a mapping substituted into every query as
`$name`; a list becomes a quoted, comma-separated list, so a watchlist of rule
ids is written once and read by every panel — and by the native dashboard,
which applies the same substitution. An unknown `$name` fails at load time.
[`../reports/asm_watched_rules.yaml`](../reports/asm_watched_rules.yaml) is
the worked example: edit `params.rule_ids`, run, done (`make asm-watch`).

A panel may instead carry `api: <name>` and no `query`: it is answered from a
REST endpoint, costs no quota and has no window. The names are the keys of
`API_PANELS` in `run_report.py`; today they read the Attack Surface Management
rule configuration (`attack_surface_rules`, `attack_surface_rules_high_off`,
`attack_surface_rules_watched`, which checks `params.rule_ids` against the catalogue) and
the Attack Surface Testing catalogue and results (`attack_surface_tests`,
`attack_surface_tests_disabled`, `attack_surface_tests_vulnerable`,
`attack_surface_test_coverage`, `attack_surface_test_confirmed`), none of which
a dataset carries. The coverage and confirmed panels pull every external service
(a few dozen REST calls, 2–4 minutes); the pull is cached for the run. `build_xsiam_dashboard.py` skips them, since a native
widget can only run XQL.

The shipped example is [`../reports/asm_attack_surface.yaml`](../reports/asm_attack_surface.yaml):
29 panels over ASM rules, attack surface tests, ASM alerts, `external_services`
and `asset_inventory`, about 2.7 quota units per run (`make asm-report`).

| `run_report.py` | Description |
|---|---|
| `--panel ID` | Run one panel, for iterating without paying for the rest. |
| `--minutes N` / `--limit N` | Override every panel's window or row cap. |
| `--max-rows N` | Rows printed per panel (default 25). `--html` always keeps every row. |
| `--max-panels N` | Refuse a report bigger than this; every panel spends quota. |
| `--html` / `--out DIR` | Write a self-contained page; default `~/xsiam/output`. |
| `--pdf` | Also print that page to PDF, through headless Chrome (macOS app or `google-chrome`/`chromium` on PATH). Wide tables wrap on paper; the query blocks are omitted. |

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

## `test_correlation.py`

Tests a **correlation rule's query** against example logs — a fixture holds the
query and a set of scenarios, each a handful of events plus what the rule should
do with them.

```bash
make correlation                                    # every fixture, dry run
make correlation FIXTURE=rule_creator/fixtures/gcp_service_account_key_created.yaml
python scripts/test_correlation.py <fixture> --show-query
python scripts/test_correlation.py <fixture> --live   # push and assert
```

| Argument | Description |
|---|---|
| `fixture` | A fixture file, or a directory of them. |
| `--live` | Push the events to the tenant and assert the results. **Writes.** |
| `--show-payload` | Print every event the push would carry. |
| `--show-query` | Print the query with `$dataset` resolved. |
| `--run-id TAG` | Suffix the test datasets, to keep repeat runs apart. |
| `--strict` | Treat warnings as failures. |
| `--minutes N` / `--limit N` | Query window and rows to fetch, for `--live`. |

### Offline is the default, and does most of the work

There is no XQL engine outside a tenant, so only a tenant can tell you a query
returns the right rows. But most rules that fail do not fail on XQL semantics —
they fail because a field name was guessed, which is [`rule_creator`'s section
2](../rule_creator/README.md) and the single most common cause. Checking that
needs the example logs and the query, not a tenant:

- every dotted field the query reads is cross-checked against the fields the
  example events actually carry, with a `did you mean` hint for the
  `callerIp`/`caller_ip` confusion
- `xdm.` references in a rule declared `target: raw` are an error — raw datasets
  carry no XDM fields, so the rule would return nothing forever
- string literals are stripped before the check, or every quoted GCP method
  name would report four missing fields and bury the real ones
- the exact query, dataset name and gzipped payload `--live` would send

The field check is a heuristic and says so: it sees dotted paths and nothing
else. Aliases and single-token field names are invisible to it, because telling
those apart from stage keywords needs a real XQL parser, and a checker that
cries wolf gets switched off.

### The fixture format

```yaml
name: GCP service account key created by a human principal
vendor: fixture           # dataset is <vendor>_<product>_<scenario>_raw
product: gcp_audit
target: raw               # raw | datamodel
query: |
  dataset = $dataset      # required — the harness substitutes it per scenario
  | filter protoPayload.methodName = "google.iam.admin.v1.CreateServiceAccountKey"
scenarios:
  - name: human creates key
    should_fire: true
    expect_rows: 1                    # optional; omit for "at least one"
    expect_fields: {actor: analyst@example.com}
    events: [...]                     # inline, or events_file: x.ndjson
  - name: pipeline creates key
    should_fire: false                # the scenario that decides deployability
    events: [...]
```

Unknown keys are rejected rather than ignored: a misspelled `should_fire`
defaults the scenario to "must not fire", and a test that passes by not testing
is worse than none. Each scenario gets **its own dataset**, so a benign scenario
cannot match the positive one's events and make the rule look broken for a
reason that is the harness's fault.

The worked example is
[`rule_creator/fixtures/gcp_service_account_key_created.yaml`](../rule_creator/fixtures/gcp_service_account_key_created.yaml).

### `--live`, and what it needs

`--live` needs an **ingestion token**, which is not the `public_api` key the rest
of this toolkit uses — that one reads a tenant, this one writes events into it:

```
Settings → Data Sources → Add Data Source → Custom Integrations → HTTP Collector
```

Put it in `~/.xsoar/credentials.yaml` as `ingest_token`, or pass
`$XSIAM_INGEST_TOKEN`. The push is gzipped NDJSON to `logs/v1/xsiam`, the same
route `demisto-sdk` uses to test modeling rules.

**The live path has not been exercised against a tenant.** It is written from
the documented endpoint and demisto-sdk's own client; the dry run prints the
exact bytes it would send so you can check them first. Treat the first live run
as part of the test. Datasets it creates stay on the tenant — remove them from
Settings → Data Sources.

### Two things it cannot save you from

`_time` is assigned **at ingest** unless a parsing rule extracts it from the
event. Push three events dated an hour apart and you get three events dated
*now*, so a rule keyed on "N events within M minutes" sees one burst. The dry
run warns when a query looks time-window dependent; the fix is a parsing rule,
not a fixture edit.

Modeling is the same story. Events pushed under your own vendor/product arrive
**unmodeled**, so a `target: datamodel` rule has no `xdm.` fields to read until a
modeling rule is bound to that vendor/product — scaffold one with
[`new_modeling_rule.py`](new_modeling_rule.py) and upload it before the live run.

And the scope: this tests the *query*. Schedule, lookback, deduplication key,
severity derivation and alert field mapping are the rest of a correlation rule,
none of them are visible from here, and
[`rule_creator/README.md` section 8](../rule_creator/README.md) is what still has
to be checked on the tenant.

---

## `regression_report.py`

The regression test of a correlation rule, as a report someone else can read.
One rule, the tenant's own data, and a verdict with its evidence: for whoever
asked for the rule, and for the team that will triage what it raises.

```bash
make regression-report RULE=1788                        # PROD, last 30 days
make regression-report RULE=1788 ARGS="--days 30 90"
make regression-report RULE=1788 ARGS=--plan            # the queries; nothing run
make regression-report RULE=612 ARGS="--profile xsiam_dev"
make regression-report RULE=1788 ARGS="--candidate ~/xsiam/new.xql"   # a proposed change
python scripts/regression_report.py --candidate draft.xql --name "KB SIEM - New rule"
```

| Argument | Description |
|---|---|
| `--rule ID` | The rule on the tenant. |
| `--candidate FILE` | An XQL file to test instead of the deployed query. With `--rule` it is a proposed change and the deployed query is retro-run beside it; without, it is a draft and only the query tests apply. |
| `--name` | What to call a draft. |
| `--days N [N …]` | Retro-run windows. The first also drives the funnel. Default 30. |
| `--alert-days N` | How far back to read the rule's alerts. Default 90. |
| `--expect fires\|quiet` | What the requester expects of the retro-run. Not met is a FAIL. |
| `--max-per-day N` | Rows a day above which the volume is flagged for triage. Default 25. |
| `--max-queries N` | Cap on XQL queries. Default 40; what was cut is named in the report. |
| `--no-funnel` | Skip the per-stage and per-condition tests, which are most of the quota. |
| `--names` | Name who changed the rule. The default is "console user A", for a report that leaves the team. |
| `--plan` | Print the queries and stop. |
| `--out PATH` | Report file. Default `~/xsiam/output/regression/<date>_rule-<id>-regression.md`. |

### What it tests

| Test | What it answers |
|---|---|
| Retro-run | How many rows the rule's exact query returns over each window. |
| Funnel | The source's event count and the count after each `filter` stage: where a silent rule loses everything. |
| Each condition alone | Every `and`-ed condition of a filter, run alone on the rows reaching that filter. One that matches nothing is why the rule is silent; one that keeps everything excludes nothing. |
| Column ever filled | For a condition that matches nothing: does the column it reads hold a value on any row? Never is a wrong field name or path. |
| Alert content | Each mapped column, `$token` of the alert description and suppression field: does it reach the end of the query, and how often is it filled on sampled rows. |
| Alerts raised | The rule's alerts by status, alert name and day; how many predate its last edit; how many are still open; which playbooks ran on them. |
| Change history | Edits, enables and disables from the management audit log (no quota). |

### Reading the verdict

- **FAIL** — the query errors, the source holds no events, a silent condition
  reads a column that is never filled, or `--expect` was not met.
- **REVIEW** — a condition matched nothing in the window, the volume is over
  the threshold, or the alert would reach triage missing something: an empty
  mapping, a column that does not survive the query, old alerts still open,
  alerts with no playbook run.
- **PASS** — none of those. A rule that returns nothing passes when every
  condition matches data on its own: the conditions are live and their
  combination did not occur.

A condition that matched nothing is REVIEW and not FAIL on purpose. The script
can show that nothing matched; whether the behaviour simply did not happen in
thirty days is a judgement about the detection, and the report says so. Settle
it by widening `--days`, by `--expect fires` once a known event exists, or by a
controlled reproduction ([`test_correlation.py`](test_correlation.py),
[`clone_dataset.py`](clone_dataset.py)).

### Limits

- A retro-run puts the whole window through the query at once. A scheduled rule
  that aggregates sees one search window per run, so its row count here is
  indicative; the report flags it and the alerts actually raised are the firmer
  number.
- Suppression is applied by the tenant after the query and is not simulated.
- Ingestion lag against the search window is not measured: `_insert_time` is
  not readable through the API.
- Playbook runs are looked up for the 300 most recent alerts.

Measured on PROD: rule 1788 took 10 queries and 5.4 quota units, rule 1775
with two windows 10 queries and 7.2.

---


## `go_live_check.py`

What has to be known and written down before a correlation rule leaves test —
its alert name loses `KB SIEM TEST` and its cases start reaching people. Four
questions, answered from the tenant for one rule or several, in one report.

```bash
make go-live RULES="690 694"                 # PROD, last 90 days
make go-live RULES=694 ARGS=--no-retro       # no retro-run, almost no quota
make go-live RULES="690 694" ARGS=--plan     # the queries; nothing run
make go-live RULES=612 ARGS="--profile xsiam_dev --no-xsoar"
```

| Question | Where the answer is read |
|---|---|
| Who responds | The tasks of the playbook that starts on the rule: the `queue` and team it hands its sub-playbooks, a ServiceNow ticket's assignment group, a star (the case is then fetched into XSOAR), whether it closes the issue itself. Beside it, who was assigned the rule's cases and who owns the XSOAR incidents made from them. |
| Incident type | The use case type the playbook sets, `usecasetype` and the issue type on the rule's most recent issues, the rule's own alert type, and the type XSOAR gave the incidents. |
| Playbook | `playbook_runs` for the rule's alerts: every top-level playbook, on how many alerts, and how many of those it started on within a day. Triggers are not readable through the API, so this is the observed wiring. A playbook that only ever ran more than a day after the alert was run by hand and is reported as not wired. |
| Expected events | The deployed query over the window, counted as the rule alerts: one per suppression key per suppression period (per row when it does not suppress). By week, the busiest keys, the last 30 days on their own, and how many days of the window the source dataset holds. Beside it, the alerts the rule did raise, split at its last edit. |

| Argument | Description |
|---|---|
| `--rule ID [ID …]` | The rules on the tenant. |
| `--days N` | The window. Default 90. |
| `--sample N` | Most recent issues per rule read for their type and fields. Default 50. |
| `--max-per-day N` | Expected alerts a day above which the rule is not ready. Default 25. |
| `--no-retro` | Skip the retro-run and the source's reach, which are most of the quota. |
| `--xsoar-profile` / `--no-xsoar` | Where to look up the incidents made from the rule's cases. Default `xsoar-prod`. |
| `--max-queries N` | Cap on XQL queries. Default 20. |
| `--plan` | Print the queries and stop. |
| `--out PATH` | Report file. Default `~/xsiam/output/go-live/<date>_rule-<ids>-go-live.md`. |

### Reading the verdict

A rule is **READY** when it has no open item, **NOT READY** otherwise; the exit
status is 1 when any rule is not ready. The open items are: the rule is
disabled; it raised nothing in the window, so nothing about its handling can be
observed (raise one test alert and run again); no playbook started on its
alerts, or the one that did routes the case nowhere or sets no use case type;
a playbook ran on it by hand only; the alert name still carries `TEST`; the
live alert name is not in `Key-CSDA-AlertTagging`; the source holds less than
the window; the expected volume is over `--max-per-day`; old alerts are still
unresolved.

It does not replace [`regression_report.py`](regression_report.py): that one
asks whether the query does what was asked, this one whether the tenant is
ready for what the query raises. A ServiceNow assignment group is printed as
the playbook holds it, usually a sys_id.

Read-only. Quota: under one unit a rule for alerts and playbook runs, plus the
rule's own query over the window (0 to tens of units; 694 over 90 days of
Windows logons was 42). The report is refused inside the repository and
written `0600`.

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

---

## `build_capability_map.py`

Builds the atlas, `~/xsiam/output/atlas.html` — a page that answers, for every
command in this toolkit, the question you ask first: *what will this touch?*
Open it in a browser. It has task-first workflows, a searchable index with
every tool's real flags, and the four blast radii (offline / reads / spends
quota / writes) as the organising axis.

```bash
make ui          # build the page, to ~/xsiam/output/atlas.html
make ui-check    # build in memory, write nothing; exit 1 if it cannot be built
```

Two sources, and the split is the point:

* **Flags and their help text** are read from each tool by running its
  `--help` at build time. They are not transcribed anywhere, so they cannot
  drift.
* **Everything a tool cannot say about itself** — its blast radius, what it is
  for, the workflows that chain tools together — lives in
  [`docs/atlas.yaml`](../docs/atlas.yaml), hand-written.

Presentation is [`docs/atlas.template.html`](../docs/atlas.template.html).
The generated page is not kept in the repository — like every file a tool
here produces it lands under `~/xsiam/output`, and an `--out` inside the
repository is refused. Flags are read from the tools each time it is built, so
there is no stored copy to go stale. `make ui-check` builds it in memory and
fails on a malformed sidecar or a script without an entry; `make check` runs
it, and so does the pre-commit guard whenever a tool, the sidecar or the
template is staged.

Adding a tool is one entry in `atlas.yaml`. Give it `script:` or `module:` so
its `--help` can be read, or `help: false` plus `flags:` for a tool with no
argparse. The builder never runs a tool marked `help: false` — that exists for
`sample_call.py`, where the first argument is an endpoint.
