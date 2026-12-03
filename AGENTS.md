# Instructions for coding agents

This file is the single source of instructions for any AI coding agent working
in this repository. It is tool-neutral on purpose: `GEMINI.md` imports it, and
any other agent's entry file should import it the same way instead of copying it.

## What this repository is

A toolkit for Cortex XSIAM and XSOAR 8: a thin API client (`src/xsoar_dev/`),
standalone scripts (`scripts/`), correlation-rule intake and fixtures
(`rule_creator/`), an offline alert-export profiler (`alert_analyzer/`), ASM
reads (`asm/`) and content packs (`Packs/`). The tools talk to live security
tenants, so the first question about any command is what it can change.

## Read these before acting

| File | What it tells you | When |
|---|---|---|
| `docs/atlas.yaml` | Every tool: purpose, typical call, blast radius, warning. Task-first workflows that chain tools. | Before choosing or running any tool |
| `scripts/README.md` | Each script in detail, and which ones write | Before running a script |
| `README.md` | Setup, credentials, proxy and TLS, handling of tenant exports | Setup or connection problems |
| `rule_creator/` (`INTAKE_TEMPLATE.md`, per-topic READMEs) | How a correlation rule is specified and tested | Rule work |
| `config/correlation_convention.yaml` | The alert-field mapping convention and the mandatory fields | Mapping work |
| `docs/DESIGN_RATIONALE.md` | Why the repository is shaped this way | Design questions |

`docs/atlas.yaml` holds what a tool's `--help` cannot say. Flags are not in it:
get them from `.venv/bin/python scripts/<name>.py --help`, which is offline and
always safe to run. The atlas page is generated from both by `make ui`, into
`~/xsiam/output/atlas.html`; it is not kept in the repository. After changing
`docs/atlas.yaml` or adding a script, run `make ui-check`: it writes nothing and
fails when the atlas cannot be built or a script has no entry in
`docs/atlas.yaml`.

Generated files never go in the repository. Pages, reports, PDFs, exports and
case folders are written under `~/xsiam/output/`; a tool that produces a file
defaults there and refuses an output path inside the repository.

## Blast radius

Every tool in the atlas carries one of four radii. Find it before running the tool.

| Radius | Meaning | Rule |
|---|---|---|
| `offline` | Touches no tenant | Run freely |
| `read` | Reads a tenant, no quota | Run when the task needs it |
| `quota` | Runs XQL, which is metered by how much data the window scans | Use the narrowest window; use `--plan` or `--print-query` first where the tool has it |
| `write` | Changes a tenant, Confluence, or a second tenant | Dry run only, unless the user asked for the write in this conversation |

## Tenant safety rules

1. **Never add `--commit`, `--apply`, `--live`, `--update` or `--force` on your
   own.** Run the dry run, show the user what it would do, and wait for them to
   ask for the write.
2. **The `default` profile is production.** Check which tenant a command will
   reach with `make whoami` (or `XSOAR_PROFILE=<name> make whoami`) before the
   first tenant call of a session, and name the tenant when you report a result.
3. **DEV first.** Make and verify a change on DEV before proposing it for PROD.
   Write to PROD only when the user names PROD for that change, and only through
   the toolkit's own write paths, which back up first and verify after.
4. **`scripts/sample_call.py` has no dry run.** Every call is a POST. Do not use
   it for a route you have not read the documentation or code for.
5. **Never call the dashboards delete route with an empty body.** It removes
   every dashboard on the tenant.
6. **Mapping recommendations never change a query.** A review CSV that carries
   XQL is refused without `--allow-xql`; do not pass that flag unless the user
   asks for it.
7. After any write, re-read what was written and report what the tenant now
   holds, not what was sent.

## Data handling

- **Credentials** live in `~/.xsoar/credentials.yaml`. Never read, print or copy
  that file. `make whoami` shows the active profile with secrets masked.
- **Tenant data stays out of the repository.** Exports, reports, CSVs and
  captures hold real hostnames, usernames and rule content. Write them to
  `~/xsiam/output/` (most tools refuse an output path inside the repository).
  `.gitignore` and `.githooks/pre-commit` block the common formats; do not
  bypass either.
- **Do not paste tenant data into source files, tests, fixtures or commit
  messages.** Fixtures are synthetic. When an example needs a hostname, user or
  address, invent one.
- Read only as much tenant output as the task needs. Prefer counts and
  aggregates to raw rows.

## Working in the code

- Python 3.11, virtualenv in `.venv/`. Run tools as
  `.venv/bin/python scripts/<name>.py` or through `make` (`make help` lists
  every target).
- `make check` is the gate: lint, format check, offline tests and the atlas
  drift check. Run it before saying a change is finished, and report failures
  with their output.
- `make pytest` runs the offline tests alone. Tests never touch a tenant.
- A new script needs: a `--help` that describes it, a dry run by default if it
  writes, an entry in `docs/atlas.yaml` with its radius, a row in
  `scripts/README.md`, and tests under `tests/`.
- Nothing in `src/xsoar_dev/` imports from `scripts/`. Keep it that way.
- Commit, push or open a pull request only when the user asks. Never commit to
  `main` directly; branch first.

## Reporting

State what you ran, against which tenant, and what came back. If a step was
skipped or a check failed, say so. Do not describe a dry run as a change.
