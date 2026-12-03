# Convenience targets. Everything runs in the local virtualenv created by
# `make venv`; nothing here needs Docker.
.DEFAULT_GOAL := help

VENV   := .venv
PY     := $(VENV)/bin/python
PIP    := $(VENV)/bin/pip

# `pip install -e .` cannot be relied on here. An editable install works by
# dropping a .pth file into site-packages; on a managed macOS the UF_HIDDEN
# flag is re-applied to those files within seconds of anything clearing it,
# and CPython >= 3.11 skips hidden .pth files by design. The install reports
# success and the import fails, which is the worst way for this to go wrong.
#
# So the package is put on the path explicitly. This is also why every script
# in scripts/ inserts src/ itself rather than assuming an install.
export PYTHONPATH := $(CURDIR)/src$(if $(PYTHONPATH),:$(PYTHONPATH))
# demisto-sdk supports Python <= 3.11. Point this at any 3.11 interpreter you
# have (pyenv, Homebrew, python.org) if `python3.11` is not on PATH.
PYTHON ?= python3.11
# `make test` takes no connection flags — proxy and TLS settings live in
# ~/.xsoar/credentials.yaml. To use a different tenant:
#   XSOAR_PROFILE=prod make test
ARGS ?=

# The export to profile with `make analyze`.
FILE ?= alert_analyzer/sample_alerts.tsv
# The correlation-rule fixture, or a directory of them, to test.
FIXTURE ?= rule_creator/fixtures
# Where `make report` writes its PDF.
PDF ?= $(HOME)/xsiam/output/alert_profile.pdf
# The capture (.ndjson) that `make replay` / `make rule-diff` act on.
CAPTURE ?=

.PHONY: help venv bootstrap hooks whoami test diagnose-proxy compare-hosts lookups dataset-update lists search xql review-page rule-compare mapping-check regression-report go-live alert-fields field-consumers field-demand field-rosetta copy-issue app xdm-coverage playbook-failures context-size trace-case trap-gap logs xql-report dashboard sigma new-modeling-rule correlation correlation-edit correlation-mappings correlation-sync content-sync capture replay rule-diff analyze report asm-rules asm-alerts asm-report asm-watch pytest lint format check validate sdk-lint lock clean

help: ## Show this help
	@grep -hE '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | sort \
		| awk 'BEGIN{FS=":.*?## "}{printf "  \033[36m%-20s\033[0m %s\n", $$1, $$2}'

venv: ## Create the virtualenv and install dependencies
	$(PYTHON) -m venv $(VENV)
	$(PIP) install --upgrade pip
	$(PIP) install -r requirements.txt
	$(PIP) install -e .

bootstrap: ## Create ~/.xsoar/credentials.yaml (run once)
	@bash scripts/bootstrap.sh

# Git does not clone hooks, so every clone must opt in once. Without this the
# .githooks/pre-commit guard against committing tenant exports is inert.
hooks: ## Enable the pre-commit guard against committing exports/secrets
	@git config core.hooksPath .githooks
	@chmod +x .githooks/pre-commit
	@echo "▸ pre-commit guard enabled (bypass a false positive with --no-verify)"

whoami: ## Show the loaded profile (secrets masked)
	$(PY) -m xsoar_dev.cli whoami

test: ## Live auth probe against the tenant (settings come from the profile)
	$(PY) -m xsoar_dev.cli test

# Optional, and separate from the client on purpose. Reach for it when you do
# not know what to put in `proxy:` — macOS PAC settings are invisible to
# `requests`, so blocked egress looks identical to a dead tenant.
diagnose-proxy: ## Find the proxy to put in credentials.yaml: make diagnose-proxy ARGS=--probe
	$(PY) scripts/diagnose_proxy.py $(ARGS)

# "this host works and that one doesn't" — probe both identically and diff.
compare-hosts: ## Compare egress for two hosts: make compare-hosts ARGS="a.example b.example"
	$(PY) scripts/compare_hosts.py $(ARGS)

# Lookup datasets: the catalogue endpoint if the key may use it, otherwise
# inferred from what correlation rules reference. ARGS="--match monitored"
# searches names — every dataset, not just the lookups, since you search before
# you know the type. ARGS="--lookup NAME --show" prints the rows; a bare --out
# writes them to ~/xsiam/output, outside every working tree. See the docstring.
lookups: ## List/search/read lookups: make lookups ARGS="--lookup NAME --show"
	$(PY) scripts/pull_lookups.py $(ARGS)

# Make a lookup hold exactly the rows of a local file — CSV, TSV, JSON (what
# `lookups --out` and every backup write) or NDJSON. Rows the file lacks are
# removed, rows the lookup lacks are added; columns must match. Dry run until
# ARGS=--commit, which backs the lookup up to ~/xsiam/output first; removing
# more than half the lookup also needs --force. See "Making a lookup match a
# file" in the script's docstring.
#   make dataset-update DATASET=sag_windows_service_account_list SRC=~/xsiam/input/sag.csv
#   make dataset-update DATASET=... SRC=... ARGS=--commit
DATASET ?=
SRC ?=
dataset-update: ## Make a lookup match a local file: make dataset-update DATASET=name SRC=file.csv (ARGS=--commit)
	$(if $(DATASET),,$(error DATASET is required: make dataset-update DATASET=name SRC=path))
	$(if $(SRC),,$(error SRC is required: make dataset-update DATASET=name SRC=path))
	$(PY) scripts/pull_lookups.py --lookup $(DATASET) --sync $(SRC) $(ARGS)

# XSOAR lists: the other place an exemption lives. Same shape as `lookups`,
# for the other side of the platform — a playbook reads a list, a correlation
# rule reads a lookup, and a tuning request does not say which. Run `search`
# first to find out. Dry run by default; nothing is sent without --commit, and
# a --commit backs the list up to ~/xsiam/output first. See the docstring.
#   make lists                                          # what lists exist
#   make lists ARGS="--list NAME --show"
#   make lists ARGS="--list NAME --remove printscout"    # dry run
#   make lists ARGS="--list NAME --remove printscout --commit"
lists: ## List/read/edit XSOAR lists: make lists ARGS="--list NAME --remove VALUE"
	$(PY) scripts/edit_list.py $(ARGS)

# Where does this string appear in the tenant's *content*? Correlation rules,
# playbooks, automations, lists, jobs, integration instances and lookup rows —
# the question you ask before retuning a rule that names one recipient, since
# the address is usually in the playbook and the list as well. Terms live in a
# YAML file (see searches/group_email.example.yaml), so re-running the same
# search after the change is one command. Read-only; spends no XQL quota.
#   make search TERMS=~/xsiam/searches/group-email-tuning.yaml
#   make search ARGS='-t "person@corp.example.com" --surface playbooks'
#   make search TERMS=... ARGS='--skip lookups'   # the slow surface
TERMS ?=
search: ## Find a string across tenant content: make search TERMS=file.yaml
	$(PY) scripts/find_references.py $(if $(TERMS),--terms $(TERMS),) $(ARGS)

# XQL is the only way to ask most questions of a tenant, including whether a
# dataset is modelled into XDM. Every run reports what it cost.
xql: ## Run XQL: make xql ARGS='-q "dataset = xdr_data | limit 5"'
	$(PY) scripts/run_xql.py $(ARGS)

analyze: ## Profile an alert export offline: make analyze FILE=alerts.tsv
	$(PY) -m alert_analyzer $(FILE) $(ARGS)

# The PDF carries the same hostnames the export does, so it is written outside
# the repository by default (and is git-ignored and blocked by the pre-commit
# guard if it is pointed back in). Treat the output like the input.
report: ## Profile to PDF, outside the repo: make report FILE=alerts.csv PDF=~/xsiam/output/report.pdf
	@mkdir -p $(dir $(PDF))
	$(PY) -m alert_analyzer $(FILE) --pdf $(PDF) $(ARGS)

# Attack Surface Management. `asm-rules` is a free REST call; `asm-alerts` runs
# XQL and is charged by what it scans, which --days decides. Both refuse to
# write inside the repo — an ASM export lists live internet-facing hosts.
asm-rules: ## ASM rule configuration: make asm-rules ARGS="--disabled --out"
	$(PY) -m asm rules $(ARGS)

asm-alerts: ## ASM alerts over a window: make asm-alerts ARGS="--days 30 --trend"
	$(PY) -m asm alerts $(ARGS)

asm-report: ## ASM posture report (rules, tests, issues, services, assets) to HTML + PDF, ~2.7 quota units, ~10 min
	$(PY) scripts/run_report.py reports/asm_attack_surface.yaml --html --pdf --max-panels 40 $(ARGS)

asm-watch: ## ASM issues for the rule ids in reports/asm_watched_rules.yaml (params.rule_ids), HTML + PDF
	$(PY) scripts/run_report.py reports/asm_watched_rules.yaml --html --pdf $(ARGS)

asm-pages: ## ASM ATT&CK coverage + ownership-gaps pages as standalone HTML (~15 quota units): make asm-pages ARGS="--out-dir ~/Downloads"
	$(PY) scripts/asm_pages.py $(ARGS)

pytest: ## Run the local unit tests
	$(VENV)/bin/pytest -q

lint: ## Ruff: lint Python code (naming, unused imports, bugs) — non-mutating
	$(VENV)/bin/ruff check .

format: ## Ruff: auto-fix lint issues AND reformat Python code in place
	$(VENV)/bin/ruff check --fix .
	$(VENV)/bin/ruff format .

check: ## CI gate: lint + format-check + tests + atlas drift, all non-mutating
	$(VENV)/bin/ruff check .
	$(VENV)/bin/ruff format --check .
	$(VENV)/bin/pytest -q
	$(PY) scripts/build_capability_map.py --check

# A report definition is a YAML of XQL panels. The same file renders to HTML
# here and becomes a native XSIAM dashboard via dashboard-from-report, so a
# query is written once and cannot drift between the two.
# `report` was already taken by the alert-analyzer PDF target above.
REVIEW_PAGE ?= $(HOME)/xsiam/output/rule-review.html
review-page: ## Write the correlation-rule review as a browser page, outside the repo: make review-page
	$(PY) scripts/audit_correlation_mappings.py --convention config/correlation_convention.yaml --html $(REVIEW_PAGE) $(ARGS)

# Every correlation rule on PROD and DEV, matched by name: the id on each, and
# whether the query and the alert-field mappings differ. Read-only on both, no
# quota. ARGS="--enabled" keeps rules enabled on at least one tenant.
RULE_COMPARE ?= $(HOME)/xsiam/output/rule-compare.html
rule-compare: ## Compare correlation rules PROD vs DEV as a browser page, outside the repo: make rule-compare
	$(PY) scripts/compare_correlation.py --html $(RULE_COMPARE) $(ARGS)

# PROD is the reference: every rule edited on PROD (audit log), the alert
# fields it maps, and whether DEV's rule of the same name maps each to the same
# column. Read-only, no quota. ARGS="--by-hand --since 2026-09-01 --csv PATH".
MAPPING_CHECK ?= $(HOME)/xsiam/output/mapping-check.html
mapping-check: ## Are PROD-edited rules' alert fields mapped the same on DEV? make mapping-check ARGS="--by-hand"
	$(PY) scripts/check_dev_mappings.py --html $(MAPPING_CHECK) $(ARGS)

# One rule, tested against the tenant's own data: retro-run, a funnel through
# its filters, each condition alone, what the alert carries, the alerts it
# raised. Writes a Markdown report with a verdict, outside the repo. Read-only;
# spends XQL quota — ARGS=--plan prints the queries and runs none.
#   make regression-report RULE=1788 ARGS="--days 30 90"
#   make regression-report RULE=1788 ARGS="--candidate ~/xsiam/new.xql"
regression-report: ## Regression-test a correlation rule and write the report: make regression-report RULE=1788
	$(PY) scripts/regression_report.py $(if $(RULE),--rule $(RULE)) $(ARGS)

# The four things to know before a rule leaves test: who responds, the incident
# type, the playbook that starts on its alerts, and the expected events over 90
# days. One report for all the rules named, with each rule's open items and a
# READY / NOT READY verdict, outside the repo. Read-only; the retro-run spends
# the quota of the rule's own query — ARGS=--no-retro skips it, ARGS=--plan
# prints the queries and runs none.
#   make go-live RULES="690 694"
#   make go-live RULES=694 ARGS="--no-retro"
go-live: ## Go-live check for correlation rules (responder, type, playbook, expected events): make go-live RULES="690 694"
	$(PY) scripts/go_live_check.py $(if $(RULES),--rule $(RULES)) $(ARGS)

# The write path for the audit's "mandatory field … does not exist" warning.
# A dry run until ARGS=--commit; only ever creates a field. The one change it
# makes to an existing one is its display name: ARGS='--rename "Hostname=Host Name"'.
alert-fields: ## Create the mandatory alert fields the tenant lacks: make alert-fields ARGS=--commit
	$(PY) scripts/create_alert_fields.py --convention config/correlation_convention.yaml $(ARGS)

# Is the mandatory list the right list? What tenant-made playbooks and
# automations read, against what enabled rules fill. Rules come from the first
# profile; add the XSOAR tenant the alerts are mirrored to with
#   make field-consumers PROFILES="default xsoar-prod" ARGS=--csv
PROFILES ?= default
field-consumers: ## Which alert fields playbooks/automations read vs. what rules fill
	$(PY) scripts/audit_field_consumers.py $(foreach p,$(PROFILES),--profile $(p)) --convention config/correlation_convention.yaml $(ARGS)

# What the playbooks that ran on each rule's issues read, against what the
# rule maps: the mandatory list is the floor, this is the demand. One XQL
# query (a little quota), then each playbook that ran is read by id.
field-demand: ## Fields the playbooks on each rule's issues read vs. what it maps: make field-demand ARGS="--days 30 --csv ~/xsiam/output/field-demand.csv"
	$(PY) scripts/audit_field_demand.py $(ARGS)

# One alert field, five names: machine name, console name, name key, rule
# key, aliases. A column per extra profile says what that tenant calls it.
ROSETTA ?= $(HOME)/xsiam/output/field_rosetta.csv
field-rosetta: ## Every name an alert field goes by, side by side: make field-rosetta PROFILES="default xsoar-prod"
	$(PY) scripts/field_rosetta.py $(foreach p,$(PROFILES),--profile $(p)) --csv $(ROSETTA) $(ARGS)

# An issue recreated on another tenant through the create-issue route. Dry run
# until ARGS carries --commit; a production-looking target asks for the id.
copy-issue: ## Recreate an issue on another tenant: make copy-issue ARGS="--from xsiam_dev --to default --issue 6056"
	$(PY) scripts/copy_issue.py $(ARGS)

# The workflow page: a ticket walked through "tune a rule" step by step, on
# 127.0.0.1 only. Rule writes go to DEV and are typed back on the page; cases
# are kept under ~/xsiam/output/cases. Ctrl-C stops it.
app: ## Serve the workflow page (tune a rule from a Jira ticket): make app
	$(PY) scripts/workflow_app.py $(ARGS)

xdm-coverage: ## Which datasets are modelled into XDM, and which universal fields fill (spends quota)
	$(PY) scripts/xdm_coverage.py --convention config/correlation_convention.yaml $(ARGS)

# Why are playbooks failing? Runs by final status, task errors grouped with
# the alerts behind them, and where the same task completed instead. Reads
# three datasets by XQL (a little quota); --pdf/--csv write outside the repo.
playbook-failures: ## Why playbooks fail on XSIAM: make playbook-failures ARGS="--days 14 --pdf ~/xsiam/output/pb.pdf"
	$(PY) scripts/audit_playbook_failures.py $(ARGS)

# How big is the context each playbook builds, and what is it made of? Lists
# the issues by XQL (a little quota), then reads each issue's context: one
# request per issue, so --sample on a long window. --csv writes outside the repo.
context-size: ## Context size per issue and playbook: make context-size ARGS="--days 7 --sample 500"
	$(PY) scripts/audit_context_size.py $(ARGS)

# A case that never became a XSOAR incident: its issues, the playbooks on them,
# the star, each XDR fetch instance's window and the pre-process rules that
# drop. One case, or --sweep for every undelivered case over --days. Reads
# XSIAM (a little quota) and XSOAR; writes nothing to either.
trace-case: ## Why a case never reached XSOAR: make trace-case ARGS="--case 475718" or ARGS="--sweep --days 7"
	$(PY) scripts/trace_case.py $(ARGS)

trap-gap: ## Proofpoint TRAP incidents XSIAM saw and XSOAR never fetched, both fetch instances: make trap-gap ARGS="--days 3"
	$(PY) scripts/trap_gap.py $(ARGS)

logs: ## Search tenant logs over a time frame: make logs ARGS="management --since 24h"
	$(PY) scripts/search_logs.py $(ARGS)

xql-report: ## Run a report definition: make xql-report REPORT=reports/x.yaml ARGS=--html
	$(PY) scripts/run_report.py $(REPORT) $(ARGS)

dashboard: ## XSIAM dashboard from a report: make dashboard REPORT=reports/x.yaml
	$(PY) scripts/build_xsiam_dashboard.py $(REPORT) $(ARGS)

# Conversion is offline and free; ARGS=--validate runs each query on the tenant
# to find the ones that convert cleanly and can still never match.
sigma: ## Sigma → XQL: make sigma RULES=path/to/rules ARGS=--validate
	$(PY) scripts/sigma_to_xql.py $(RULES) $(ARGS)

# Scaffold the files of a modeling rule, already consistent with each other.
# Writes into Packs/; nothing is sent to the tenant.
new-modeling-rule: ## Scaffold a modeling rule: make new-modeling-rule ARGS="--pack P --name N --dataset d_raw"
	$(PY) scripts/new_modeling_rule.py $(ARGS)

# Test a correlation rule's query against example logs. Offline by default —
# it cross-checks the fields the query reads against the fields the example
# events actually carry, which is where most rules go wrong and needs no
# tenant. ARGS=--live pushes the events and asserts the results, and needs an
# ingestion token (not the public_api key). See scripts/README.md.
correlation: ## Test correlation rules against example logs: make correlation FIXTURE=path ARGS=--live
	$(PY) scripts/test_correlation.py $(FIXTURE) $(ARGS)

# Change a deployed rule's XQL. Reads the whole rule, edits one key, writes the
# whole rule back — a partial body on an insert-or-update route drops every
# field it omits. Dry run by default: it prints a diff and the exact payload
# and sends nothing without --commit AND an --endpoint confirmed by --probe.
correlation-edit: ## Edit a deployed correlation rule: make correlation-edit ARGS="--rule 227 --show"
	$(PY) scripts/update_correlation.py $(ARGS)

# Which alert-field mappings are rules missing? Learns column -> field from the
# rules that are mapped, proposes additions only, and prints the
# correlation-edit command that applies them. Reads; never writes.
correlation-mappings: ## Audit alert-field mappings: make correlation-mappings ARGS="--rule 565"
	$(PY) scripts/audit_correlation_mappings.py $(ARGS)

# Mapping changes are made in DEV first. This copies the enabled rules a
# reviewed CSV changes from PROD (the default profile) into xsiam_dev, by name,
# so that correlation-edit ARGS="--profile xsiam_dev --csv …" can change them
# there. Dry run until ARGS=--commit; the target has to look like a test tenant.
correlation-sync: ## Copy rules into DEV: make correlation-sync ARGS="--csv path --commit", or ARGS="--all --create-fields --commit" for every rule
	$(PY) scripts/sync_correlation.py $(ARGS)

# Playbooks and automations PROD -> DEV, by id: a dry run compares what runs
# and refuses to replace a copy DEV changed since; --commit backs up and imports.
content-sync: ## Copy playbooks/automations into DEV: make content-sync ARGS="--from-demand ~/xsiam/output/demand-2026-09-23 --commit"
	$(PY) scripts/sync_content.py $(ARGS)

# The PROD -> DEV loop: capture real events from one tenant, replay them into
# another, and diff a rule change over them. Each step is a separate target
# because each reaches a DIFFERENT tenant, and a single target taking both
# profiles is how you push production data back into production.
#
#   XSOAR_PROFILE=prod make capture ARGS="--dataset gcp_audit_raw --minutes 60"
#   XSOAR_PROFILE=dev  make replay  CAPTURE=~/xsiam/captures/x.ndjson
#   XSOAR_PROFILE=dev  make replay  CAPTURE=~/xsiam/captures/x.ndjson ARGS=--commit
#   XSOAR_PROFILE=dev  make rule-diff CAPTURE=~/xsiam/captures/x.ndjson \
#                          ARGS="--before before.xql --after after.xql"
capture: ## Capture a dataset from PROD: make capture ARGS="--dataset X --minutes 60"
	$(PY) scripts/clone_dataset.py capture $(ARGS)

replay: ## Replay a capture into DEV (dry run; add ARGS=--commit): make replay CAPTURE=path
	$(PY) scripts/clone_dataset.py replay $(CAPTURE) $(ARGS)

rule-diff: ## Diff a rule change over replayed events: make rule-diff CAPTURE=path ARGS="--before a.xql --after b.xql"
	$(PY) scripts/clone_dataset.py compare $(CAPTURE) $(ARGS)

# The capability atlas: ~/xsiam/output/atlas.html, built from docs/atlas.yaml plus each
# tool's own --help. The page is generated, so it is not kept in the
# repository; `ui-check` builds it in memory and fails on a malformed sidecar
# or a script without an entry.
.PHONY: ui ui-check
ui: ## Build the atlas page to ~/xsiam/output/atlas.html from docs/atlas.yaml and every tool's --help
	$(PY) scripts/build_capability_map.py

ui-check: ## Fail if the atlas cannot be built, or a script has no entry (writes nothing)
	$(PY) scripts/build_capability_map.py --check

# Packs/ sits at the repository root because that is where demisto-sdk expects
# it: the SDK resolves the content root from git and reads <root>/Packs on
# import. Anywhere else needs a shim, and the shim is the thing that breaks on
# the next SDK release.
validate: ## demisto-sdk validate over ./Packs
	DEMISTO_SDK_IGNORE_CONTENT_WARNING=1 $(VENV)/bin/demisto-sdk validate -i Packs

sdk-lint: ## demisto-sdk lint over ./Packs (spins up its own containers)
	DEMISTO_SDK_IGNORE_CONTENT_WARNING=1 $(VENV)/bin/demisto-sdk lint -i Packs

lock: ## Freeze exact dependency versions to requirements.lock.txt
	$(PIP) freeze > requirements.lock.txt

clean: ## Remove the virtualenv and caches
	rm -rf $(VENV) .pytest_cache .ruff_cache .mypy_cache
	find . -name '__pycache__' -type d -prune -exec rm -rf {} +
