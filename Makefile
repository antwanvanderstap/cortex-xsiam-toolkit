# Convenience targets. Everything runs in the local virtualenv created by
# `make venv`; nothing here needs Docker.
.DEFAULT_GOAL := help

VENV   := .venv
PY     := $(VENV)/bin/python
PIP    := $(VENV)/bin/pip
# demisto-sdk supports Python <= 3.11. Point this at any 3.11 interpreter you
# have (pyenv, Homebrew, python.org) if `python3.11` is not on PATH.
PYTHON ?= python3.11
# `make test` takes no connection flags — proxy and TLS settings live in
# ~/.xsoar/credentials.yaml. To use a different tenant:
#   XSOAR_PROFILE=prod make test
ARGS ?=

# The export to profile with `make analyze`.
FILE ?= alert_analyzer/sample_alerts.tsv
# Where `make report` writes its PDF.
PDF ?= alert_profile.pdf

.PHONY: help venv bootstrap hooks whoami test diagnose-proxy compare-hosts lookups xql new-modeling-rule lab analyze report pytest lint format check validate sdk-lint lock clean

help: ## Show this help
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) \
		| awk 'BEGIN{FS=":.*?## "}{printf "  \033[36m%-12s\033[0m %s\n", $$1, $$2}'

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

# XQL is the only way to ask most questions of a tenant, including whether a
# dataset is modelled into XDM. Every run reports what it cost.
xql: ## Run XQL: make xql ARGS='-q "dataset = xdr_data | limit 5"'
	$(PY) scripts/run_xql.py $(ARGS)

# A stand-in tenant for testing the connection path, including its failure
# modes. See lab/README.md; certificates come from lab/make_certs.sh.
lab: ## Run the lab XSIAM tenant (TLS if lab/certs exists)
	@if [ -f lab/certs/server.pem ]; then \
		$(PY) lab/mock_xsiam.py --cert lab/certs/server.pem --key lab/certs/server.key $(ARGS); \
	else \
		echo "no certs — run ./lab/make_certs.sh <host> first, or serving plain HTTP"; \
		$(PY) lab/mock_xsiam.py $(ARGS); \
	fi

analyze: ## Profile an alert export offline: make analyze FILE=alerts.tsv
	$(PY) -m alert_analyzer $(FILE) $(ARGS)

# The PDF carries the same hostnames the export does, so PDF is git-ignored and
# blocked by the pre-commit guard. Treat the output like the input.
report: ## Profile to PDF: make report FILE=alerts.csv PDF=report.pdf
	$(PY) -m alert_analyzer $(FILE) --pdf $(PDF) $(ARGS)

pytest: ## Run the local unit tests
	$(VENV)/bin/pytest -q

lint: ## Ruff: lint Python code (naming, unused imports, bugs) — non-mutating
	$(VENV)/bin/ruff check .

format: ## Ruff: auto-fix lint issues AND reformat Python code in place
	$(VENV)/bin/ruff check --fix .
	$(VENV)/bin/ruff format .

check: ## CI gate: lint + format-check + tests, all non-mutating (fails on drift)
	$(VENV)/bin/ruff check .
	$(VENV)/bin/ruff format --check .
	$(VENV)/bin/pytest -q

# Scaffold the three files of a modeling rule, already consistent with each
# other. Writes into content/; nothing is sent to the tenant.
new-modeling-rule: ## Scaffold a modeling rule: make new-modeling-rule ARGS="--pack P --name N --dataset d_raw"
	$(PY) scripts/new_modeling_rule.py $(ARGS)

# demisto-sdk >= 1.39 resolves the content root from git and crashes on import
# if <repo-root>/Packs is absent — before it looks at -i, so the crash happens
# whatever you point it at. Packs live under content/ here, so the root symlink
# is created for the run and removed after, including on failure. It is
# .gitignored; a real Packs/ at the root is left alone rather than clobbered.
validate: ## demisto-sdk validate over ./content packs
	@set -e; \
	if [ -e Packs ] && [ ! -L Packs ]; then \
		echo "✗ a real Packs/ exists at the repo root — move it, or validate by hand"; \
		exit 1; \
	fi; \
	ln -sfn content/Packs Packs; \
	trap 'rm -f Packs' EXIT; \
	DEMISTO_SDK_IGNORE_CONTENT_WARNING=1 $(VENV)/bin/demisto-sdk validate -i content

sdk-lint: ## demisto-sdk lint over ./content packs (spins up its own containers)
	$(VENV)/bin/demisto-sdk lint -i content

lock: ## Freeze exact dependency versions to requirements.lock.txt
	$(PIP) freeze > requirements.lock.txt

clean: ## Remove the virtualenv and caches
	rm -rf $(VENV) .pytest_cache .ruff_cache .mypy_cache
	find . -name '__pycache__' -type d -prune -exec rm -rf {} +
