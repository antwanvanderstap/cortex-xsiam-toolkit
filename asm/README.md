# asm

The Cortex XSIAM **Attack Surface Management** module, from the API: what it is
configured to look for, and what it has actually found.

```bash
python -m asm rules                     # what ASM is configured to look for
python -m asm alerts --days 365         # what it found, grouped by rule
```

Two questions, two very different API surfaces:

| | Where it comes from | Cost |
|---|---|---|
| **Configuration** — the attack surface rules, their priority, and whether each is on | REST: `/public_api/v1/get_attack_surface_rules/` | free |
| **Findings** — the alerts those rules raised | XQL over the `alerts` dataset | charged by what it scans |

They join on one field: an alert's `rule_id` **is** a rule's
`attack_surface_rule_id`. `--with-rules` does that join, which is the only way
to see the two halves together — which rules earn their place, and which fired
historically and have since been switched off.

**`rule_id` only exists from January 2026.** Measured over a 365-day window on
this tenant: every month to 2025-12 carries none, 2026-01 carries both, 2026-02
onward carries it throughout — leaving 16,702 of 32,400 alerts (51.5%) that
`--with-rules` alone drops from the join without saying so. `--by-name` matches
those on the issue type in their `alert_name`, taking the join from 48.5% of
alerts to 94%:

```
python -m asm alerts --by-name --with-rules --limit 5000

  join coverage (alerts):
    by rule_id     15,698  (48.5%)
    by name        14,741  (45.5%)
    unmatched       1,961  ( 6.1%)
```

The fallback is an inference, not the tenant's own link, so it is reported
separately and never guesses. Names are normalised for the mechanical
differences only — case, punctuation, a trailing "Header", a parenthesised
version — so `Missing X-Frame-Options` matches the rule `Missing X-Frame-Options
Header` and `Insecure OpenSSH (10.0p2)` matches `Insecure OpenSSH`. Genuinely
different wording is left unmatched rather than guessed at: `Certificate with
Wildcard Domain` is not joined to the rule `Wildcard Certificate`, and any
normalised name that two rules share is dropped as ambiguous.

The 6% remainder is mostly certificate findings, whose `alert_name` carries the
subject rather than an issue type (`www.example.com will expire on 2026-02-09`).
Every row carries `matched_by` — `rule_id`, `name`, or empty — so an unmatched
alert is visible in the output rather than missing from it.

Raise `--limit` when you use `--by-name`: grouping by issue type produces ~2,200
groups on this tenant against the default 1,000, and a summary that lands
exactly on its own limit now says so rather than reading as a complete total.

---

## The report and the dashboard

[`../reports/asm_attack_surface.yaml`](../reports/asm_attack_surface.yaml) puts
both halves on one page — rule posture from the API, findings from XQL, plus the
`external_services` and `asset_inventory` datasets ASM feeds:

```bash
make asm-report                 # HTML to ~/xsiam/output, ~2.7 quota units
make dashboard REPORT=reports/asm_attack_surface.yaml ARGS=--force   # native XSIAM content
```

The seven `api:` panels (rule posture, High-priority rules Off, the attack
surface test catalogue by severity, tests switched off, tests that confirmed a
service, testing coverage of the estate, services with a confirmed CVE) only
exist in the HTML; the native dashboard carries the 22 XQL panels.

### A watchlist of rules

[`../reports/asm_watched_rules.yaml`](../reports/asm_watched_rules.yaml) shows
the issues for a chosen set of rule ids — open, by status, by host, by age, per
week, plus the issues themselves — and checks each id against the catalogue so
a typo reads "(not in the catalogue)" instead of matching nothing. The list is
`params.rule_ids`, written once; the rule id is the CamelCase of the rule name
(`VPN Device` → `VpnDevice`), which `python -m asm rules --out` exports.

```bash
make asm-watch                                      # HTML + PDF
make dashboard REPORT=reports/asm_watched_rules.yaml ARGS=--force
```

## `tests` — Attack Surface Testing

Attack Surface Testing (Rules → Vulnerability Testing in the console) runs benign
exploits against directly-discovered services to *confirm* a CVE rather than
infer it from a banner. It is REST only — no dataset carries it:

| | Endpoint | Fields |
|---|---|---|
| The catalogue | `/public_api/v1/assets/get_vulnerability_tests/` | name, `vulnerability_ids`, `severity_score`, `epss_score`, `status` ENABLED/DISABLED, `count_vulnerable_services`, `intrusive_level` |
| Per-service results | `/public_api/v1/assets/get_external_services/` | `vulnerability_test_status`, `vulnerability_test_results`, `confirmed_vulnerable_cve_ids`, `confirmed_not_vulnerable_cve_ids` |

The `external_services` XQL dataset has the *inferred* CVEs (`asm_cves`,
`asm_va_score`), which is a different claim, and the report shows both side by
side for that reason.

Both endpoints cap a page at 500 and have no unique sort field, so consecutive
pages overlap on ties (measured: 459 test records for 432 tests; 5,754 service
records for 5,060 services). [`tests.py`](tests.py) fetches the catalogue in one
page and asserts distinct ids, and pulls services by bisecting `first_observed`
windows until each fits in one page — no page boundary, no overlap.

Testing only runs after someone accepts the EULA and selects targets under
Rules → Vulnerability Testing. Until then every service reads `not tested`,
which the coverage panel shows rather than hides.

## `rules` — the configuration

```bash
python -m asm rules                          # posture summary
python -m asm rules --disabled               # every rule that is switched off
python -m asm rules --out                    # snapshot JSON + CSV → ~/xsiam/output
python -m asm rules --diff OLD.json NEW.json # what changed between snapshots
```

```
ASM attack surface rules
────────────────────────────────────────────────────────
  total          : 1,281
  enabled        : On 1,050, Off 231
  priority       : Medium 548, Low 428, High 305
  customised     : 0
                   ↳ no rule has ever been changed on this tenant, so
                     every on/off state is the vendor default, not a
                     decision anyone here made.

  High-priority rules currently Off: 29
    – …
```

`customised` counts rules with a `modified_by` set. Zero means nobody has tuned
the module — worth knowing before anyone presents the rule set as a considered
posture, because it is the shipped default.

### Snapshot and diff

Palo Alto ships rule content updates continuously, so "did our posture change,
and did *we* change it?" is a question only two snapshots can answer. `--out`
writes one; `--diff` compares two and reports rules added, removed, and — the
reason it exists — the ones whose `enabled_status` or `priority` moved.

```
Changed (1)
    MongoDB Atlas  enabled_status: Off → On
```

There is no API to read the **seeds** (domains, ASNs, CIDRs, cloud connectors)
that define what ASM attributes to you. Snapshotting the rule set and the
attributed ranges is the closest available substitute: you get change detection
on the outcome even though the input is UI-only.

## `alerts` — the findings

```bash
python -m asm alerts                         # last 365 days, by rule and severity
python -m asm alerts --days 30 --trend       # volume per month
python -m asm alerts --severity HIGH --unresolved
python -m asm alerts --list --limit 200 --out
python -m asm alerts --with-rules            # join counts to the rule config
python -m asm alerts --dry-run               # print the XQL, run nothing
```

| Flag | Effect |
|---|---|
| `--days N` | window, default 365 — the main driver of query cost |
| `--by A,B` | grouping columns for the summary (default `rule_id,severity`) |
| `--list` | the alerts themselves instead of counts |
| `--trend` | volume bucketed by month |
| `--with-rules` | annotate per-rule counts with priority and on/off state |
| `--by-name` | also join the alerts that carry no `rule_id` (see below) |
| `--severity`, `--rule-id`, `--name-contains`, `--unresolved` | narrow the set |
| `--limit`, `--wait` | rows to fetch; seconds to wait for the query |
| `--dry-run` | print the XQL and stop |

Every run prints what it cost and what quota is left. A 365-day scan of
`alerts` is not free — use `--dry-run` while you are still shaping the query,
and `--days 30` while you are checking that it returns what you expect.

---

## Three traps this package exists to avoid

**1. `alert_source` is an enum, not a string.** It *renders* as `ASM` and
compares as nothing:

```
filter alert_source = "ASM"        → 0 rows, silently
filter alert_source contains "ASM" → 0 rows, silently
filter alert_source = ENUM.ASM     → every ASM alert
```

All three are accepted by the tenant and all three cost quota. Two of them
return an empty result that reads exactly like "we have no ASM alerts". Same
for `severity`. Filters here are built by `asm_filter()` and
`severity_filter()` for that reason, and the tests assert on the `ENUM.` form.

**2. The rules endpoint has no stable ordering.** Paged without an explicit
sort, consecutive pages overlap — measured on a live tenant, page 1 and page 2
of a 1,281-rule catalogue shared 60 of their 100 rows. The pull still stops at
`total_count` and still looks complete, but it holds duplicates in place of
rules it never fetched: 1,281 records covering 681 distinct rules. Every count
derived from it is wrong and nothing says so.

`fetch_rules()` always sends the sort, and then asserts it got as many distinct
rule ids as records — so if the endpoint's behaviour changes, the pull raises
`RulePagingError` instead of quietly under-reporting.

**3. `f5_asm_raw` is not this ASM.** The tenant also carries `f5_asm_raw` and
`f5_asm_v2_raw` — F5 Application Security Manager, a web application firewall,
unrelated to Cortex ASM and holding hundreds of millions of events. Nothing
here queries by dataset name, so a name match cannot wander into it.

## Output safety

An ASM export is an inventory of the organisation's internet-facing estate:
hostnames, certificate subjects, public IPs, and the exposures on them. It is
the single most useful file in this toolkit to an attacker.

`--out` therefore refuses any path inside the working tree, and a bare `--out`
writes to `~/xsiam/output` — directory `0700`, files `0600`. The check runs
*before* the API call, so a rejected path costs a syscall rather than a 365-day
scan. This matches [`scripts/pull_lookups.py`](../scripts/pull_lookups.py); the
`.gitignore` rules and the [pre-commit guard](../.githooks/pre-commit) are the
layers behind it.

## Requirements

The ASM add-on licence, **and** an API key whose role grants the ASM endpoints —
a key that works fine for alerts returns `403` here. ASM is bundled in XSIAM
Premium; other XSIAM licences and Cortex XDR 5.x need the add-on.

No dependencies beyond the toolkit's own: `rules` uses
[`CortexClient`](../src/xsoar_dev/client.py), `alerts` uses
[`run_query`](../src/xsoar_dev/xql.py), which already owns the submit/poll loop
and the cost accounting.

## Layout

| File | Role |
|---|---|
| [`rules.py`](rules.py) | the rule catalogue: paged fetch, summary, snapshot diff |
| [`alerts.py`](alerts.py) | XQL query builders, the ASM filter, the rule join |
| [`tests.py`](tests.py) | Attack Surface Testing: the test catalogue and per-service results, REST only |
| [`output.py`](output.py) | where output may land, and the permissions it lands with |
| [`cli.py`](cli.py) | argument parsing, text rendering, exit codes |
| [`test_asm.py`](test_asm.py) | offline tests — no tenant, no key, nothing skipped |

## What it does not do

- **No writes.** Everything is read-only. Enabling a rule is a UI action; this
  tells you which ones to consider and records what you had before.
- **No seeds or attribution config.** Not exposed by the API — see above.
- **No asset inventory.** `get_assets_internet_exposure`,
  `get_external_services` and the range/website endpoints are live on the
  tenant and not wrapped here yet; they answer "what do we have exposed",
  which is a larger pull than "what did ASM flag".
- **No interpretation.** It reports that 29 High-priority rules are off. Whether
  each *should* be on is a judgement about your estate, not one the tool makes.
