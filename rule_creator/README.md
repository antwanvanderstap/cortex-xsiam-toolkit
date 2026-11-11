# rule_creator

Intake for building **Cortex XSIAM correlation rules** from scratch.

A correlation rule is not just an XQL query. It is a query **plus** the wrapper
that tells XSIAM how to turn result rows into issues — schedule, deduplication,
severity, field mapping, routing. The query is usually the easy part. The
wrapper is where rules fail silently: they fire correctly and produce issues
nobody can action.

This folder holds the intake checklist, and one filled-in intake per rule.

---

## Workflow

```
  1. Copy INTAKE_TEMPLATE.md → <TICKET>_intake.md
  2. Fill sections 1–3 from the ticket / requester
  3. Fill section 2 field inventory from the TENANT, not from memory   ← the blocker
  4. Write + baseline the XQL in Query Builder (30d retro-run)
  5. Fill sections 4–8
  6. Build the rule, promote, validate against section 8
```

Steps 3 and 4 are not optional and not skippable. Everything else can be
iterated after the rule is live; those two cannot.

---

## Section 1 — Detection intent

| Item | Why it's needed |
|---|---|
| The behavior, in one sentence | Forces scope. If it takes a paragraph, it's two rules. |
| What a true positive looks like | Determines whether inventory evidence is enough or you need execution telemetry |
| Who acts on it, and what they do | Decides severity, queue, and whether a playbook is in scope |
| Detection-only, or drives remediation | Remediation rules need higher precision and an approval gate |
| Source ticket / requester | Traceability; also the tie-break when requirements conflict |

**Ask explicitly:** what is the *consequence* of a miss, and of a false positive?
A rule that pages someone at 3am has a different precision bar than one that
files a ticket into a weekly review queue.

---

## Section 2 — Data availability

**This is the number one reason a rule doesn't work.** Dataset and field names
in vendor documentation, blog posts, and prior rule docs are defaults. Your
tenant's names depend on the content pack version and how the collector was
configured.

Do not accept a dataset name from memory or from another document. Confirm it.

```sql
-- 1. What datasets exist
   Settings → Data Sources → Datasets

-- 2. What is actually in one
dataset = <candidate_name> | limit 10

-- 3. What columns exist, with real values
dataset = <candidate_name> | fields * | limit 5

-- 4. Is it normalized into a datamodel, or raw?
datamodel dataset = <candidate_name> | limit 5
```

Record for each source:

| Field | Example |
|---|---|
| Dataset name (confirmed) | `xdr_data` |
| Raw or XDM datamodel | raw |
| Fields used, with real sample values | `agent_hostname = "wks-1234"` |
| Join key to other sources | `lowercase(agent_hostname)` |
| Retention / ingest lag | 30d, ~2 min lag |
| Volume per day | ~4M rows |

**Join keys deserve their own paragraph.** Hostname joins across a CMDB and an
EDR fail constantly — FQDN vs short name, case, trailing domain, stale CMDB
entries. If the enrichment join returns empty, this is nearly always why. Have a
fallback key ready (serial number, MAC, asset ID) before you need it.

---

## Section 3 — Rule mechanics

| Decision | Options | Notes |
|---|---|---|
| **Trigger type** | Real-time / Scheduled | Real-time evaluates on ingest and restricts which XQL stages are allowed — multi-dataset joins and multi-stage aggregation generally are not. Anything with `join` or `union` will need to be scheduled. **Confirm the exact restriction set against your tenant version.** |
| **Schedule** | e.g. every 4h | Scheduled rules only |
| **Lookback window** | e.g. 24h | Must exceed the interval, or you get coverage gaps between runs. Overlap is fine — dedup handles it. |
| **Deduplication key** | e.g. `host + llm_family` | Without this you get one issue per row, per run, forever. Decide this before the rule goes live, not after the queue floods. |
| **Suppression window** | e.g. 7d | How long a repeat hit on the same key stays quiet |
| **Grouping** | per row / aggregated | Does one issue represent one event or one aggregated finding? |

The dedup key is the single most common omission. Write it down.

---

## Section 4 — Issue output

What the analyst actually sees:

- **Name** — static string, or templated from query fields
- **Description** — should say what happened *and* the first triage step
- **Severity** — static, or derived from a query column. If derived, name the
  column explicitly and give the full mapping.
- **Category**
- **MITRE ATT&CK** tactic + technique ID
- **Drill-down query** — the pivot from issue back to raw events. An issue with
  no drill-down forces the analyst to rebuild your query by hand.

---

## Section 5 — Field mapping

The rule maps output columns onto XSIAM alert fields — host, user, process,
source IP, file hash, and so on.

Skip this and the issue still gets created, but it carries no entities. It will
not correlate with other alerts, will not populate incident context, and any
playbook attached to it has nothing to read. The rule looks like it works.

Provide the mapping explicitly:

| Query output column | XSIAM alert field |
|---|---|
| `host_key` | Host Name |
| `actor_effective_username` | User Name |
| `image_paths` | File Path |
| … | … |

Anything the downstream playbook reads **must** appear in this table.

---

## Section 6 — Exclusions

- **Approved-exception source** — lookup dataset, static list, or CMDB
  attribute. Name it, and give its schema.
- **Expiry** — exceptions without an expiry date are permanent by accident.
  Include an `expires_time` column and filter on it.
- **Known-benign populations** to carve out up front — dev/test estates,
  specific teams, service accounts, scanner hosts.

Stand the exception list up **before** the rule goes live. Retrofitting it after
the queue is full means triaging noise you already knew was noise.

---

## Section 7 — Routing and downstream

- Assignment queue (and whether *only* that queue — some requirements explicitly
  forbid user-facing notification)
- Notification policy
- Playbook to trigger, and every field it needs present on the issue
  (cross-check against section 5)
- Approval gate: which severities auto-remediate, which need a human

---

## Section 8 — Validation

**Before promoting**
- Retro-run at 30d and baseline the volume. If it returns thousands of rows,
  the rule is not ready regardless of how correct the logic is.
- List the expected noise sources and confirm each is excluded or accepted.
- Put the query through [`test_correlation.py`](../scripts/test_correlation.py)
  with example logs — offline it cross-checks every field the query reads
  against fields the events actually carry, which is the section 2 failure
  caught before it costs a tenant round trip. See
  [`fixtures/`](fixtures/) for the format.
- Run [`regression_report.py`](../scripts/regression_report.py) on the rule
  (`make regression-report RULE=<id>`, or `--candidate draft.xql` before it is
  on the tenant). It does the retro-run and the baseline above, tests each
  filter condition alone, checks what the alert would carry, and writes the
  report that goes to the requester and to the team that triages the alerts.

**Acceptance criteria** — write these as pass/fail, not aspirations:
- A controlled reproduction of the behavior fires the rule within one cycle
- Enrichment populates owner / support group on ≥ N% of findings
- A host with a valid unexpired exception produces zero issues
- The playbook completes and closes the issue with per-instance status
- Zero issues delivered outside the intended queue

**Post-remediation validation** — if the rule drives remediation, define what
proves it worked. Re-running the detection query filtered to that host and
getting an empty result is the usual answer, but watch for residue the uninstall
doesn't remove (caches, model blobs, config directories) that will re-trip the
rule on the next scan.

---

## Handling source material

Screenshots of tickets, dashboards, and tenant configuration go through the
scrubber in [`../xql_creator/`](../xql_creator/) before any of it is sent to a
third-party API. OCR and redaction are local; only tokenized text is
transmitted. Default to `--dry-run` until the policy denylist is tuned.

Bear in mind what the scrubber cannot fix: the *shape* of a problem can identify
an organization even with every proper noun removed. That is a judgment call
about what to send, not a redaction setting.

---

## Minimum viable intake

If you can only get four things before starting:

1. The requirement, scrubbed
2. `dataset = <candidate> | limit 5` output for every source dataset — real
   field names, real values
3. Real-time or scheduled, and the deduplication key
4. Severity logic and the destination queue

That is enough to produce a rule worth reviewing. Anything less produces a
plausible-looking query built on guessed field names, which is worse than
nothing because it looks finished.
