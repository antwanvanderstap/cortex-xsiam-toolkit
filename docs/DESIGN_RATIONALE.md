# Why this exists

**Claim:** the bottleneck in provisioning XSIAM correlation rules is not query
authoring. It is everything wrapped around the query — and that wrapper is
exactly what a console-driven manual process cannot review, test, or evidence.

---

## 1. Rules fail silently

A correlation rule that is *wrong* is obvious — it returns nothing, or it
errors. A correlation rule that is *incomplete* looks identical to one that
works. It fires, it creates issues, dashboards show green. The defect surfaces
weeks later in analyst workload or in a missed detection.

These are the recurring modes, each covered in more detail in
[`../rule_creator/README.md`](../rule_creator/README.md):

| Failure | Symptom in production | Why manual review misses it |
|---|---|---|
| No deduplication key | One issue per row, per run, forever — queue floods | The rule works correctly in a test with 3 rows |
| No field mapping | Issue carries no entities; won't correlate; attached playbook reads nothing | The issue *is* created. It looks finished. |
| Dataset / field names taken from docs or memory | Query is syntactically valid, semantically wrong | Names differ by content-pack version and collector config; nobody re-checks |
| Join key mismatch (FQDN vs short name, case, stale CMDB) | Enrichment silently returns empty | Requires measuring hit rate, which nobody does by hand |
| Exceptions with no expiry | Permanent-by-accident suppression; coverage decays invisibly | No artifact records that an exception was ever meant to be temporary |
| No retro-run baseline | Volume surprise on promotion | Baselining is a discipline, not a UI step |
| No drill-down query | Analyst rebuilds the query by hand on every triage | Invisible until someone is on-call at 3am |

The common thread: **every one of these is a decision that was never written
down.** Not a bug in a query. In a console workflow there is no artifact where
the decision could have been recorded, so there is nothing for a second engineer
to review and nothing for an auditor to inspect.

That is the gap this repo closes. The API access is a means; the reviewable
artifact is the point.

---

## 2. What each component does about it

| Component | Addresses |
|---|---|
| [`rule_creator/INTAKE_TEMPLATE.md`](../rule_creator/INTAKE_TEMPLATE.md) | Forces dedup key, field mapping, exclusion expiry, routing and pass/fail acceptance criteria to be *written down before build*. Converts tribal knowledge into a checklist a junior engineer can execute. |
| [`src/xsoar_dev/`](../src/xsoar_dev/) | Programmatic tenant access — makes rule state readable, diffable and assertable instead of screenshot-verified. Foundation for CI. |
| [`xql_creator/`](../xql_creator/) | Makes AI assistance *auditable* rather than ad hoc. Fail-closed redaction plus an append-only log of what left the machine. |
| Credential handling ([`config.py`](../src/xsoar_dev/config.py)) | Secrets in `~/.xsoar/`, never in the repo. Directly evidenceable in an access review. |

### The regulated-environment argument

In a regulated environment the strongest case is not speed, it is **evidence**.
A rule defined in git answers, without anyone reconstructing it from memory:

- Who wrote it, who reviewed it, when it was promoted
- What the detection intent was, in the author's own words
- What was deliberately excluded, and on whose authority
- What the acceptance criteria were, and whether they passed

A rule built by clicking through a console answers none of these six months
later. That is a change-management and audit-readiness gap.

---

## 3. Objections

### "Why not just use the console?"

The console remains the right tool for exploration, baselining and one-off
investigation — nothing here replaces Query Builder, and step 4 of the intake
workflow explicitly sends you there.

The console is the wrong system of record. It offers no diff, no peer review
before production, no rollback to a known-good version, no way to ask "what
changed between the week detections were fine and the week they weren't," and no
way to apply one fix across thirty rules. Those are not conveniences; they are
the difference between a rule estate you can reason about and one you cannot.

The honest cost: two systems, and drift between them if rules are edited in the
console without being reflected back. That risk is real and must be managed by
convention until programmatic deployment exists.

### "This sends our data to a third-party AI"

Take this objection seriously; it is the one most likely to be correct.

What [`xql_creator/`](../xql_creator/) actually does: OCR runs on-device, images
are deleted immediately and never transmitted, redaction is layered, and
`verify()` re-scans the finished payload under aggressive normalization — case
folded, unicode-decomposed, punctuation stripped — so spaced, hyphenated and
dotted variants of a denylisted term all still match. If anything survives, **it
raises and nothing is sent.** There is no warn-and-continue path. A human gate
prints the exact bytes and waits for confirmation. The audit log records SHA-256
of every transmitted payload with no plaintext.

Two things this explicitly does **not** solve, both stated in that component's
own [README](../xql_creator/README.md) rather than discovered in review:

1. **Semantic fingerprinting.** A description of the environment narrows the
   field to a handful of organizations with every proper noun removed. Token
   substitution cannot fix this. The only control is not sending it.
2. **Authorization.** Redaction reduces *what* is disclosed; it does not make
   the disclosure approved. Organizational terms on third-party AI usually turn
   on whether a tool is sanctioned, not on payload hygiene.

Treat `xql_creator/` as defense in depth behind an approved enterprise route,
not as a substitute for that approval.

### "Who maintains this? It's another tool to own"

Fair. The ongoing cost, stated honestly:

| Item | Cadence | Effort |
|---|---|---|
| `demisto-sdk` version bumps | Quarterly | ~30 min |
| Intake template evolution | As failure modes are discovered | Amortized; this is the artifact that improves |
| `xql_creator` policy denylist tuning | Front-loaded, then rare | ~1 day initially |

The mitigating fact: the highest-value component, the intake template, is a
**markdown file with no runtime and no dependencies**. If every other piece were
abandoned tomorrow, it would keep working.

Any real deployment needs a named owner. Unowned internal tooling decays, and
pretending otherwise would be dishonest.

### "The team won't adopt it — git, CLI, process"

The adoption path is designed so value arrives before the tooling does. Phases 0
and 1 require no git literacy and no API access:

| Phase | What | Prerequisites | Value delivered |
|---|---|---|---|
| **0** | Use `INTAKE_TEMPLATE.md` for the next rule. Fill it in any editor. | None | Dedup key and field mapping stop being forgotten — the two costliest failures |
| **1** | `cli whoami` / `cli test` against a read-only key | Python | Confidence that API access works at all |
| **2** | Completed intakes committed to git; rules peer-reviewed as diffs | Git basics | Reviewable, auditable rule estate |
| **3** | `make validate` in CI on content packs | CI runner | Automated QA gate |
| **4** | Programmatic rule deployment | Phase 3 + build-out | Full provisioning automation |

Phase 0 is a single markdown file and captures a disproportionate share of the
benefit. If adoption stalls there, the effort was still worth it. Each later
phase is independently abandonable without losing the earlier ones.

---

## 4. Current scope

Do not adopt this believing it automates rule provisioning today. It does not —
see the scope section of the [root README](../README.md). This delivers process
discipline plus the foundation for automation, not the automation itself.

---

## Appendix: quantifying the case

The argument above is deliberately qualitative because this repo carries no
baseline measurements. If you want numbers for a stakeholder audience, these are
the ones worth collecting — from your own history, not estimated:

| Metric | Today | Target | How to measure |
|---|---|---|---|
| Rules promoted per quarter | | | Tenant audit log |
| Rules later amended for missing dedup / field mapping | | | Rule change history |
| Median analyst issues per rule per week | | | Issue volume by rule |
| Time from ticket to promoted rule | | | Ticket timestamps |
| Rules with documented acceptance criteria | ~0 | 100% | Count of completed intakes |

The last row is the one that changes fastest and is entirely within your control.
