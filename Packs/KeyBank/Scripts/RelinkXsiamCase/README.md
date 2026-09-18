# RelinkXsiamCase

Unlink an XSOAR case from its XSIAM incident, rerun the case's playbook, and
confirm the incident is starred again. One command, three steps, because the
three only work as a set.

## Why a plain rerun is not enough

The link between the platforms is one custom field on each side:

| Side | Field | Written by |
|---|---|---|
| XSOAR case | `xsiamparentincident` | the incoming mapper at fetch time |
| XSIAM incident | `xsoarid` | the *Key - XSIAM Incident Tagging* sub-playbook, through `Core REST API_XSIAM` |

When `xsoarid` lands, a XSIAM-side playbook stars the incident and records a
`Star` claim for `INCIDENT-<id>` in the incident's `actionledger` field. The
claim is a once-only guard. Rerun the XSOAR playbook without clearing it and the
tagging step rewrites `xsoarid`, but the XSIAM side sees an incident it has
already claimed and does nothing. That is the "unlink" part: blank `xsoarid` and
drop the claim, so the rerun is a first contact again.

## Usage

Always dry-run first. It reads both sides, prints what it would send, and sends
nothing:

```
!RelinkXsiamCase xsiam_incident_id=470442 dry_run=true
```

Then the real thing, waiting up to two minutes for the star to reappear:

```
!RelinkXsiamCase xsiam_incident_id=470442 wait=120
```

From a layout button on the case itself, with no arguments, it reads the XSIAM
incident id from the case's own `xsiamparentincident` field.

Unlink only, no rerun, for when the playbook will be started by hand:

```
!RelinkXsiamCase xsiam_incident_id=470442 rerun=false
```

## What each step does

1. **read** shows the pair it resolved: case id, type, status and last playbook
   run status on the XSOAR side; `xsoarid` and `starred` on the XSIAM side.
2. **unlink** posts one `update_incident` to XSIAM with `xsoarid` blanked and
   the `Star` claim for this incident removed from `actionledger`. Other claims
   in the ledger are kept. `actionledgerdisplay` is blanked too, since it is a
   rendering of the ledger and the XSIAM side regenerates it on the next claim.
   If neither is set, the step reports that and sends nothing.
3. **reopen** runs `reopenInvestigation` when the case is closed. A playbook
   cannot run on a closed investigation.
4. **rerun** posts to `/xsoar/inv-playbook/new/<playbook>/<case>` through the
   `Core REST API_instance_1` instance, the route the Troubleshoot content pack
   uses for the same purpose. The playbook is the one already attached to the
   case unless `playbook` overrides it.
5. **confirm** polls the XSIAM incident every ten seconds for up to `wait`
   seconds and reports the final `xsoarid` and `starred`.

## Things to know before pressing the button

- **A rerun replays side effects.** The HPAM playbook sends email to the user
  and can page CSCD. That is what a rerun is for, but it is not undoable.
- **The script holds no credentials.** Both writes go through Core REST API
  instances the tenant already has. Point `xsiam_instance` and `xsoar_instance`
  elsewhere on Dev.
- **`update_incident` accepts custom fields in `update_data`.** That is how the
  tagging playbook sets `xsoarid` today. Clearing with an empty string is the
  same call in the other direction; the API's reply is printed in the step
  result so a refusal is visible rather than silent.
- **Where this came from.** On 2026-09-16 the *Cortex XDR - Prod Correlation
  Rules* instance stopped mapping alert-level fields into new cases, their
  playbooks errored, and the cases needed to be re-processed once the mapper
  was fixed. This is the re-processing step.
