# GetParentCaseContext

Pull context from an issue's parent case, from a script running on the issue.

## Why this exists

An issue and its case are separate objects, each with its own context. A script
started from an issue — layout button, field-change trigger, playbook task — is
bound to the issue, so `demisto.context()` returns the *issue's* context.
Whatever the case's playbook enriched (the case-level indicators, the ticket it
opened, the asset lookup it did once for all its issues) is not there.

The server command `getContext` reads any object's context by id, so the whole
job is: find the parent case id, then `getContext` on it.

```python
res = demisto.executeCommand("getContext", {"id": case_id})
case_context = res[0]["Contents"]["context"]
```

That is the same mechanism the stock `GetByIncidentId` script uses; this one
adds the parent-case lookup and does not hard-fail on tenants that name the
field differently.

## Resolving the parent case id

In order:

1. the `case_id` argument, if given;
2. the issue object itself — `caseid`, `caseId`, `case_id`, `parentCaseId`,
   `parentIncidentId`, checked at the top level and under `CustomFields`;
3. `core-get-issues issue_id=<id>`, whose `case_ids` output links an issue to
   its case. Needs the **Cortex Platform - Core** integration enabled.

If none of them answer, run `!GetParentCaseContext debug=true` on an issue you
know is in a case. It prints the issue's fields, so you can see what the case id
is called on your tenant and add it to `CASE_ID_KEYS` in the script.

## Usage

Whole case context into `ParentCase`:

```
!GetParentCaseContext
```

One branch of it, under a name of your choosing:

```
!GetParentCaseContext get_key=AWS.EC2.Instances set_key=CaseInstances
```

Then the issue's playbook reads `${CaseInstances}` as if it had produced it.

## Notes

- **Context, not fields.** `getContext` returns the case's *context*, not its
  fields. For case fields — name, severity, owner, custom fields — use
  `!SearchIncidentsV2 id=<case_id>` or `!core-get-cases case_id_list=<case_id>`.
- **Direction.** This reads. To write into the parent instead, `SetByIncidentId`
  takes the same kind of id.
- **Timing.** The case context is read at the moment the script runs. An issue
  playbook that starts before the case playbook has enriched anything will copy
  an empty context — gate it on a case field, or run it from the case side.
- No `dockerimage` is pinned, so the script runs on the server's default
  python3 image.
