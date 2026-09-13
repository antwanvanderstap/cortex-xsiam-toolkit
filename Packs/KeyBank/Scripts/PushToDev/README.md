# PushToDev

Copy issues and cases from this tenant into a Dev tenant.

## Why this is not the XSOAR script

In XSOAR the export is a round-trip. `POST /incident` with the incident JSON
creates that incident on the far side, every field intact, and the object you
get back is the same kind of object you sent.

XSIAM has no matching route. **An issue is an alert**, and the only supported
way to make an alert is to ingest one — so what lands on Dev is a *replica*: a
new object, with a new id, built from the prod issue's fields. Nothing here can
change that; it is the shape of the platform.

What *is* a choice is which fidelity you give up, and that is why the route is an
argument:

| `issue_route` | Creates on Dev | Keeps | Loses |
|---|---|---|---|
| `insert_parsed_alerts` (default) | a genuine **issue** | the ten fields the ingestion schema accepts | everything else, unless carried separately |
| `xsoar_incident` | a **case** | every field, in `CustomFields` | the object type — an issue arrives as a case |

Pick the first when the point is to exercise Dev content: the replica goes
through Dev's own grouping and correlation rules like any other alert. Pick the
second when field fidelity matters more than the object being a real issue.

## Setting it up

1. **Configure a Core REST API instance against Dev.**
   Settings → Integrations → *Core REST API* → add an instance. Untick the
   option that points it at the local tenant, and give it the **Dev** tenant's
   URL, API key and key id. Name it something unmistakable — `CoreRESTAPI_DEV`.

   The instance is the only thing that knows Dev's credentials. This script
   holds none, and cannot be pointed at another tenant by editing an argument.

2. **Probe it**, before anyone relies on a route:

   ```
   !PushToDev instance=CoreRESTAPI_DEV probe=true
   ```

   This creates nothing, and that constraint shapes what it can ask. Reads are
   probed directly; `insert_parsed_alerts` is sent an **empty** alert list, so
   the route has to exist to accept it and zero alerts are created; and the two
   XSOAR write routes are not called at all — a read on the same surface stands
   in for them, because the real question is whether that surface exists on this
   platform version. Probing them directly would leave a blank case or an orphan
   entry on Dev every time somebody checked their wiring.

   Read the result carefully: a route the platform version does not have answers
   with a gateway **500**, not a 404, so "ABSENT or erroring" is the honest
   verdict and the raw status is printed beside it. This pack has been here
   before — see the note on the content API in the
   [pack README](../../README.md#deploying).

3. **Dry-run the arguments you intend to use:**

   ```
   !PushToDev instance=CoreRESTAPI_DEV dry_run=true
   ```

## Usage

The issue you are looking at, as a real issue on Dev:

```
!PushToDev instance=CoreRESTAPI_DEV
```

A case, its member issues, and the context and war room of each:

```
!PushToDev instance=CoreRESTAPI_DEV \
    include=case,related_issues,context,warroom \
    issue_route=xsoar_incident
```

Specific issues, with two fields stripped on the way out:

```
!PushToDev instance=CoreRESTAPI_DEV issue_id=8801,8802,8803 redact=user_email,host_name
```

With neither `issue_id` nor `case_id`, the script pushes whatever it is running
on — read as a case when `case` is in `include`, as an issue otherwise. That is
what makes a single layout button work on both object types.

## The guard

Before the first push of a run, the script asks the target for the *source
object's own id* and compares name and timestamp. Only the tenant the object
came from can answer with a match — and if it does, the run stops.

This is the one genuinely damaging way to mis-wire the script: an instance left
pointed at the local tenant duplicates live alerts into the queue analysts are
working. `force=true` overrides it, for the case where Dev legitimately holds an
identical object.

A guard that cannot *complete* does not block. An unreachable target fails at
the first real call anyway, and a probe that failed for its own reasons should
not stop legitimate work — so that outcome is reported as a warning instead.

## What the arguments cost you

- **`include=context,warroom` with `issue_route=insert_parsed_alerts` does
  nothing.** The ingestion endpoint returns no id for the issue it created, so
  there is nothing on Dev to attach them to. The script says so in its warnings
  rather than dropping them silently. Use `issue_route=xsoar_incident`, or push
  the parent case, which does come back with an id.
- **War room arrives as one note, not as replayed entries.** Entry type, author
  and ordering do not survive a surface that has no place to put them; a
  transcript keeps what people actually read it for.
- **`related_issues` is the part most likely to need a tweak.** Which command
  lists a case's issues, and under which argument, moves between platform
  versions. Three candidates are tried in order. If none answer, the run warns
  rather than failing, and `!PushToDev debug=true` on the case prints its fields
  so you can see where the ids live on your tenant.
- **`limit` defaults to 50.** A case with hundreds of issues would otherwise
  fill Dev in one click. Exceeding it is a warning, not an error.

## Notes

- Everything created on Dev is labelled `pushed-from-prod` (`tag` changes it),
  so replicas can be found and cleaned up as a search.
- Ingestion is capped by the platform at 60 alerts per request and 600 per
  minute. Issues are batched at 60. A rejected batch is reported against every
  issue in it — the endpoint's reply does not say which member was the problem.
- Tenant-local identifiers (`id`, `investigationId`, `sourceInstance`, the
  `dbotMirror*` family) are stripped from `CustomFields`. An id that resolves to
  a different object on Dev is worse than no id at all. The prod id is kept, but
  only under an explicit `pushedfromid`.
- **A custom field only sticks if Dev has an incident field of that name.**
  Keys Dev does not recognise are dropped on arrival rather than rejected, which
  would make `xsoar_incident` quietly less faithful than it claims. So the whole
  source object also crosses verbatim as JSON in `pushedfromraw` — one field to
  create on Dev, holding everything the per-field mapping might lose. Context
  travels the same way, in `pushedfromcontext`. Both are capped at 100 KB.
- The `dockerimage` is pinned to `demisto/python3:3.12.14.12343672` rather than
  left to the server default. The script does timezone arithmetic, and which
  spelling of UTC the standard library offers depends on the image's Python
  version — pinning makes that a decision rather than a runtime surprise.
- **Direction.** This pushes out of the tenant it runs on. To read *into* an
  issue from its parent case, see
  [GetParentCaseContext](../GetParentCaseContext/README.md).
