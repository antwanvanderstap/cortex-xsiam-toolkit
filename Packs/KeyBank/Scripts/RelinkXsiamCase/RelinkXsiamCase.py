"""Unlink an XSOAR case from its XSIAM incident, rerun the case's playbook, confirm the star.

The link between the two platforms is one custom field on each side. The XSOAR
case carries ``xsiamparentincident`` (which XSIAM incident it was fetched from).
The XSIAM incident carries ``xsoarid`` (which XSOAR case claimed it), written by
the *Key - XSIAM Incident Tagging* sub-playbook through the ``Core REST API_XSIAM``
instance. When that write lands, a XSIAM-side playbook stars the incident and
records a ``Star`` claim for ``INCIDENT-<id>`` in the ``actionledger`` custom
field, so the star happens once per incident.

That claim is why a plain playbook rerun does not re-star: the ledger says the
incident was already claimed. So the three steps here are one operation:

  1. **Unlink** on the XSIAM side: blank ``xsoarid`` and drop the ``Star`` claim
     for this incident from ``actionledger``. The XSOAR-side link field is left
     alone; the rerun needs it to know which incident to tag.
  2. **Rerun** the case's playbook, through the ``Core REST API_instance_1``
     instance that points back at this tenant, on the documented
     ``/xsoar/inv-playbook/new/<playbook>/<case>`` route. A closed case is
     reopened first, because a playbook cannot run on a closed investigation.
  3. **Confirm**: optionally poll the XSIAM incident until ``xsoarid`` is set
     again and ``starred`` is true, and report both.

Everything that writes goes through the two Core REST API instances the tenant
already has, so this script holds no credentials and can be pointed nowhere new.
Run it with ``dry_run=true`` first: it then reads everything, prints exactly what
it would send, and sends nothing.

Rerunning a playbook replays its side effects. The HPAM playbook, for one, sends
email and can page CSCD. That is the point of a rerun, but it is worth knowing
before the button is pressed.
"""

import json
import time

import demistomock as demisto  # noqa: F401
from CommonServerPython import *  # noqa: F403

# The two Core REST API instances on this tenant. Names are arguments because
# they differ between Prod and Dev.
XSIAM_INSTANCE_DEFAULT = "Core REST API_XSIAM"
XSOAR_INSTANCE_DEFAULT = "Core REST API_instance_1"

# XSOAR side: which XSIAM incident this case came from.
LINK_FIELD = "xsiamparentincident"
# XSIAM side: which XSOAR case claimed the incident, and the claim ledger.
XSOAR_ID_FIELD = "xsoarid"
LEDGER_FIELD = "actionledger"
LEDGER_DISPLAY_FIELD = "actionledgerdisplay"
LEDGER_ACTION = "Star"

XSIAM_READ = "/public_api/v1/incidents/get_multiple_incidents_extra_data"
XSIAM_UPDATE = "/public_api/v1/incidents/update_incident"
XSOAR_RUN_PLAYBOOK = "/xsoar/inv-playbook/new/{playbook_id}/{case_id}"

POLL_EVERY = 10  # seconds between confirmation polls


class StepFailed(DemistoException):
    """A step that could not complete; reported per step, not as a crash."""


# --------------------------------------------------------------------------- #
# Server plumbing
# --------------------------------------------------------------------------- #


def run(command, args):
    """Execute a server command and return its entries, raising on an error entry."""
    res = demisto.executeCommand(command, args)
    if not isinstance(res, list):
        res = [res] if res else []
    for entry in res:
        if isError(entry):
            raise StepFailed(f"{command}: {get_error(entry)}")
    return res


def api_call(instance, method, uri, body=None):
    """POST/GET through a Core REST API instance and return the parsed response body."""
    command = "core-api-post" if method == "POST" else "core-api-get"
    args = {"uri": uri, "using": instance}
    if body is not None:
        args["body"] = json.dumps(body)
    res = run(command, args)
    for entry in res:
        contents = entry.get("Contents")
        if isinstance(contents, dict):
            return contents.get("response", contents)
        if isinstance(contents, str):
            try:
                return json.loads(contents)
            except json.JSONDecodeError:
                return {"raw": contents}
    return {}


def as_bool(value, default=False):
    if value in (None, ""):
        return default
    return argToBoolean(value)


# --------------------------------------------------------------------------- #
# Reading both sides
# --------------------------------------------------------------------------- #


def read_xsiam_incident(instance, xsiam_id):
    """The XSIAM incident, as the same call the fetch integration uses returns it."""
    body = {
        "request_data": {
            "search_from": 0,
            "search_to": 1,
            "filters": [{"field": "incident_id_list", "operator": "in", "value": [str(xsiam_id)]}],
            "drop_nulls": True,
        }
    }
    reply = api_call(instance, "POST", XSIAM_READ, body)
    incidents = demisto.get(reply, "reply.incidents") or []
    if not incidents:
        raise StepFailed(f"XSIAM incident {xsiam_id} not found through {instance}.")
    return incidents[0].get("incident") or incidents[0]


def current_case():
    """The case this script was started from, if any."""
    obj = demisto.incident()
    if obj:
        return obj
    objects = demisto.incidents()
    return objects[0] if objects else {}


def find_cases(xsiam_id):
    """XSOAR cases whose link field names this XSIAM incident, newest first."""
    res = run("getIncidents", {"query": f'{LINK_FIELD}:"{xsiam_id}"', "size": 20})
    cases = []
    for entry in res:
        cases += demisto.get(entry, "Contents.data") or []
    cases.sort(key=lambda c: str(c.get("created") or ""), reverse=True)
    return cases


def read_case(case_id):
    res = run("getIncidents", {"id": str(case_id)})
    for entry in res:
        data = demisto.get(entry, "Contents.data") or []
        if data:
            return data[0]
    raise StepFailed(f"XSOAR case {case_id} not found.")


def link_of(case):
    custom = case.get("CustomFields") or {}
    return str(custom.get(LINK_FIELD) or case.get(LINK_FIELD) or "")


# --------------------------------------------------------------------------- #
# The three steps
# --------------------------------------------------------------------------- #


def unlink_update(incident, xsiam_id, what):
    """The ``update_data`` that unlinks, or ``{}`` when nothing needs to change."""
    custom = incident.get("custom_fields") or {}
    update = {}
    if "xsoarid" in what and custom.get(XSOAR_ID_FIELD):
        update[XSOAR_ID_FIELD] = ""
    if "ledger" in what:
        raw = custom.get(LEDGER_FIELD) or "{}"
        try:
            ledger = json.loads(raw) if isinstance(raw, str) else dict(raw)
        except json.JSONDecodeError:
            ledger = {}
        claims = ledger.get(LEDGER_ACTION) or {}
        key = f"INCIDENT-{xsiam_id}"
        if key in claims:
            claims.pop(key)
            if claims:
                ledger[LEDGER_ACTION] = claims
            else:
                ledger.pop(LEDGER_ACTION, None)
            update[LEDGER_FIELD] = json.dumps(ledger)
            # The display is rendered from the ledger by the XSIAM-side automation
            # on its next claim; a stale copy would show a star that was undone.
            update[LEDGER_DISPLAY_FIELD] = ""
    return update


def unlink(instance, xsiam_id, incident, what, dry_run):
    update = unlink_update(incident, xsiam_id, what)
    if not update:
        return "nothing to unlink (no xsoarid, no Star claim)", None
    body = {"request_data": {"incident_id": str(xsiam_id), "update_data": update}}
    if dry_run:
        return f"would POST {XSIAM_UPDATE} with update_data keys {sorted(update)}", body
    reply = api_call(instance, "POST", XSIAM_UPDATE, body)
    return f"cleared {', '.join(sorted(update))}; reply {json.dumps(reply)[:200]}", body


def reopen_if_closed(case, dry_run):
    if int(case.get("status") or 0) != 2:
        return "case is open"
    if dry_run:
        return "would reopen (case is closed)"
    run("reopenInvestigation", {"id": str(case["id"])})
    return "reopened"


def rerun(instance, case, playbook_id, dry_run):
    if not playbook_id:
        raise StepFailed(
            "no playbook to run: the case has no playbookId and none was given in `playbook`."
        )
    uri = XSOAR_RUN_PLAYBOOK.format(playbook_id=playbook_id, case_id=case["id"])
    if dry_run:
        return f"would POST {uri}"
    reply = api_call(instance, "POST", uri)
    return f"started playbook {playbook_id}; reply {json.dumps(reply)[:200]}"


def confirm(instance, xsiam_id, wait_seconds):
    """Poll XSIAM until the case is linked again and starred, or time runs out."""
    deadline = time.time() + wait_seconds
    while True:
        incident = read_xsiam_incident(instance, xsiam_id)
        custom = incident.get("custom_fields") or {}
        linked = str(custom.get(XSOAR_ID_FIELD) or "")
        starred = bool(incident.get("starred"))
        if (linked and starred) or time.time() >= deadline:
            return linked, starred
        time.sleep(POLL_EVERY)


# --------------------------------------------------------------------------- #
# Entry point
# --------------------------------------------------------------------------- #


def resolve_targets(args):
    """Which XSIAM incident and which XSOAR case, from the arguments or the context."""
    xsiam_id = str(args.get("xsiam_incident_id") or "").strip()
    case_id = str(args.get("case_id") or "").strip()

    if case_id:
        case = read_case(case_id)
        xsiam_id = xsiam_id or link_of(case)
    elif xsiam_id:
        cases = find_cases(xsiam_id)
        if not cases:
            raise StepFailed(f"no XSOAR case has {LINK_FIELD}={xsiam_id}.")
        case = cases[0]
        if len(cases) > 1:
            demisto.debug(f"{len(cases)} cases link to {xsiam_id}; using newest {case.get('id')}")
    else:
        case = current_case()
        if not case:
            raise StepFailed("give xsiam_incident_id or case_id, or run this from a case.")
        xsiam_id = link_of(case)

    if not xsiam_id:
        raise StepFailed(f"case {case.get('id')} has no {LINK_FIELD}; give xsiam_incident_id.")
    return xsiam_id, case


def main():
    args = demisto.args()
    dry_run = as_bool(args.get("dry_run"))
    xsiam_instance = args.get("xsiam_instance") or XSIAM_INSTANCE_DEFAULT
    xsoar_instance = args.get("xsoar_instance") or XSOAR_INSTANCE_DEFAULT
    what = set(argToList(args.get("unlink") or "xsoarid,ledger"))
    do_rerun = as_bool(args.get("rerun"), True)
    do_reopen = as_bool(args.get("reopen"), True)
    wait_seconds = int(args.get("wait") or 0)

    steps = []
    try:
        xsiam_id, case = resolve_targets(args)
        incident = read_xsiam_incident(xsiam_instance, xsiam_id)
        before_custom = incident.get("custom_fields") or {}
        steps.append(
            {
                "step": "read",
                "result": (
                    f"XSOAR case {case.get('id')} ({case.get('type')}, "
                    f"status {case.get('status')}, playbook run {case.get('runStatus')}) "
                    f"<-> XSIAM incident {xsiam_id} "
                    f"(xsoarid={before_custom.get(XSOAR_ID_FIELD)!r}, "
                    f"starred={incident.get('starred')})"
                ),
            }
        )

        result, _ = unlink(xsiam_instance, xsiam_id, incident, what, dry_run)
        steps.append({"step": "unlink", "result": result})

        if do_rerun:
            if do_reopen:
                steps.append({"step": "reopen", "result": reopen_if_closed(case, dry_run)})
            playbook_id = args.get("playbook") or case.get("playbookId")
            result = rerun(xsoar_instance, case, playbook_id, dry_run)
            steps.append({"step": "rerun", "result": result})
        else:
            steps.append({"step": "rerun", "result": "skipped (rerun=false)"})

        if wait_seconds and not dry_run:
            linked, starred = confirm(xsiam_instance, xsiam_id, wait_seconds)
            steps.append(
                {
                    "step": "confirm",
                    "result": f"after up to {wait_seconds}s: xsoarid={linked!r}, starred={starred}",
                }
            )
        elif not dry_run:
            steps.append(
                {"step": "confirm", "result": "not waited (wait=0); check the XSIAM incident"}
            )
    except StepFailed as exc:
        steps.append({"step": "failed", "result": str(exc)})

    title = "RelinkXsiamCase" + (" (dry run, nothing sent)" if dry_run else "")
    failed = any(s["step"] == "failed" for s in steps)
    return_results(
        CommandResults(
            readable_output=tableToMarkdown(title, steps, headers=["step", "result"]),
            outputs_prefix="RelinkXsiamCase",
            outputs={"steps": steps, "ok": not failed},
        )
    )
    if failed:
        return_error("RelinkXsiamCase did not complete; see the table above.")


if __name__ in ("__main__", "__builtin__", "builtins"):
    main()
