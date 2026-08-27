"""Copy issues and cases from this tenant into a Dev tenant.

The XSOAR equivalent of this is a one-liner: `POST /incident` with the incident
JSON creates that incident on the far side, so an export is a round-trip and
nothing is lost on the way. XSIAM has no matching "create issue" route. An
issue *is* an alert, and the only supported way to make one is to ingest it, so
what lands on Dev is a **replica** — a new object, with a new id, built from the
prod issue's fields. That difference is structural, not a limitation of this
script, and it is why the routes below are arguments rather than constants.

Two routes are offered, because they lose different things:

  ``insert_parsed_alerts``  Creates a real *issue* on Dev, through the supported
      alert-ingestion endpoint. Dev's own grouping and correlation rules then
      treat it like any other alert, which is what you want when the point is to
      exercise Dev content. The schema is fixed and small (ten fields), so
      everything else about the prod issue is dropped unless you also ask for
      ``context`` or ``warroom``, which ride along as separate entries.

  ``xsoar_incident``  Creates a *case* on Dev through the XSOAR-compatible
      surface, which takes arbitrary ``CustomFields``. Every field crosses, but
      the object type is wrong for an issue — you get a case shaped like the
      issue. Right for pushing cases; right for issues only when field fidelity
      matters more than the object being a genuine issue. Note that a custom
      field only *sticks* if Dev has an incident field of that name, so the
      source object also travels verbatim as JSON in ``pushedfromraw``.

Reading is done against this tenant with the same server commands the rest of
the pack uses. Writing goes through a **Core REST API** integration instance
configured against the Dev tenant — that instance is the only thing that knows
Dev's URL and key, so this script holds no credentials and cannot be pointed
somewhere unintended by editing an argument.

Routes are not identical across platform versions, and this pack has already
been bitten by assuming otherwise (see the pack README on the content API), so
``probe=true`` asks the Dev tenant which of these routes it actually answers
before anyone relies on one.
"""

import json
from datetime import UTC, datetime

import demistomock as demisto  # noqa: F401
from CommonServerPython import *  # noqa: F403

# Everything this script creates on Dev carries this label, so a Dev tenant that
# has been filled with replicas can be told apart from one holding its own data,
# and so cleaning up is a search rather than an archaeology exercise.
DEFAULT_TAG = "pushed-from-prod"

# The alert-ingestion schema. These ten fields are required by the endpoint, and
# it rejects the request rather than defaulting them, so every one is filled
# even when the source issue has nothing to put there.
PARSED_ALERT_FIELDS = (
    "product",
    "vendor",
    "local_ip",
    "local_port",
    "remote_ip",
    "remote_port",
    "event_timestamp",
    "severity",
    "alert_name",
    "alert_description",
)

# Ingestion caps: 60 alerts per request, 600 per minute. Batching at 60 keeps a
# large push to one request per batch instead of one per issue.
INSERT_BATCH = 60

# XSIAM severity names to the numeric scale the XSOAR-compatible surface uses.
SEVERITY_TO_NUMBER = {
    "unknown": 0,
    "informational": 0.5,
    "info": 0.5,
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}

ROUTES = {
    "insert_parsed_alerts": "/public_api/v1/alerts/insert_parsed_alerts",
    "xsoar_incident": "/xsoar/public/v1/incident",
    "xsoar_entry": "/xsoar/public/v1/entry",
    # Read-only, and on the same surface as the two routes above — which is why
    # it can stand in for them when probing without writing anything.
    "xsoar_search": "/xsoar/public/v1/incidents/search",
    "get_issues": "/public_api/v1/alerts/get_alerts_multi_events",
    "get_versions": "/public_api/v1/distributions/get_versions",
}

# Field names that are meaningless on the far side: they identify the object in
# *this* tenant, and carrying them over invites someone to trust an id that
# points at nothing on Dev.
TENANT_LOCAL_FIELDS = frozenset(
    {
        "id",
        "investigationId",
        "account",
        "sourceInstance",
        "sourceBrand",
        "dbotMirrorId",
        "dbotMirrorInstance",
        "dbotMirrorDirection",
        "dbotMirrorTags",
        "dbotMirrorLastSync",
    }
)


class PushFailed(DemistoException):
    """A push that got far enough to be worth reporting per-object."""


# --------------------------------------------------------------------------- #
# Reading this tenant
# --------------------------------------------------------------------------- #


def run_command(command, args):
    """Run a server/integration command, raising on the error entry.

    ``demisto.executeCommand`` signals failure two different ways — a raised
    ValueError when the command does not exist at all, and an error *entry* when
    it exists but failed — and callers here care about the same thing in both
    cases.
    """
    try:
        res = demisto.executeCommand(command, args)
    except ValueError as exc:  # command not found: integration not enabled
        raise PushFailed(f"`{command}` is not available on this tenant: {exc}") from exc
    if is_error(res):
        raise PushFailed(f"`{command}` failed: {get_error(res)}")
    return res


def current_object():
    """The issue or case this script was started from."""
    obj = demisto.incident()
    if obj:
        return obj
    objects = demisto.incidents()
    return objects[0] if objects else {}


def read_issue(issue_id):
    """Fetch one issue from this tenant by id."""
    res = run_command("core-get-issues", {"issue_id": issue_id})
    for entry in res:
        issues = demisto.get(entry, "Contents.reply.issues") or entry.get("Contents") or []
        if isinstance(issues, dict):
            issues = [issues]
        for found in issues:
            if isinstance(found, dict) and str(found.get("issue_id") or found.get("id")) == str(
                issue_id
            ):
                return found
        # Some versions answer with a single issue and no id echoed back.
        if len(issues) == 1 and isinstance(issues[0], dict):
            return issues[0]
    raise PushFailed(f"Issue {issue_id} not found on this tenant.")


def read_case(case_id):
    """Fetch one case from this tenant by id.

    ``core-get-cases`` is the direct route. Where it is unavailable the server's
    own ``getIncidents`` answers for the same object, because a case is what the
    XSOAR-compatible surface calls an incident.
    """
    try:
        res = run_command("core-get-cases", {"case_id_list": case_id})
    except PushFailed:
        res = run_command("getIncidents", {"id": case_id})
    for entry in res:
        cases = (
            demisto.get(entry, "Contents.reply.cases")
            or demisto.get(entry, "Contents.data")
            or entry.get("Contents")
            or []
        )
        if isinstance(cases, dict):
            cases = [cases]
        if cases and isinstance(cases[0], dict):
            return cases[0]
    raise PushFailed(f"Case {case_id} not found on this tenant.")


def read_context(obj_id):
    """The context of any issue or case, by id."""
    res = run_command("getContext", {"id": obj_id})
    return demisto.get(res[0], "Contents.context") or {}


def read_entries(obj_id):
    """The war-room entries of any issue or case, by id."""
    res = run_command("getEntries", {"id": obj_id})
    entries = []
    for entry in res:
        contents = entry.get("Contents")
        if isinstance(contents, list):
            entries.extend(e for e in contents if isinstance(e, dict))
        elif isinstance(contents, dict):
            entries.append(contents)
    return entries


def read_case_issues(case_id):
    """The issue ids belonging to a case.

    Which command answers this, and under which argument, moves between platform
    versions — so each candidate is tried and the first one that returns
    something is used. If none do, ``debug=true`` on the case prints the case
    object, and the field holding the issue ids will be in it.
    """
    attempts = (
        ("core-get-issues", {"case_id": case_id}),
        ("core-get-issues", {"filter": json.dumps({"case_id": [case_id]})}),
        ("getIncidents", {"query": f"caseid:{case_id}"}),
    )
    for command, args in attempts:
        try:
            res = run_command(command, args)
        except PushFailed as exc:
            demisto.debug(f"read_case_issues: {command} did not answer: {exc}")
            continue
        found = []
        for entry in res:
            issues = (
                demisto.get(entry, "Contents.reply.issues")
                or demisto.get(entry, "Contents.data")
                or entry.get("Contents")
                or []
            )
            if isinstance(issues, dict):
                issues = [issues]
            found.extend(
                str(i.get("issue_id") or i.get("id"))
                for i in issues
                if isinstance(i, dict) and (i.get("issue_id") or i.get("id"))
            )
        if found:
            return found
    demisto.debug(f"No command reported issues for case {case_id}.")
    return []


# --------------------------------------------------------------------------- #
# Writing to the Dev tenant
# --------------------------------------------------------------------------- #


def dev_request(instance, method, uri, body=None):
    """Call the Dev tenant through a Core REST API instance.

    Returns ``(status_code, response_body)``. The integration wraps the far
    side's reply differently across versions, so both shapes it is known to use
    are unpacked here rather than at every call site.
    """
    command = {"GET": "core-api-get", "POST": "core-api-post"}[method]
    args = {"uri": uri, "using": instance}
    if body is not None:
        args["body"] = json.dumps(body)
    res = run_command(command, args)

    contents = demisto.get(res[0], "Contents")
    if not isinstance(contents, dict):
        return None, contents
    status = contents.get("status") or contents.get("status_code")
    if "response" in contents:
        return status, contents["response"]
    return status, contents


def probe_routes(instance):
    """Report which of the routes this script uses the Dev tenant answers.

    Worth running once when the instance is first configured. A route that is
    absent answers with a gateway 500 rather than a 404, which reads as "the
    tenant is broken" instead of "that route is not on this platform version" —
    so what is reported here is the raw status, not an interpretation of it.

    **Every check here is non-mutating**, which constrains how the write routes
    can be probed. ``insert_parsed_alerts`` is sent an empty alert list: the
    route has to exist to accept it, and zero alerts are created. The two XSOAR
    write routes are not called at all — they are covered by a read on the same
    surface, because what is actually in question is whether that surface is
    present on this platform version, not whether one path on it is spelled
    right. Probing them directly would risk leaving a blank case, or an orphan
    entry, on Dev every time someone checks their wiring.
    """
    checks = (
        ("GET", ROUTES["get_versions"], None, "reachability + auth"),
        (
            "POST",
            ROUTES["get_issues"],
            {"request_data": {"search_from": 0, "search_to": 1}},
            "read issues (used by the same-tenant guard)",
        ),
        (
            "POST",
            ROUTES["insert_parsed_alerts"],
            {"request_data": {"alerts": []}},
            "create issues — issue_route=insert_parsed_alerts",
        ),
        (
            "POST",
            ROUTES["xsoar_search"],
            {"filter": {"page": 0, "size": 1}},
            "XSOAR surface — stands in for xsoar_incident and the war-room entry route",
        ),
    )
    rows = []
    for method, uri, body, purpose in checks:
        try:
            status, response = dev_request(instance, method, uri, body)
            verdict = "present" if status and int(status) < 500 else "ABSENT or erroring"
            detail = str(response)[:120]
        except Exception as exc:  # a failed probe IS the result, not an error
            status, verdict, detail = "-", "ABSENT or erroring", str(exc)[:120]
        rows.append(
            {
                "route": uri,
                "used for": purpose,
                "status": status,
                "verdict": verdict,
                "reply": detail,
            }
        )
    return rows


def assert_different_tenant(instance, sample):
    """Refuse to run if the Dev instance is pointed back at this tenant.

    Pushing prod into prod duplicates live alerts into the queue analysts work,
    which is the one genuinely damaging way to mis-wire this. The check asks the
    target for the *source object's own id* and compares the identifying fields:
    only the tenant the object came from can answer with a match.

    A guard that cannot complete does not block — an unreachable target fails
    loudly at the first real call anyway, and a broken probe should not stop
    legitimate work. A guard that completes *and matches* does block.
    """
    obj_id = str(sample.get("issue_id") or sample.get("id") or "")
    if not obj_id:
        return None
    payload = {
        "request_data": {
            "filters": [{"field": "alert_id_list", "operator": "in", "value": [obj_id]}],
            "search_from": 0,
            "search_to": 1,
        }
    }
    try:
        _, response = dev_request(instance, "POST", ROUTES["get_issues"], payload)
    except Exception as exc:  # an unverifiable guard warns; it does not block
        return f"could not verify the target is a different tenant ({str(exc)[:150]})"

    issues = demisto.get(response, "reply.alerts") or demisto.get(response, "reply.issues") or []
    if isinstance(issues, dict):
        issues = [issues]
    for found in issues:
        if not isinstance(found, dict):
            continue
        same_name = (found.get("alert_name") or found.get("name")) == (
            sample.get("alert_name") or sample.get("name")
        )
        same_time = str(found.get("detection_timestamp") or found.get("created") or "") == str(
            sample.get("detection_timestamp") or sample.get("created") or ""
        )
        if same_name and same_time:
            raise PushFailed(
                f"Instance '{instance}' is pointed at THIS tenant — it already holds "
                f"{obj_id} with the same name and timestamp. Pushing would duplicate live "
                "alerts into the working queue. Repoint the instance at Dev, or pass "
                "force=true if you are certain this is a different tenant that happens to "
                "hold an identical object."
            )
    return None


# --------------------------------------------------------------------------- #
# Mapping a prod object to what Dev will accept
# --------------------------------------------------------------------------- #


def redact(value, names):
    """Drop the named keys anywhere they appear, at any depth.

    Prod issues carry real identifiers. Which of them may cross into a tenant
    with different access controls is a decision for whoever runs the push, so
    it is an argument rather than a fixed list.
    """
    if not names:
        return value
    if isinstance(value, dict):
        return {k: redact(v, names) for k, v in value.items() if k not in names}
    if isinstance(value, list):
        return [redact(v, names) for v in value]
    return value


def epoch_millis(value):
    """Best effort at an epoch-millisecond timestamp from whatever a field holds."""
    if isinstance(value, (int, float)) and value > 0:
        # Seconds and milliseconds are both seen; anything below this threshold
        # is a second-scale value that would otherwise land in 1970.
        return int(value if value > 1_000_000_000_000 else value * 1000)
    if isinstance(value, str) and value:
        try:
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            return None
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=UTC)
        return int(parsed.timestamp() * 1000)
    return None


def now_millis():
    return int(datetime.now(UTC).timestamp() * 1000)


def issue_to_parsed_alert(issue, tag):
    """Map a prod issue onto the ten fields the ingestion endpoint accepts.

    Everything outside those ten fields is dropped by the endpoint. The prod id
    is written into the description rather than left out, because the first
    question asked of any replica on Dev is which prod issue it came from.
    """
    source_id = str(issue.get("issue_id") or issue.get("id") or "unknown")
    description = issue.get("description") or issue.get("alert_description") or ""
    provenance = f"[{tag} issue {source_id}]"

    timestamp = (
        epoch_millis(issue.get("detection_timestamp"))
        or epoch_millis(issue.get("event_timestamp"))
        or epoch_millis(issue.get("created"))
        or now_millis()
    )
    alert = {
        "product": issue.get("product") or tag,
        "vendor": issue.get("vendor") or "KeyBank",
        "local_ip": issue.get("local_ip") or issue.get("host_ip") or "",
        "local_port": int(issue.get("local_port") or 0),
        "remote_ip": issue.get("remote_ip") or issue.get("external_ip") or "",
        "remote_port": int(issue.get("remote_port") or 0),
        "event_timestamp": timestamp,
        "severity": str(issue.get("severity") or "Low").title(),
        "alert_name": issue.get("alert_name") or issue.get("name") or f"Replica of {source_id}",
        "alert_description": f"{provenance} {description}".strip()[:2000],
    }
    # The endpoint rejects the whole request when a required field is absent,
    # and names none of them in the reply. Failing here instead says which one.
    missing = [f for f in PARSED_ALERT_FIELDS if f not in alert]
    if missing:
        raise PushFailed(f"Alert mapping for issue {source_id} is missing: {', '.join(missing)}")
    return alert


def object_to_incident(obj, kind, tag, context=None):
    """Map a prod issue or case onto an XSOAR-compatible incident body.

    Unlike the ingestion schema this keeps everything. Whatever does not have a
    named home goes into ``CustomFields`` — but a custom field only sticks if
    Dev has an incident field of that name, and keys it does not recognise are
    dropped on arrival rather than rejected. So the whole source object also
    goes across verbatim as JSON in ``pushedfromraw``: one field Dev is asked to
    keep, holding everything the per-field mapping might silently lose.

    Tenant-local identifiers are stripped first — an id that resolves to a
    different object on Dev is worse than no id at all, so the prod id is kept
    only under an explicit ``pushedfrom*`` name.
    """
    source_id = str(obj.get("issue_id") or obj.get("id") or "unknown")
    severity = str(obj.get("severity") or "low").lower()

    custom = {k: v for k, v in obj.items() if k not in TENANT_LOCAL_FIELDS}
    custom.update(
        {
            "pushedfromtenant": demisto.demistoUrls().get("server", ""),
            "pushedfromid": source_id,
            "pushedfromkind": kind,
            "pushedfromraw": json.dumps(obj, default=str)[:100_000],
        }
    )
    if context:
        custom["pushedfromcontext"] = json.dumps(context)[:100_000]

    body = {
        "name": obj.get("alert_name") or obj.get("name") or f"Replica of {kind} {source_id}",
        "type": obj.get("type") or obj.get("alert_type") or "Unclassified",
        "severity": SEVERITY_TO_NUMBER.get(severity, 1),
        "details": obj.get("description") or obj.get("alert_description") or "",
        "labels": [
            {"type": "pushed-from", "value": tag},
            {"type": "source-id", "value": source_id},
            {"type": "source-kind", "value": kind},
        ],
        "CustomFields": custom,
        "createInvestigation": True,
    }
    occurred = obj.get("occurred") or obj.get("created")
    if occurred:
        body["occurred"] = occurred
    return body


def entries_to_markdown(entries):
    """Flatten war-room entries into one readable note.

    Replaying entries one-for-one on Dev would need each one's original type,
    author and ordering to survive a surface that does not carry them. A single
    transcript loses the structure but keeps what people actually read it for.
    """
    lines = []
    for entry in entries:
        contents = entry.get("Contents") if isinstance(entry.get("Contents"), str) else None
        if contents is None:
            contents = entry.get("contents")
        if isinstance(contents, (dict, list)):
            contents = json.dumps(contents, indent=2)[:4000]
        stamp = entry.get("created") or entry.get("modified") or ""
        who = entry.get("user") or entry.get("owner") or "system"
        lines.append(f"**{stamp} — {who}**\n\n{contents or '_(no text)_'}\n\n---")
    return "\n".join(lines) if lines else "_(no war-room entries)_"


# --------------------------------------------------------------------------- #
# The push itself
# --------------------------------------------------------------------------- #


def attach_note(instance, investigation_id, title, markdown, dry_run, results):
    """Add a note to an object on Dev. Best effort — a failed note is reported,
    not raised, because the object it annotates was already created."""
    if not investigation_id:
        results.append(
            {
                "action": title,
                "source": "-",
                "dev id": "-",
                "status": "skipped",
                "detail": "Dev returned no investigation id to attach to",
            }
        )
        return
    # The entry route names its target `id` in some versions and
    # `investigationId` in others. Sending both costs nothing and means the
    # note does not silently land nowhere.
    body = {
        "id": str(investigation_id),
        "investigationId": str(investigation_id),
        "data": f"### {title}\n\n{markdown}",
        "markdown": True,
    }
    if dry_run:
        results.append(
            {
                "action": title,
                "source": "-",
                "dev id": str(investigation_id),
                "status": "dry-run",
                "detail": f"{len(body['data'])} chars",
            }
        )
        return
    try:
        status, _ = dev_request(instance, "POST", ROUTES["xsoar_entry"], body)
        results.append(
            {
                "action": title,
                "source": "-",
                "dev id": str(investigation_id),
                "status": f"HTTP {status}",
                "detail": "",
            }
        )
    except Exception as exc:
        results.append(
            {
                "action": title,
                "source": "-",
                "dev id": str(investigation_id),
                "status": "failed",
                "detail": str(exc)[:200],
            }
        )


def push_as_incident(instance, obj, kind, tag, redact_names, context, entries, dry_run, results):
    """Create one object on Dev through the XSOAR-compatible surface."""
    source_id = str(obj.get("issue_id") or obj.get("id") or "unknown")
    body = object_to_incident(redact(obj, redact_names), kind, tag, redact(context, redact_names))

    if dry_run:
        results.append(
            {
                "action": f"{kind} → xsoar_incident",
                "source": source_id,
                "dev id": "-",
                "status": "dry-run",
                "detail": f"{len(json.dumps(body))} bytes",
            }
        )
        return None

    status, response = dev_request(instance, "POST", ROUTES["xsoar_incident"], body)
    dev_id = str(demisto.get(response, "id") or "")
    investigation_id = str(demisto.get(response, "investigationId") or dev_id)
    results.append(
        {
            "action": f"{kind} → xsoar_incident",
            "source": source_id,
            "dev id": dev_id or "?",
            "status": f"HTTP {status}",
            "detail": "",
        }
    )
    if entries:
        attach_note(
            instance,
            investigation_id,
            "War room copied from prod",
            entries_to_markdown(entries),
            dry_run,
            results,
        )
    return dev_id


def push_as_alerts(instance, issues, tag, redact_names, dry_run, results):
    """Create issues on Dev through the alert-ingestion endpoint, in batches.

    The endpoint answers per request rather than per alert, so a batch that is
    rejected is reported against every issue in it — there is no reply that says
    which member of the batch was the problem.
    """
    for start in range(0, len(issues), INSERT_BATCH):
        batch = issues[start : start + INSERT_BATCH]
        alerts = [issue_to_parsed_alert(redact(i, redact_names), tag) for i in batch]
        source_ids = ", ".join(str(i.get("issue_id") or i.get("id")) for i in batch)

        if dry_run:
            results.append(
                {
                    "action": "issues → insert_parsed_alerts",
                    "source": source_ids,
                    "dev id": "-",
                    "status": "dry-run",
                    "detail": json.dumps(alerts[0])[:300],
                }
            )
            continue
        try:
            status, response = dev_request(
                instance,
                "POST",
                ROUTES["insert_parsed_alerts"],
                {"request_data": {"alerts": alerts}},
            )
            results.append(
                {
                    "action": "issues → insert_parsed_alerts",
                    "source": source_ids,
                    "dev id": str(demisto.get(response, "reply") or "accepted"),
                    "status": f"HTTP {status}",
                    "detail": f"{len(alerts)} issue(s)",
                }
            )
        except Exception as exc:
            results.append(
                {
                    "action": "issues → insert_parsed_alerts",
                    "source": source_ids,
                    "dev id": "-",
                    "status": "failed",
                    "detail": str(exc)[:200],
                }
            )


# --------------------------------------------------------------------------- #


def resolve_targets(args, include):
    """Work out which issue and case ids to push.

    With neither id argument given the script pushes whatever it is running on,
    read as a case when ``case`` was asked for and as an issue otherwise. That
    makes the layout button on either object type do the obvious thing without
    the analyst having to paste an id into the argument.
    """
    issue_ids = argToList(args.get("issue_id"))
    case_ids = argToList(args.get("case_id"))
    if issue_ids or case_ids:
        return issue_ids, case_ids

    current = current_object()
    current_id = str(current.get("id") or "")
    if not current_id:
        raise PushFailed(
            "No issue_id or case_id given and the script is not running on an object. "
            "Pass an id, or run this from an issue or case."
        )
    if "case" in include:
        return [], [current_id]
    return [current_id], []


def main():
    args = demisto.args()
    instance = args.get("instance") or ""
    include = set(argToList(args.get("include") or "issue"))
    issue_route = args.get("issue_route") or "insert_parsed_alerts"
    tag = args.get("tag") or DEFAULT_TAG
    redact_names = set(argToList(args.get("redact")))
    dry_run = argToBoolean(args.get("dry_run", "false"))
    force = argToBoolean(args.get("force", "false"))
    limit = int(args.get("limit") or 50)

    if not instance:
        raise PushFailed(
            "instance is required: the name of the Core REST API instance configured "
            "against the Dev tenant. Settings → Integrations → Core REST API."
        )
    if issue_route not in ("insert_parsed_alerts", "xsoar_incident"):
        raise PushFailed(
            f"issue_route must be insert_parsed_alerts or xsoar_incident, got {issue_route!r}"
        )

    if argToBoolean(args.get("probe", "false")):
        rows = probe_routes(instance)
        return_results(
            CommandResults(
                readable_output=tableToMarkdown(f"Routes answered by instance '{instance}'", rows),
                raw_response=rows,
            )
        )
        return

    if argToBoolean(args.get("debug", "false")):
        obj = current_object()
        return_results(
            CommandResults(
                readable_output=tableToMarkdown(
                    f"Object {obj.get('id', '?')} — fields",
                    [{"field": k, "value": str(v)[:200]} for k, v in sorted(obj.items())],
                ),
                raw_response=obj,
            )
        )
        return

    issue_ids, case_ids = resolve_targets(args, include)
    results = []
    warnings = []
    pushed_case_ids = []

    # `limit` is one budget for the whole run, not one per object type. Applying
    # it separately to cases and to issues would let `limit=50` push a hundred
    # objects, which is not what the argument says it does.
    budget = limit

    # Cases first: a case brings its issues with it when related_issues is on,
    # and those ids need to join the issue list before it is capped.
    if "case" in include:
        for case_id in case_ids[:budget]:
            case = read_case(case_id)
            if not force:
                note = assert_different_tenant(instance, case)
                if note:
                    warnings.append(note)
                force = True  # one guard per run is enough; it is the same target
            context = read_context(case_id) if "context" in include else None
            entries = read_entries(case_id) if "warroom" in include else None
            dev_id = push_as_incident(
                instance, case, "case", tag, redact_names, context, entries, dry_run, results
            )
            pushed_case_ids.append((case_id, dev_id))
            if "related_issues" in include:
                found = read_case_issues(case_id)
                if not found:
                    warnings.append(
                        f"case {case_id}: no command on this tenant reported its issues — "
                        "run with debug=true on the case to see which field holds them"
                    )
                issue_ids.extend(i for i in found if i not in issue_ids)

    # `related_issues` is a request to push them, not merely to list them —
    # asking for a case and its issues and getting only the case would be a
    # silent no-op on the half of the argument that took the extra lookup.
    if (include & {"issue", "related_issues"}) and issue_ids:
        budget = max(0, limit - len(pushed_case_ids))
        capped = issue_ids[:budget]
        if len(issue_ids) > budget:
            warnings.append(
                f"{len(issue_ids)} issues resolved, {len(capped)} pushed — `limit` ({limit}) is "
                "a budget shared with cases; raise it to send the rest"
            )
        issues = [read_issue(i) for i in capped]
        if issues and not force:
            note = assert_different_tenant(instance, issues[0])
            if note:
                warnings.append(note)

        if issue_route == "insert_parsed_alerts":
            push_as_alerts(instance, issues, tag, redact_names, dry_run, results)
            # The ingestion endpoint gives back no per-issue id, so context and
            # war room have nothing on Dev to attach to. Saying so beats
            # silently dropping what the analyst explicitly asked for.
            if include & {"context", "warroom"}:
                warnings.append(
                    "context/warroom were requested but insert_parsed_alerts returns no id for "
                    "the created issue, so there is nothing to attach them to. Use "
                    "issue_route=xsoar_incident to carry them, or push the parent case instead."
                )
        else:
            for issue in issues:
                source_id = str(issue.get("issue_id") or issue.get("id"))
                context = read_context(source_id) if "context" in include else None
                entries = read_entries(source_id) if "warroom" in include else None
                push_as_incident(
                    instance, issue, "issue", tag, redact_names, context, entries, dry_run, results
                )

    if not results:
        raise PushFailed(
            f"Nothing to push. include={sorted(include)} matched no objects — `include` needs "
            "`issue` or `case` in it, and the matching id argument or a run from that object."
        )

    heading = f"{'Would push' if dry_run else 'Pushed'} to Dev via instance `{instance}`"
    readable = tableToMarkdown(heading, results)
    if warnings:
        readable += "\n\n### Warnings\n" + "\n".join(f"- {w}" for w in warnings)

    return_results(
        CommandResults(
            outputs_prefix="PushToDev",
            outputs={
                "results": results,
                "warnings": warnings,
                "dryRun": dry_run,
                "instance": instance,
                "cases": [{"source": src, "dev": dev} for src, dev in pushed_case_ids],
            },
            readable_output=readable,
            raw_response=results,
        )
    )


if __name__ in ("__main__", "__builtin__", "builtins"):
    try:
        main()
    except Exception as exc:  # a readable war-room entry beats a traceback
        return_error(f"PushToDev: {exc}")
