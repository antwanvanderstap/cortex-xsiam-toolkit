"""Read the parent case's context from a script running on an issue.

An issue and its case are two separate objects in the platform, each with its
own context. A script started from an issue — layout button, field trigger,
playbook task — is bound to the issue, so ``demisto.context()`` returns the
issue's context and nothing the case enriched is visible to it.

This script bridges the two: it resolves the issue's parent case, reads that
case's context with the server's ``getContext`` command, and writes the result
into the *issue's* context so the rest of the issue's playbook can use it.
"""

import demistomock as demisto  # noqa: F401
from CommonServerPython import *  # noqa: F403

# Where the parent case id hides depends on the platform version and on how the
# issue was grouped into the case, so we look through the plausible spots in
# order rather than betting on one. Checked against the issue object first,
# then against its CustomFields.
CASE_ID_KEYS = (
    "caseid",
    "caseId",
    "case_id",
    "parentCaseId",
    "parentIncidentId",
)


def current_issue():
    """The issue this script is running on, whichever accessor is populated."""
    issue = demisto.incident()
    if issue:
        return issue
    issues = demisto.incidents()
    return issues[0] if issues else {}


def case_id_from_issue(issue):
    """Pull the parent case id off the issue object itself. None if absent."""
    custom_fields = issue.get("CustomFields") or {}
    for key in CASE_ID_KEYS:
        for source in (issue, custom_fields):
            value = source.get(key)
            # A grouped-but-not-cased issue carries the key with an empty or
            # zero value, which is not a case id.
            if value not in (None, "", 0, "0"):
                return str(value)
    return None


def case_id_from_api(issue_id):
    """Ask the Core integration which case(s) this issue belongs to.

    The fallback for platform versions that do not put the case id on the issue
    object. Requires the *Cortex Platform - Core* integration to be enabled.
    """
    try:
        res = demisto.executeCommand("core-get-issues", {"issue_id": issue_id})
    except ValueError as exc:  # command not found — integration not enabled
        demisto.debug(f"core-get-issues unavailable: {exc}")
        return None
    if is_error(res):
        demisto.debug(f"core-get-issues failed: {get_error(res)}")
        return None

    for entry in res:
        issues = demisto.get(entry, "Contents.reply.issues") or entry.get("Contents") or []
        if isinstance(issues, dict):
            issues = [issues]
        for found in issues:
            if not isinstance(found, dict):
                continue
            case_ids = found.get("case_ids") or found.get("case_id")
            if isinstance(case_ids, list):
                case_ids = case_ids[0] if case_ids else None
            if case_ids:
                return str(case_ids)
    return None


def read_context(case_id):
    """Return the full context of any case or issue by id."""
    res = demisto.executeCommand("getContext", {"id": case_id})
    if is_error(res):
        raise DemistoException(f"Could not read context of case {case_id}: {get_error(res)}")
    return demisto.get(res[0], "Contents.context") or {}


def main():
    args = demisto.args()
    get_key = args.get("get_key") or ""
    set_key = args.get("set_key") or "ParentCase"

    issue = current_issue()
    issue_id = str(issue.get("id", ""))

    if argToBoolean(args.get("debug", "false")):
        # The one reliable way to learn where this tenant keeps the case id.
        return_results(
            CommandResults(
                readable_output=tableToMarkdown(
                    f"Issue {issue_id} — fields",
                    [{"field": k, "value": str(v)[:200]} for k, v in sorted(issue.items())],
                ),
                raw_response=issue,
            )
        )
        return

    case_id = args.get("case_id") or case_id_from_issue(issue)
    if not case_id and issue_id:
        case_id = case_id_from_api(issue_id)
    if not case_id:
        raise DemistoException(
            f"Issue {issue_id or '(unknown)'} has no parent case. If it does have one, "
            "the case id is under a field name this script does not know — run "
            "`!GetParentCaseContext debug=true` to dump the issue object and add "
            "the field to CASE_ID_KEYS."
        )
    if case_id == issue_id:
        raise DemistoException(
            f"Resolved case id {case_id} is this issue's own id — the script is "
            "probably running on a case, not on an issue."
        )

    context = read_context(case_id)
    value = demisto.get(context, get_key) if get_key else context
    if get_key and value is None:
        raise DemistoException(f"Key '{get_key}' is not in the context of case {case_id}.")

    label = get_key or "context"
    return_results(
        CommandResults(
            outputs_prefix=set_key,
            outputs=value,
            readable_output=f"Pulled `{label}` from parent case **{case_id}** into `{set_key}`.",
            raw_response=value,
        )
    )


if __name__ in ("__main__", "__builtin__", "builtins"):
    try:
        main()
    except Exception as exc:  # a readable war-room entry beats a traceback
        return_error(f"GetParentCaseContext: {exc}")
