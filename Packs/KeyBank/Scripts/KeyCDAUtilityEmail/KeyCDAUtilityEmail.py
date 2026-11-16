"""Key-CDA-UtilityEmail (XSIAM)

Prepares a "please confirm this activity" email for any issue and writes the fields
SendEmailReply and the Email Threads tab read (emailnewrecipients, addcctoemail,
emailnewsubject, emailnewbody). The generic step of the KB - Utility Email playbook;
callable from any investigation.

Recipient, in order: the ``recipients`` argument, the issue's emailnewrecipients field
(what Key - CDA - Set Recipients for Email Sending chose), Enrichment.User.Email_Recipients
(the person for a human account, the owning group's mailbox for an NHID), RQ.Parse.UserEmail,
the ServiceNow or AD mail of a human account. A service account's own mailbox is never used.
CC: the ``cc`` argument, the issue's addcctoemail field, Email_Recipients.email_cc_recipient,
else the SN manager fields (when cc_manager is true).

Body: the HTML list named by ``template_list`` (default template_SOC_generic, placeholders
%DESCRIPTION% and %LINK%) with ``body_text`` (default: the issue's alertdescription field,
else its details) in %DESCRIPTION% and the data-collection link in %LINK%. The link targets
the playbook task named by ``collection_task_name``, found at run time through GetAlertTasks,
so the task may sit inside a sub-playbook.

Outputs UtilityEmail.Found (true when an email could be prepared), Recipients, CC, Subject,
Link, TaskId. "No recipient" is not an error: the playbook branches on UtilityEmail.Found
and asks the analyst.

Author: Antwan van der Stap, 2026-11-05.
"""

import re

# No `import demistomock` / `from CommonServerPython import *`: the XSIAM runtime injects
# both and the docker image has no demistomock module.

DEFAULT_TEMPLATE = "template_SOC_generic"
DEFAULT_TASK_NAME = "Confirm activity with user"
REST_INSTANCE = "Core REST API_instance_1"
EMAIL_RE = re.compile(r"[\w.+-]+@[\w.-]+\.\w+")
SET_COMMANDS = ("setAlert", "setIssue", "setIncident")


def first(value):
    if isinstance(value, list):
        return first(value[0]) if value else ""
    return "" if value is None else value


def dt(context, path):
    try:
        return first(demisto.dt(context, path))
    except Exception:  # noqa: BLE001
        return ""


def clean(value):
    value = str(first(value) or "").strip()
    return value if EMAIL_RE.fullmatch(value) else ""


def split_addresses(value):
    """'a@x, b@x' or ['a@x','b@x'] -> the valid ones, in order, no duplicates."""
    out = []
    for item in argToList(value):
        for piece in str(item).replace(";", ",").split(","):
            address = clean(piece)
            if address and address.lower() not in [o.lower() for o in out]:
                out.append(address)
    return out


def plain_summary(text):
    """A ReliaQuest-style description keeps its SUMMARY section; anything else is used whole."""
    match = re.search(
        r"(?s)#+\s*SUMMARY:\s*_{5,}\s*(.*?)\s*#+\s*(?:ANALYSIS|ENRICHMENT|RECOMMENDATION)",
        text or "",
    )
    text = match.group(1) if match else (text or "")
    text = text.replace("[dot]", ".").replace("hxxp", "http").strip()
    return text[:4000].replace("\n", "<br>")


def contents_of(reply):
    contents = reply[0].get("Contents") if reply else None
    if isinstance(contents, list):
        contents = contents[0] if contents else {}
    return contents


def find_task_id(issue_id, task_name):
    """The running task id for the collection task, wherever it sits in the workplan."""
    reply = demisto.executeCommand(
        "GetAlertTasks", {"inc_id": issue_id, "name": task_name, "using": REST_INSTANCE}
    )
    if is_error(reply):
        return "", f"GetAlertTasks: {get_error(reply)}"
    tasks = reply[0].get("Contents") if reply else None
    if not isinstance(tasks, list) or not tasks:
        return "", f"GetAlertTasks found no task named '{task_name}' on issue {issue_id}"
    pending = [
        t
        for t in tasks
        if str(t.get("state", "")).lower() not in ("completed", "willnotbeexecuted", "skipped")
    ]
    task = (pending or tasks)[0]
    return str(task.get("id") or ""), ""


def main():
    args = demisto.args()
    context = demisto.context() or {}
    issue = demisto.incident() or {}
    custom = issue.get("CustomFields") or {}
    issue_id = str(issue.get("id") or "")
    user = first(dt(context, "Enrichment.User")) or {}
    is_nhid = str(first(user.get("Account_Type")) or "").upper() == "NHID"

    recipients = split_addresses(args.get("recipients"))
    if not recipients:
        recipients = split_addresses(custom.get("emailnewrecipients"))
    if not recipients:
        candidates = [
            dt(context, "Enrichment.User.Email_Recipients.email_to_recipient"),
            dt(context, "RQ.Parse.UserEmail"),
            dt(context, "Enrichment.User.SN_User.SN_User_Results_Email"),
            "" if is_nhid else dt(context, "Enrichment.User.AD.AD_Results_Email"),
        ]
        recipients = [clean(c) for c in candidates if clean(c)][:1]

    cc = split_addresses(args.get("cc"))
    if not cc:
        cc = split_addresses(custom.get("addcctoemail"))
    if not cc and argToBoolean(args.get("cc_manager", "true")):
        for path in (
            "Enrichment.User.Email_Recipients.email_cc_recipient",
            "Enrichment.User.SN_Manager.SN_Users_Manager_Email",
            "Enrichment.User.SN_Manager.SN_Nhids_Manager_Email",
        ):
            manager = clean(dt(context, path))
            if manager and manager.lower() not in [r.lower() for r in recipients]:
                cc = [manager]
                break

    outputs = {"Found": bool(recipients), "Recipients": ", ".join(recipients), "CC": ", ".join(cc)}
    if not recipients:
        return_results(
            CommandResults(
                readable_output="Utility email: no recipient could be resolved (no argument, no "
                "emailnewrecipients field, "
                "no Enrichment.User.Email_Recipients). The playbook will ask the analyst.",
                outputs_prefix="UtilityEmail",
                outputs=outputs,
            )
        )
        return

    task_name = args.get("collection_task_name") or DEFAULT_TASK_NAME
    task_id, why = find_task_id(issue_id, task_name)
    if not task_id:
        task_id = str(args.get("collection_task_id") or "")
    if not task_id:
        return_error(f"could not find the data-collection task: {why}")
    link_reply = demisto.executeCommand(
        "GetDataCollectionLink", {"task_id": task_id, "users": ",".join(recipients)}
    )
    if is_error(link_reply):
        return_error(
            f"GetDataCollectionLink failed for task {task_id} ('{task_name}'): "
            f"{get_error(link_reply)}"
        )
    contents = contents_of(link_reply)
    link = contents.get("url") if isinstance(contents, dict) else str(contents or "")
    if not link:
        return_error(
            f"GetDataCollectionLink returned no url for task {task_id}: "
            f"{link_reply[0].get('Contents')!r}"
        )

    template_name = args.get("template_list") or DEFAULT_TEMPLATE
    template_reply = demisto.executeCommand("getList", {"listName": template_name})
    if is_error(template_reply):
        return_error(f"getList {template_name} failed: {get_error(template_reply)}")
    template = template_reply[0].get("Contents") or ""
    if not isinstance(template, str) or "%LINK%" not in template:
        return_error(f"list {template_name} is empty or has no %LINK% placeholder")

    name = str(issue.get("name") or "")
    username = str(
        first(dt(context, "RQ.Parse.PrimaryUser"))
        or custom.get("username")
        or custom.get("enricheduser")
        or custom.get("sourceaccount")
        or first(
            user.get("AD", {}).get("AD_Results_Racf_or_Nhid")
            if isinstance(user.get("AD"), dict)
            else ""
        )
        or recipients[0].split("@")[0]
    )
    host = str(
        first(dt(context, "RQ.Parse.PrimaryHost"))
        or custom.get("hostname")
        or custom.get("sourcehostname")
        or "N/A"
    )
    occurred = str(issue.get("occurred") or issue.get("created") or "N/A")
    description = str(
        args.get("body_text")
        or custom.get("alertdescription")
        or issue.get("details")
        or custom.get("description")
        or ""
    )
    subject = str(args.get("subject") or f"<RESPONSE REQUIRED>: {name} - {username}")
    link_text = str(args.get("link_text") or "Click here to confirm or dispute this activity")

    body = template
    for placeholder, value in (
        ("%DESCRIPTION%", plain_summary(description)),
        ("%ALERTDESCRIPTION%", plain_summary(description)),
        ("%DESC%", plain_summary(description)),
        ("%ALERTNAME%", name),
        ("%ALERT_NAME%", name),
        ("%USERNAME%", username),
        ("%SOURCEACCOUNT%", username),
        ("%SOURCE_HOST%", host),
        ("%SOURCEHOSTNAME%", host),
        ("%DATE%", occurred),
        ("%EVENTDATE%", occurred),
        ("%CASEID%", issue_id),
        ("%ALERTID%", issue_id),
        ("%INCIDENTLINK%", f"{demisto.demistoUrls().get('investigation', '')}"),
    ):
        body = body.replace(placeholder, str(value))
    body = body.replace("%LINK%", f'<a href="{link}">{link_text}</a>')
    body = re.sub(r"%[A-Z_]+%", "N/A", body)  # any placeholder this issue has no value for

    fields = {
        "emailnewrecipients": ",".join(recipients),
        "addcctoemail": ",".join(cc),
        "emailnewsubject": subject,
        "emailnewbody": body,
    }
    last_error = None
    for command in SET_COMMANDS:
        reply = demisto.executeCommand(command, fields)
        if not is_error(reply):
            last_error = None
            break
        last_error = f"{command}: {get_error(reply)}"
    if last_error:
        return_error(f"could not write the email fields: {last_error}")

    outputs.update({"Subject": subject, "Link": link, "TaskId": task_id, "SetWith": command})
    return_results(
        CommandResults(
            readable_output=f"Email prepared for {', '.join(recipients)} (cc "
            f"{', '.join(cc) or 'none'}): {subject}\n"
            f"Form link targets task {task_id} ('{task_name}').",
            outputs_prefix="UtilityEmail",
            outputs=outputs,
        )
    )


if __name__ in ("__main__", "__builtin__", "builtins"):
    main()
