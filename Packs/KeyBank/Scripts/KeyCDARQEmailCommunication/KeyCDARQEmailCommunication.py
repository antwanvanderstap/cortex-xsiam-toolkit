"""Key-CDA-RQEmailCommunication (XSIAM)

Prepares the "confirm this activity" email for a ReliaQuest case and writes the
fields SendEmailReply reads (emailnewrecipients, addcctoemail, emailnewsubject,
emailnewbody). Port of XSOAR's Key-Reliaquest-EmailCommunication for XSIAM, where
the ticket details live in the alert description and RQ.Parse.* (Key-CDA-RQParseDisplay)
instead of ServiceNow fields.

Recipient, in order: the ``recipients`` argument, the address Key - CDA - Enrichments
already worked out (Enrichment.User.Email_Recipients.email_to_recipient: the person
for a human account, the owning group's mailbox for an NHID), RQ.Parse.UserEmail, the
ServiceNow or AD mail of a human account. A service account's own AD mailbox is never
used. CC: Enrichment.User.Email_Recipients.email_cc_recipient (the manager), else the
SN manager fields. The data-collection link points at the playbook task named by
``collection_task_id``, so that task number must match the playbook.

Outputs RQEmail.Found (true when an email can be sent), RQEmail.Recipients,
RQEmail.CC, RQEmail.Subject, RQEmail.Link. Never errors on "no recipient": the
playbook branches on RQEmail.Found and asks the analyst instead.

Author: Antwan van der Stap. FIELD TEST copy, 2026-11-03.
"""

import re

# No `import demistomock` / `from CommonServerPython import *` here: the XSIAM
# script runtime injects `demisto` and CommonServerPython itself, and the docker
# image has no demistomock module (first field-test run, issue 203382012, crashed on it).

DEFAULT_TEMPLATE = "template_RQGeneric"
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


def find_emails(node, skip=("ManagerDetails",)):
    """Every email-looking value under node, skipping the named sub-keys."""
    found = []
    if isinstance(node, dict):
        for key, value in node.items():
            if key in skip:
                continue
            found += find_emails(value, skip)
    elif isinstance(node, list):
        for item in node:
            found += find_emails(item, skip)
    elif isinstance(node, str) and EMAIL_RE.fullmatch(node.strip()):
        found.append(node.strip())
    return found


def summary_of(details):
    match = re.search(
        r"(?s)#+\s*SUMMARY:\s*_{5,}\s*(.*?)\s*#+\s*(?:ANALYSIS|RECOMMENDATION)", details or ""
    )
    text = match.group(1) if match else (details or "")[:1500]
    text = text.replace("[dot]", ".").replace("hxxp", "http")
    return text.replace("\n", "<br>")


def main():
    args = demisto.args()
    context = demisto.context() or {}
    issue = demisto.incident() or {}
    custom = issue.get("CustomFields") or {}
    parse = context.get("RQ", {}).get("Parse") if isinstance(context.get("RQ"), dict) else {}
    parse = first(parse) or {}
    user = first(dt(context, "Enrichment.User")) or {}
    is_nhid = str(first(user.get("Account_Type")) or "").upper() == "NHID"

    def clean(value):
        value = str(first(value) or "").strip()
        return value if EMAIL_RE.fullmatch(value) else ""

    recipients = [r.strip() for r in argToList(args.get("recipients")) if r.strip()]
    if not recipients:
        candidates = [
            dt(context, "Enrichment.User.Email_Recipients.email_to_recipient"),
            first(parse.get("UserEmail")) or dt(context, "RQ.Parse.UserEmail"),
            dt(context, "Enrichment.User.SN_User.SN_User_Results_Email"),
            "" if is_nhid else dt(context, "Enrichment.User.AD.AD_Results_Email"),
        ]
        recipients = [clean(c) for c in candidates if clean(c)][:1]
    if not recipients:  # older enrichment shape (SourceAccount), minus the manager block
        recipients = find_emails(dt(context, "Enrichment.SourceAccount") or {})[:1]

    cc = [c.strip() for c in argToList(args.get("cc")) if c.strip()]
    if not cc and argToBoolean(args.get("cc_manager", "true")):
        for path in (
            "Enrichment.User.Email_Recipients.email_cc_recipient",
            "Enrichment.User.SN_Manager.SN_Users_Manager_Email",
            "Enrichment.User.SN_Manager.SN_Nhids_Manager_Email",
            "Enrichment.SourceAccount.ManagerDetails.Email",
            "Enrichment.SourceAccount.tla_owner_email",
        ):
            manager = clean(dt(context, path))
            if manager and manager not in recipients:
                cc = [manager]
                break

    ticket = first(parse.get("Ticket")) or (issue.get("name") or "").split(" - ")[0]
    rule = str(first(parse.get("Rule")) or issue.get("name") or "N/A")
    if ticket and rule.startswith(str(ticket)):  # issue names start with the ticket already
        rule = rule[len(str(ticket)) :].lstrip(" -") or rule
    username = (
        first(parse.get("PrimaryUser"))
        or first(parse.get("Username"))
        or (recipients[0].split("@")[0] if recipients else "N/A")
    )
    host = (
        first(parse.get("PrimaryHost"))
        or first(parse.get("Host"))
        or first(parse.get("HostIP"))
        or "N/A"
    )
    detected = (
        first(parse.get("Detected")) or issue.get("occurred") or issue.get("created") or "N/A"
    )
    details = issue.get("details") or custom.get("description") or ""
    outputs = {
        "Found": bool(recipients),
        "Recipients": ", ".join(recipients),
        "CC": ", ".join(cc),
        "Ticket": ticket,
    }
    if not recipients:
        return_results(
            CommandResults(
                readable_output="RQ email: no recipient could be resolved (no "
                "Enrichment.User.Email_Recipients, RQ.Parse.UserEmail, or user mail in context).",
                outputs_prefix="RQEmail",
                outputs=outputs,
            )
        )
        return

    task_id = str(args.get("collection_task_id") or "12")
    link_reply = demisto.executeCommand(
        "GetDataCollectionLink", {"task_id": task_id, "users": ",".join(recipients)}
    )
    if is_error(link_reply):
        return_error(f"GetDataCollectionLink failed for task {task_id}: {get_error(link_reply)}")
    contents = link_reply[0].get("Contents")
    if isinstance(contents, list):
        contents = contents[0] if contents else {}
    link = contents.get("url") if isinstance(contents, dict) else str(contents)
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

    subject = f"<RESPONSE REQUIRED>: ReliaQuest {ticket} - {rule} - {username}"
    body = (
        template.replace("%ALERT_NAME%", str(rule))
        .replace("%DESC%", summary_of(details))
        .replace("%CASEID%", str(issue.get("id", "")))
        .replace("%RQTICKET%", str(ticket))
        .replace("%USERNAME%", str(username))
        .replace("%DATE%", str(detected))
        .replace("%SOURCE_HOST%", str(host))
        .replace("%LINK%", f'<a href="{link}">Click here to confirm or dispute this activity</a>')
    )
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

    outputs.update({"Subject": subject, "Link": link, "SetWith": command})
    return_results(
        CommandResults(
            readable_output=f"RQ email prepared for {', '.join(recipients)} (cc "
            f"{', '.join(cc) or 'none'}): {subject}",
            outputs_prefix="RQEmail",
            outputs=outputs,
        )
    )


if __name__ in ("__main__", "__builtin__", "builtins"):
    main()
