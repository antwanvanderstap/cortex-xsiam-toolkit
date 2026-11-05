# Key-CDA-UtilityEmail

The prepare step of the `KB - Utility Email` sub-playbook (built and deployed by
`scripts/utility_email.py`). Resolves who to email, fills an HTML template list, generates the
data-collection form link and writes the fields `SendEmailReply` and the Email Threads tab read
(`emailnewrecipients`, `addcctoemail`, `emailnewsubject`, `emailnewbody`).

| Argument | Default | Meaning |
| --- | --- | --- |
| `recipients` | | To line, comma-separated. Empty: issue field `emailnewrecipients`, then `Enrichment.User.Email_Recipients` |
| `cc` | | CC line. Empty: issue field `addcctoemail`, then the manager from Enrichment |
| `subject` | | Empty: `<RESPONSE REQUIRED>: <issue name> - <user>` |
| `body_text` | | Text for `%DESCRIPTION%`. Empty: the issue's `alertdescription` field, else its details (a ReliaQuest ticket keeps only its SUMMARY) |
| `template_list` | `template_SOC_generic` | XSIAM list holding the HTML body; must contain `%LINK%` |
| `collection_task_name` | `Confirm activity with user` | Data-collection task the link completes, found at run time with `GetAlertTasks` (works inside a sub-playbook) |
| `collection_task_id` | | Fallback task id when the name lookup finds nothing |
| `cc_manager` | `true` | CC the manager / owner from Enrichment when no `cc` is given |
| `link_text` | `Click here to confirm or dispute this activity` | Anchor text of the form link |

Outputs `UtilityEmail.Found`, `Recipients`, `CC`, `Subject`, `Link`, `TaskId`. "No recipient" is
not an error: `Found` is false and the playbook asks the analyst.

## KB - Utility Email (the playbook)

Inputs `recipients`, `cc`, `subject`, `body_text`, `template_list`, `resolve_recipients` (true: run
`Key - CDA - Set Recipients for Email Sending` when `recipients` is empty), `auto_send` (false:
the analyst sends from the Email Threads tab, the house default; true: `SendEmailReply`),
`mail_sender_instance` (`MicrosoftGraphMail_SOC_Sender`). Outputs `UtilityEmail.Answer` (Yes / No
from the form), `UtilityEmail.Findings`, `UtilityEmail.Sent` plus the script's outputs. The form
waits 2 days. Every failure inside is caught and noted, so a caller never fails on the email step.

Rules learned the hard way: no `import demistomock` / `from CommonServerPython import *` in the
body (the XSIAM runtime injects both); the collection task is looked up by name, never by a
fixed number, because inside a sub-playbook the running task id differs from the YAML id.

First verified on DEV 2026-11-05: issue 10846, called nested from a wrapper playbook, found the
task, built the link, set the fields, and parked on the form.
