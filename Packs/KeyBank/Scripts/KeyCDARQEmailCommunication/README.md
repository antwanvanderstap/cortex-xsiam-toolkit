# Key-CDA-RQEmailCommunication

Prepares the user-confirmation email for a ReliaQuest case on XSIAM and writes the
fields `SendEmailReply` reads. Port of XSOAR's `Key-Reliaquest-EmailCommunication`.
Deployed to PROD as part of the FIELD TEST copy of `KB - CDA - ReliaQuest Ticket
Handling` by `scripts/rq_field_test.py`. Template body: `Packs/KeyBank/Lists/template_RQGeneric.html`.

| Argument | Default | Meaning |
| --- | --- | --- |
| `collection_task_id` | `12` | Playbook task the data-collection link completes |
| `template_list` | `template_RQGeneric` | XSIAM list holding the HTML body |
| `recipients` | | Override; the analyst-fallback task passes the typed address |
| `cc` | | Override for the CC line |
| `cc_manager` | `true` | CC the source account's manager / TLA owner from Enrichment |

Recipient order when `recipients` is not passed: `Enrichment.User.Email_Recipients.email_to_recipient`
(what `Key - CDA - Enrichments` already resolved: the person for a human account, the owning
group's mailbox for an NHID), then `RQ.Parse.UserEmail`, then the ServiceNow / AD mail of a human
account. An NHID's own AD mailbox is never used. CC: `Email_Recipients.email_cc_recipient`, else
the SN manager fields. When nothing resolves the script returns `RQEmail.Found = false` and the
playbook asks the analyst for an address.

The body carries no `import demistomock` / `from CommonServerPython import *`: the XSIAM runtime
injects both, and the docker image has no `demistomock` module. The first field-test run (issue
203382012 in case 495951, 2026-11-03) crashed on exactly that line; fixed in automation v3.
