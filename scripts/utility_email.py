"""Build and deploy ``KB - Utility Email``: one sub-playbook any investigation can call to
email a user and wait for their answer.

    python scripts/utility_email.py                       # build the YAML into Packs/, no writes
    python scripts/utility_email.py --commit              # write automation + playbook to DEV
    python scripts/utility_email.py --commit --profile default   # same, to PROD, when told to
    python scripts/utility_email.py --commit --only automation

Pieces, all with fixed ids so a re-run replaces rather than duplicates:

* automation ``Key-CDA-UtilityEmail`` (Packs/KeyBank/Scripts/KeyCDAUtilityEmail): resolves
  recipients, fills the template list, makes the data-collection link, sets the emailnew* fields.
* playbook ``KB - Utility Email``: inputs recipients / cc / subject / body_text / template_list /
  auto_send / mail_sender_instance / resolve_recipients; flow
  recipients given? -> (Key - CDA - Set Recipients for Email Sending) -> prepare -> recipient found?
  -> (analyst address form -> prepare again) -> auto send? -> (SendEmailReply) -> data-collection
  form "Confirm activity with user" (2-day SLA) -> outputs UtilityEmail.Answer / Findings.
  Errors inside are caught and noted, so a caller never fails because of the email step.

The house parts it reuses already exist on DEV and PROD: ``Key - CDA - Set Recipients for Email
Sending`` (5363fb9d), list ``template_SOC_generic``, ``GetAlertTasks`` +
``Core REST API_instance_1``, ``GetDataCollectionLink``, ``SendEmailReply`` and the
MicrosoftGraphMail_* senders.
"""

from __future__ import annotations

import argparse
import json
import sys
import uuid
from datetime import UTC, datetime
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent / "src"))

import yaml  # noqa: E402
from sync_content import Tenant, body_of, put_script, put_yaml  # noqa: E402

yaml.SafeLoader.add_constructor(
    "tag:yaml.org,2002:value", lambda loader, node: loader.construct_scalar(node)
)

PACK = HERE.parent / "Packs" / "KeyBank"
SHAPE_AUTOMATION = (
    "xsiam_dev",
    "84c99bef-d31c-403a-8e81-8c25cdb4f44d",
)  # Key-CDA-RQParseDisplay on DEV: a house automation's envelope
NS = uuid.UUID("6ba7b811-9dad-11d1-80b4-00c04fd430c8")  # uuid.NAMESPACE_URL
PLAYBOOK_ID = str(uuid.uuid5(NS, "keybank/xsiam/utility-email/playbook"))
AUTOMATION_ID = str(uuid.uuid5(NS, "keybank/xsiam/utility-email/automation"))
PLAYBOOK_NAME = "KB - Utility Email"
AUTOMATION_NAME = "Key-CDA-UtilityEmail"
SET_RECIPIENTS = "Key - CDA - Set Recipients for Email Sending"
TEMPLATE_LIST = "template_SOC_generic"
COLLECTION_TASK_NAME = "Confirm activity with user"
ANALYST_TASK_NAME = "Who should receive this email?"
TAGS = ["CDA", "Utility", "Email-Communication"]
OUTPUT_DIR = Path("~/xsiam/output").expanduser()
PLAYBOOK_FILE = PACK / "Playbooks" / "KB_-_Utility_Email.yml"
SCRIPT_FILE = PACK / "Scripts" / "KeyCDAUtilityEmail" / "KeyCDAUtilityEmail.py"


def task_uuid(number: str) -> str:
    return str(uuid.uuid5(NS, f"keybank/xsiam/utility-email/task/{number}"))


def base_task(number: str, kind: str, name: str, **inner) -> dict:
    tid = task_uuid(number)
    return {
        "id": number,
        "taskid": tid,
        "type": kind,
        "task": {
            "id": tid,
            "version": -1,
            "name": name,
            "type": kind,
            "iscommand": False,
            "brand": "",
            "playbooktaskmissingcomponent": None,
            "istaskmissingcomponenterrordismissed": False,
            **inner,
        },
        "separatecontext": False,
        "continueonerrortype": "",
        "note": False,
        "timertriggers": [],
        "ignoreworker": False,
        "skipunavailable": False,
        "quietmode": 0,
        "isoversize": False,
        "isautoswitchedtoquietmode": False,
    }


def at(task: dict, x: int, y: int) -> dict:
    task["view"] = json.dumps({"position": {"x": x, "y": y}}, indent=2)
    return task


def question(
    qid: str, label: str, qtype: str, required: bool, options: list[str] | None = None
) -> dict:
    return {
        "id": qid,
        "label": "",
        "labelarg": {"simple": label},
        "required": required,
        "gridcolumns": [],
        "defaultrows": [],
        "type": qtype,
        "options": [],
        "optionsarg": [{"simple": o} for o in options or []],
        "fieldassociated": "",
        "placeholder": "",
        "tooltip": "",
        "readonly": False,
    }


def collection(
    number: str, name: str, title: str, questions: list[dict], days: int, description: str = ""
) -> dict:
    task = base_task(number, "collection", name, description=description)
    # pushLinkToContext, as the house playbooks do: the link is mailed by the prepare step /
    # SendEmailReply, never by the collection task itself.
    task["message"] = {
        "to": None,
        "subject": None,
        "body": None,
        "methods": ["pushLinkToContext"] if days else [],
        "format": "",
        "bcc": None,
        "cc": None,
        "timings": {
            "retriescount": 2,
            "retriesinterval": 360,
            "completeafterreplies": 1,
            "completeafterv2": True,
            "completeaftersla": False,
        },
    }
    task["form"] = {
        "questions": questions,
        "title": title,
        "description": "",
        "sender": "",
        "expired": False,
        "totalanswers": 0,
        "syncid": "",
    }
    if days:
        task["sla"] = {"minutes": 0, "hours": 0, "days": days, "weeks": 0}
    task["quietmode"] = 2
    return task


def condition(
    number: str,
    name: str,
    description: str,
    label: str,
    groups: list[list[dict]],
    yes: str,
    default: str,
) -> dict:
    task = base_task(number, "condition", name, description=description)
    task["conditions"] = [{"label": label, "condition": groups}]
    task["nexttasks"] = {"#default#": [default], label: [yes]}
    return task


def ctx(path: str) -> dict:
    return {"value": {"simple": path}, "iscontext": True}


def regular(
    number: str,
    name: str,
    script: str,
    args: dict[str, str],
    next_: str,
    error: str | None = None,
    description: str = "",
) -> dict:
    task = base_task(number, "regular", name, scriptName=script, description=description)
    task["scriptarguments"] = {k: {"simple": v} for k, v in args.items()}
    task["nexttasks"] = {"#none#": [next_]}
    if error:
        task["nexttasks"]["#error#"] = [error]
        task["continueonerror"] = True
        task["continueonerrortype"] = "errorPath"
    return task


def prepare_args(recipients: str) -> dict[str, str]:
    args = {
        "collection_task_name": COLLECTION_TASK_NAME,
        "template_list": "${inputs.template_list}",
        "subject": "${inputs.subject}",
        "body_text": "${inputs.body_text}",
        "cc": "${inputs.cc}",
    }
    if recipients:
        args["recipients"] = recipients
    return args


def build_playbook() -> dict:
    inputs = [
        (
            "recipients",
            "",
            "To line, comma-separated. Empty: resolved from the issue's emailnewrecipients field, "
            "Key - CDA - Set Recipients for Email Sending (when resolve_recipients is true) or "
            "Enrichment.User.Email_Recipients.",
        ),
        ("cc", "", "CC line. Empty: the manager / owner from Set Recipients or Enrichment."),
        ("subject", "", "Empty: '<RESPONSE REQUIRED>: <issue name> - <user>'."),
        (
            "body_text",
            "",
            "Text for the %DESCRIPTION% placeholder of the template. Empty: the issue's "
            "alertdescription field, else its details.",
        ),
        (
            "template_list",
            TEMPLATE_LIST,
            "XSIAM list holding the HTML email body (%DESCRIPTION% and %LINK% placeholders).",
        ),
        (
            "resolve_recipients",
            "true",
            "true: run Key - CDA - Set Recipients for Email Sending when recipients is empty.",
        ),
        (
            "auto_send",
            "false",
            "true: send through SendEmailReply at once. false: the analyst sends from the Email "
            "Threads tab (house default).",
        ),
        (
            "mail_sender_instance",
            "MicrosoftGraphMail_SOC_Sender",
            "Graph Mail instance SendEmailReply sends through when auto_send is true.",
        ),
    ]
    outputs = [
        ("UtilityEmail.Found", "true when an email could be prepared", "boolean"),
        ("UtilityEmail.Recipients", "To line used", "string"),
        ("UtilityEmail.CC", "CC line used", "string"),
        ("UtilityEmail.Subject", "Subject used", "string"),
        ("UtilityEmail.Link", "Data-collection form link embedded in the body", "string"),
        ("UtilityEmail.Sent", "true when SendEmailReply sent it (auto_send)", "boolean"),
        (
            "UtilityEmail.Answer",
            "User's answer to 'Was this expected activity?' (Yes / No / empty on timeout)",
            "string",
        ),
        ("UtilityEmail.Findings", "User's free-text explanation", "string"),
    ]
    pb = {
        "id": PLAYBOOK_ID,
        "version": -1,
        "vcShouldKeepItemLegacyProdMachine": False,
        "name": PLAYBOOK_NAME,
        "description": (
            "Generic user communication for any investigation: resolve who to email (Set "
            "Recipients / Enrichment / input), "
            "prepare the template email with a data-collection link (Key-CDA-UtilityEmail), send "
            "it (automatically via "
            "SendEmailReply when auto_send is true, otherwise the analyst sends from the Email "
            "Threads tab), then wait up to "
            "2 days for the user's answer on the form and expose it as UtilityEmail.Answer / "
            "UtilityEmail.Findings.\n\n"
            "Call it as a sub-playbook after enrichment. Every failure inside is caught and noted "
            "in the war room, so the "
            "caller continues. Built by scripts/utility_email.py (cortex-xsiam-toolkit), "
            f"{datetime.now(UTC).date()}. Author: Antwan van der Stap."
        ),
        "tags": TAGS,
        "starttaskid": "0",
        "quiet": False,
        "inputs": [
            {
                "key": k,
                "value": {"simple": v},
                "required": False,
                "description": d,
                "playbookInputQuery": None,
            }
            for k, v, d in inputs
        ],
        "inputSections": [
            {
                "inputs": [k for k, _, _ in inputs],
                "name": "General (Inputs group)",
                "description": "Generic group for inputs",
            }
        ],
        "outputs": [{"contextPath": p, "description": d, "type": t} for p, d, t in outputs],
        "outputSections": [
            {
                "outputs": [p for p, _, _ in outputs],
                "name": "General (Outputs group)",
                "description": "Generic group for outputs",
            }
        ],
        "tasks": {},
    }
    t = pb["tasks"]
    start = base_task("0", "start", "")
    start["nexttasks"] = {"#none#": ["1"]}
    t["0"] = start

    t["1"] = condition(
        "1",
        "Recipients given?",
        "The caller passed a To line.",
        "yes",
        [[{"operator": "isNotEmpty", "left": ctx("inputs.recipients")}]],
        yes="3",
        default="2",
    )
    t["2"] = condition(
        "2",
        "Resolve recipients from enrichment?",
        "resolve_recipients input; needs Enrichment.User in context (Key - CDA - Enrichments).",
        "yes",
        [[{"operator": "isTrue", "left": ctx("inputs.resolve_recipients")}]],
        yes="4",
        default="3",
    )
    setr = base_task(
        "4",
        "playbook",
        SET_RECIPIENTS,
        playbookName=SET_RECIPIENTS,
        description="House recipient logic: Enrichment.User.Email_Recipients, executives and "
        "assistants, analyst form when nothing is found. Writes emailnewrecipients / addcctoemail.",
    )
    setr["nexttasks"] = {"#none#": ["3"]}
    setr["continueonerror"] = True
    setr["loop"] = {"iscommand": False, "exitCondition": "", "wait": 1, "max": 0}
    t["4"] = setr

    t["3"] = regular(
        "3",
        "Prepare the email",
        AUTOMATION_NAME,
        prepare_args("${inputs.recipients}"),
        next_="5",
        error="12",
        description="Resolves To/CC, fills the template, makes the form link for the task named "
        "'Confirm activity with user' and sets the emailnew* fields.",
    )
    t["5"] = condition(
        "5",
        "Recipient found?",
        "UtilityEmail.Found from the prepare step.",
        "yes",
        [[{"operator": "isTrue", "left": ctx("UtilityEmail.Found")}]],
        yes="6",
        default="10",
    )
    ask_analyst = collection(
        "10",
        ANALYST_TASK_NAME,
        "No recipient could be resolved for this email",
        [
            question(
                "0",
                "Email address(es) of the person to contact, comma-separated",
                "shortText",
                True,
            )
        ],
        days=0,
        description="Analyst fallback when neither the inputs nor the enrichment gave an address.",
    )
    ask_analyst["nexttasks"] = {"#none#": ["11"]}
    t["10"] = ask_analyst
    t["11"] = regular(
        "11",
        "Prepare the email (analyst-supplied address)",
        AUTOMATION_NAME,
        prepare_args(f"${{{ANALYST_TASK_NAME}.Answers.0}}"),
        next_="6",
        error="12",
    )

    t["6"] = condition(
        "6",
        "Send automatically?",
        "auto_send input. Otherwise the analyst sends the prepared email from the Email Threads "
        "tab.",
        "yes",
        [[{"operator": "isTrue", "left": ctx("inputs.auto_send")}]],
        yes="7",
        default="8",
    )
    t["7"] = regular(
        "7",
        "Send email (SendEmailReply)",
        "SendEmailReply",
        {"mail_sender_instance": "${inputs.mail_sender_instance}", "new_thread": "true"},
        next_="15",
        error="12",
        description="Email Communication pack: new thread from the emailnew* fields.",
    )
    t["15"] = regular(
        "15", "Mark as sent", "Set", {"key": "UtilityEmail.Sent", "value": "true"}, next_="8"
    )

    wait = collection(
        "8",
        COLLECTION_TASK_NAME,
        "Please confirm this activity",
        [
            question("0", "Was this expected activity?", "singleSelect", True, ["Yes", "No"]),
            question(
                "1",
                "Please explain (change record, business reason, anything else we should know)",
                "longText",
                False,
            ),
        ],
        days=2,
        description="MANUAL SEND: when auto_send is false, open the Email Threads tab and send "
        "the prepared email now. "
        "The user's form answer completes this task; it times out after 2 days.",
    )
    wait["nexttasks"] = {"#none#": ["9"]}
    t["8"] = wait
    t["9"] = regular(
        "9",
        "Record the answer",
        "Set",
        {"key": "UtilityEmail.Answer", "value": f"${{{COLLECTION_TASK_NAME}.Answers.0}}"},
        next_="13",
    )
    t["13"] = regular(
        "13",
        "Record the findings",
        "Set",
        {"key": "UtilityEmail.Findings", "value": f"${{{COLLECTION_TASK_NAME}.Answers.1}}"},
        next_="14",
    )

    t["12"] = regular(
        "12",
        "Email could not be prepared or sent",
        "Print",
        {
            "value": "KB - Utility Email: the email step failed and was skipped. Last entries: "
            "${lastCompletedTaskEntries}"
        },
        next_="14",
        description="Caught here so the calling playbook continues.",
    )
    done = base_task("14", "title", "Done")
    done["nexttasks"] = {}
    t["14"] = done

    layout = {
        "0": (450, 50),
        "1": (450, 200),
        "2": (450, 370),
        "4": (700, 540),
        "3": (450, 720),
        "5": (450, 890),
        "10": (800, 1060),
        "11": (800, 1230),
        "6": (450, 1060),
        "7": (250, 1230),
        "15": (250, 1400),
        "8": (450, 1570),
        "9": (450, 1740),
        "13": (450, 1910),
        "12": (1100, 890),
        "14": (450, 2080),
    }
    for number, (x, y) in layout.items():
        at(t[number], x, y)
    pb["view"] = json.dumps(
        {
            "linkLabelsPosition": {},
            "paper": {"dimensions": {"height": 2250, "width": 1300, "x": 50, "y": 50}},
        },
        indent=2,
    )
    return pb


def build_automation(shape: dict) -> dict:
    body = body_of(shape)
    for key in (
        "script",
        "scriptTarget",
        "sortValues",
        "searchableName",
        "propagationLabels",
        "prevName",
        "shouldCommit",
        "commitMessage",
        "roles",
        "mappingId",
        "packID",
        "packName",
        "itemVersion",
        "fromServerVersion",
        "toServerVersion",
        "definitionId",
        "vcShouldIgnore",
        "vcShouldKeepItemLegacyProdMachine",
    ):
        body.pop(key, None)
    text = SCRIPT_FILE.read_text()
    body.update(
        {
            "id": AUTOMATION_ID,
            "name": AUTOMATION_NAME,
            "version": -1,
            "script": text,
            "comment": text.split('"""')[1].strip(),
            "tags": TAGS,
            "enabled": True,
            "system": False,
            "locked": False,
            "hidden": False,
            "arguments": [
                {
                    "name": "recipients",
                    "description": "To line (comma-separated). Empty: issue field "
                    "emailnewrecipients, then Enrichment.User.Email_Recipients",
                    "required": False,
                    "isArray": True,
                    "secret": False,
                },
                {
                    "name": "cc",
                    "description": "CC line. Empty: issue field addcctoemail, then the manager "
                    "from Enrichment",
                    "required": False,
                    "isArray": True,
                    "secret": False,
                },
                {
                    "name": "subject",
                    "description": "Empty: '<RESPONSE REQUIRED>: <issue name> - <user>'",
                    "required": False,
                    "isArray": False,
                    "secret": False,
                },
                {
                    "name": "body_text",
                    "description": "Text for %DESCRIPTION%. Empty: the issue's alertdescription "
                    "field, else its details",
                    "required": False,
                    "isArray": False,
                    "secret": False,
                },
                {
                    "name": "template_list",
                    "description": "XSIAM list holding the HTML body",
                    "defaultValue": TEMPLATE_LIST,
                    "required": False,
                    "isArray": False,
                    "secret": False,
                },
                {
                    "name": "collection_task_name",
                    "description": "Name of the data-collection task the form link completes "
                    "(found via GetAlertTasks, may be in a sub-playbook)",
                    "defaultValue": COLLECTION_TASK_NAME,
                    "required": False,
                    "isArray": False,
                    "secret": False,
                },
                {
                    "name": "collection_task_id",
                    "description": "Fallback task id when the name lookup finds nothing",
                    "required": False,
                    "isArray": False,
                    "secret": False,
                },
                {
                    "name": "cc_manager",
                    "description": "CC the manager / owner from Enrichment when no cc is given",
                    "defaultValue": "true",
                    "required": False,
                    "isArray": False,
                    "secret": False,
                    "auto": "PREDEFINED",
                    "predefined": ["true", "false"],
                },
                {
                    "name": "link_text",
                    "description": "Anchor text of the form link",
                    "defaultValue": "Click here to confirm or dispute this activity",
                    "required": False,
                    "isArray": False,
                    "secret": False,
                },
            ],
            "outputs": [
                {
                    "contextPath": "UtilityEmail.Found",
                    "description": "true when a recipient was resolved and the fields were set",
                    "type": "boolean",
                },
                {
                    "contextPath": "UtilityEmail.Recipients",
                    "description": "To line",
                    "type": "string",
                },
                {"contextPath": "UtilityEmail.CC", "description": "CC line", "type": "string"},
                {
                    "contextPath": "UtilityEmail.Subject",
                    "description": "Subject set on emailnewsubject",
                    "type": "string",
                },
                {
                    "contextPath": "UtilityEmail.Link",
                    "description": "Data-collection link embedded in the body",
                    "type": "string",
                },
                {
                    "contextPath": "UtilityEmail.TaskId",
                    "description": "Running task id the link completes",
                    "type": "string",
                },
            ],
        }
    )
    return body


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument(
        "--profile",
        default="xsiam_dev",
        help="target tenant profile (default: xsiam_dev; 'default' = PROD)",
    )
    parser.add_argument(
        "--commit", action="store_true", help="write to the tenant (otherwise build only)"
    )
    parser.add_argument(
        "--only",
        choices=["automation", "playbook"],
        default=None,
        help="with --commit: write just this one item",
    )
    parser.add_argument("--timeout", type=int, default=120)
    args = parser.parse_args()

    playbook = build_playbook()
    PLAYBOOK_FILE.write_text(
        yaml.safe_dump(playbook, sort_keys=False, allow_unicode=True, width=1000)
    )
    print(
        f"playbook   {PLAYBOOK_ID}  '{PLAYBOOK_NAME}'  {len(playbook['tasks'])} tasks -> "
        f"{PLAYBOOK_FILE.relative_to(HERE.parent)}"
    )

    shape_tenant = Tenant(SHAPE_AUTOMATION[0], timeout=args.timeout)
    shape = shape_tenant.call(f"/automation/load/{SHAPE_AUTOMATION[1]}", {})
    automation = build_automation(shape)
    print(f"automation {AUTOMATION_ID}  '{AUTOMATION_NAME}'  {len(automation['script'])} chars")

    if not args.commit:
        print("\nbuild only; add --commit to write to the tenant")
        return 0

    target = Tenant(args.profile, timeout=args.timeout)
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%S")
    ok = True
    want = lambda item: args.only in (None, item)  # noqa: E731
    if want("automation"):
        ok = put_script(target, args.profile, automation) and ok
    if want("playbook"):
        try:  # keep what the tenant holds under this id before replacing it
            existing = target.export_yaml(PLAYBOOK_ID)
            backup = OUTPUT_DIR / f"playbook_{PLAYBOOK_ID[:8]}_{args.profile}_{stamp}.yml"
            backup.write_text(existing)
            print(f"  previous playbook export kept at {backup}")
        except Exception:  # noqa: BLE001 — first write: nothing to keep
            pass
        ok = put_yaml(target, args.profile, PLAYBOOK_FILE.read_text(), playbook) and ok
    print(
        "\nwritten and verified"
        if ok
        else "\nsomething was not verified; see above (a fresh item reports 'holds something "
        "else' — read it back)"
    )
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
