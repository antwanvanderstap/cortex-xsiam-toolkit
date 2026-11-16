"""Build and deploy the FIELD TEST copy of the ReliaQuest playbook with user communication.

    # build the YAML into Packs/ and say what would be written (no tenant writes)
    python scripts/rq_field_test.py

    # write list, automation and playbook to PROD and verify each by re-reading
    python scripts/rq_field_test.py --commit

What it makes, all with fixed ids so a re-run replaces rather than duplicates:

* list ``template_RQGeneric`` (HTML body, from Packs/KeyBank/Lists/template_RQGeneric.html)
* automation ``Key-CDA-RQEmailCommunication`` (Packs/KeyBank/Scripts/KeyCDARQEmailCommunication)
* playbook ``KB - CDA - ReliaQuest Ticket Handling - FIELD TEST``: the tenant's
  ``KB - CDA - ReliaQuest Ticket Handling`` (cf3cdd3f) exported as YAML, renamed,
  re-identified and tagged FIELD-TEST, with the communication branch added after
  Enrichments: contact gate -> prepare email -> (analyst fallback) -> SendEmailReply
  -> data-collection form (3-day SLA) -> confirmed / not confirmed notes -> Done.

Nothing points a trigger at the copy: the requester runs it by hand on a case.
Source-playbook export is kept under ~/xsiam/output as the backup of what was copied.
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
from edit_list import LIST_SAVE_PATH, LISTS_PATH, XsoarClient  # noqa: E402
from sync_content import Tenant, body_of, put_script, put_yaml  # noqa: E402

yaml.SafeLoader.add_constructor(
    "tag:yaml.org,2002:value", lambda loader, node: loader.construct_scalar(node)
)

PACK = HERE.parent / "Packs" / "KeyBank"
SOURCE_PLAYBOOK_ID = "cf3cdd3f-c1da-41db-83c4-102e1dbc7fdd"
SHAPE_AUTOMATION = (
    "xsiam_dev",
    "84c99bef-d31c-403a-8e81-8c25cdb4f44d",
)  # Key-CDA-RQParseDisplay on DEV: same author, same tenant family
NS = uuid.UUID("6ba7b811-9dad-11d1-80b4-00c04fd430c8")  # uuid.NAMESPACE_URL
PLAYBOOK_ID = str(uuid.uuid5(NS, "keybank/xsiam/rq-field-test/playbook"))
AUTOMATION_ID = str(uuid.uuid5(NS, "keybank/xsiam/rq-field-test/automation"))
PLAYBOOK_NAME = "KB - CDA - ReliaQuest Ticket Handling - FIELD TEST"
AUTOMATION_NAME = "Key-CDA-RQEmailCommunication"
LIST_NAME = "template_RQGeneric"
TAGS = ["CTR", "FIELD-TEST", "RQ-Communication"]
COLLECTION_TASK = "12"
ERROR_EMAIL = "cyber_security_content_authors@keybank.com"
OUTPUT_DIR = Path("~/xsiam/output").expanduser()
PLAYBOOK_FILE = PACK / "Playbooks" / "KB_-_CDA_-_ReliaQuest_Ticket_Handling_-_FIELD_TEST.yml"
SCRIPT_FILE = PACK / "Scripts" / "KeyCDARQEmailCommunication" / "KeyCDARQEmailCommunication.py"
TEMPLATE_FILE = PACK / "Lists" / "template_RQGeneric.html"


def task_uuid(number: str) -> str:
    return str(uuid.uuid5(NS, f"keybank/xsiam/rq-field-test/task/{number}"))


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
    number: str, name: str, title: str, questions: list[dict], to: str | None, days: int
) -> dict:
    task = base_task(number, "collection", name)
    task["message"] = {
        "to": {"simple": to} if to else None,
        "subject": None,
        "body": None,
        "methods": [],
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


def build_playbook(source: dict) -> dict:
    """The FIELD TEST playbook from the tenant's export of the source playbook."""
    pb = dict(source)
    for key in (
        "version",
        "modified",
        "created",
        "sortValues",
        "sizeInBytes",
        "primaryTerm",
        "sequenceNumber",
        "commitMessage",
        "shouldCommit",
        "prevName",
        "modifiedBy",
        "itemVersion",
        "dirtyInputs",
    ):
        pb.pop(key, None)
    pb["id"] = PLAYBOOK_ID
    pb["name"] = PLAYBOOK_NAME
    pb["version"] = -1
    pb["tags"] = TAGS
    pb["quiet"] = False  # a field test wants its war-room entries visible
    pb["description"] = (
        f"FIELD TEST copy ({datetime.now(UTC).date()}) of 'KB - CDA - ReliaQuest Ticket Handling' "
        f"({SOURCE_PLAYBOOK_ID[:8]}, v{source.get('version')}) with user communication added "
        "after Enrichments, "
        "as XSOAR's 'Key - SIEM - Reliaquest' had it: resolve the user's email from RQ.Parse / "
        "Enrichment, "
        f"send the {LIST_NAME} email through SendEmailReply, and wait up to 3 days on the "
        "data-collection form.\n\n"
        "Not wired to a trigger: run by hand on a ReliaQuest case to field test. Built by "
        "scripts/rq_field_test.py "
        "(cortex-xsiam-toolkit). Author of the addition: Antwan van der Stap."
    )
    tasks = pb["tasks"]
    for number in ("8", "9", "10", "11", "12", "13", "14", "15", "16", "17", "18", "19"):
        if number in tasks:
            raise SystemExit(
                f"source playbook already has a task {number}; the build assumes tasks 0-7"
            )

    # Enrichments (3) used to end at Done (5); it now enters the communication branch.
    tasks["3"]["nexttasks"] = {"#none#": ["8"]}

    gate = condition(
        "8",
        "Contact the user?",
        "Yes when the parsed RQ ticket names a human user (RQ.Parse.UserIsSystem is false and a "
        "username or email was found). "
        "System accounts and tickets without a user go straight to Done, as the SYSTEM branch did "
        "on XSOAR.",
        "yes",
        [
            [{"operator": "isFalse", "left": ctx("RQ.Parse.UserIsSystem")}],
            [
                {"operator": "isNotEmpty", "left": ctx("RQ.Parse.UserEmail")},
                {"operator": "isNotEmpty", "left": ctx("RQ.Parse.Username")},
            ],
        ],
        yes="9",
        default="5",
    )
    prep = base_task(
        "9",
        "regular",
        "Prepare the user email",
        scriptName=AUTOMATION_NAME,
        description="Resolves the recipient (RQ.Parse.UserEmail, else the enriched source "
        "account's email; manager on CC), "
        f"fills list {LIST_NAME}, makes the data-collection link for task {COLLECTION_TASK} and "
        "sets the emailnew* fields.",
    )
    prep["scriptarguments"] = {
        "collection_task_id": {"simple": COLLECTION_TASK},
        "template_list": {"simple": LIST_NAME},
    }
    prep["nexttasks"] = {"#none#": ["10"], "#error#": ["16"]}
    prep["continueonerror"] = True
    prep["continueonerrortype"] = "errorPath"

    found = condition(
        "10",
        "Recipient found?",
        "RQEmail.Found is set by the prepare step.",
        "yes",
        [[{"operator": "isTrue", "left": ctx("RQEmail.Found")}]],
        yes="11",
        default="18",
    )

    send = base_task(
        "11",
        "regular",
        "Send email to user",
        scriptName="SendEmailReply",
        description="Email Communication pack: new thread from the emailnew* fields through the "
        "SOC sender.",
    )
    send["scriptarguments"] = {
        "mail_sender_instance": {"simple": "MicrosoftGraphMail_SOC_Sender"},
        "new_thread": {"simple": "true"},
    }
    send["nexttasks"] = {"#none#": [COLLECTION_TASK], "#error#": ["16"]}
    send["continueonerror"] = True
    send["continueonerrortype"] = "errorPath"

    ask = collection(
        COLLECTION_TASK,
        "Confirm activity with user",
        "Please confirm this activity",
        [
            question("0", "Was this expected activity?", "singleSelect", True, ["Yes", "No"]),
            question(
                "1", "If yes: the change record number or business reason", "shortText", False
            ),
            question("2", "Anything else we should know?", "longText", False),
        ],
        to="${issue.emailnewrecipients}",
        days=3,
    )
    ask["nexttasks"] = {"#none#": ["13"]}

    confirmed = condition(
        "13",
        "Did the user confirm?",
        "First answer of the form.",
        "yes",
        [
            [
                {
                    "operator": "isEqualString",
                    "left": ctx("Confirm activity with user.Answers.0"),
                    "right": {"value": {"simple": "Yes"}},
                }
            ]
        ],
        yes="14",
        default="15",
    )

    note_yes = base_task("14", "regular", "User confirmed: expected activity", scriptName="Print")
    note_yes["scriptarguments"] = {
        "value": {
            "simple": "User confirmed the activity as expected. Change record / reason: ${Confirm "
            "activity with user.Answers.1}. Notes: ${Confirm activity with user.Answers.2}"
        }
    }
    note_yes["nexttasks"] = {"#none#": ["5"]}

    note_no = base_task(
        "15", "regular", "Not confirmed or no reply: analyst review", scriptName="Print"
    )
    note_no["scriptarguments"] = {
        "value": {
            "simple": "User did NOT confirm the activity (answer: '${Confirm activity with "
            "user.Answers.0}') or did not reply within 3 days. Notes: ${Confirm activity with "
            "user.Answers.2}. Analyst review required."
        }
    }
    note_no["nexttasks"] = {"#none#": ["5"]}

    pre_err = base_task(
        "16", "regular", "Pre Error Handling Script", scriptName="Key-CDA-GetErrorsFromEntryCustom"
    )
    pre_err["scriptarguments"] = {"entry_id": {"simple": "${lastCompletedTaskEntries}"}}
    pre_err["nexttasks"] = {"#none#": ["17"]}

    err = base_task(
        "17",
        "playbook",
        "Key - CDA - Error Handling",
        playbookName="Key - CDA - Error Handling",
        description="To be used as a sub-playbook for specific error handling",
    )
    err["scriptarguments"] = {
        "CaseId": {"simple": "${issue.id}"},
        "ErrorReason": {"simple": "${ErrorEntries}"},
        "email_to": {"simple": ERROR_EMAIL},
    }
    err["loop"] = {"iscommand": False, "exitCondition": "", "wait": 1, "max": 0}

    fallback = collection(
        "18",
        "Enter the email address of the user to contact",
        "No email could be resolved for this ReliaQuest case",
        [
            question(
                "0", "Email address of the person to ask about this activity", "shortText", True
            )
        ],
        to=None,
        days=0,
    )
    fallback.pop("sla")
    fallback["nexttasks"] = {"#none#": ["19"]}

    retry = base_task(
        "19",
        "regular",
        "Prepare the user email (analyst-supplied address)",
        scriptName=AUTOMATION_NAME,
    )
    retry["scriptarguments"] = {
        "collection_task_id": {"simple": COLLECTION_TASK},
        "template_list": {"simple": LIST_NAME},
        "recipients": {"simple": "${Enter the email address of the user to contact.Answers.0}"},
    }
    retry["nexttasks"] = {"#none#": ["11"], "#error#": ["16"]}
    retry["continueonerror"] = True
    retry["continueonerrortype"] = "errorPath"

    # Positions: the branch hangs under Enrichments (265, 950); Done moves to the bottom.
    layout = {
        "8": (265, 1125),
        "9": (265, 1300),
        "10": (265, 1475),
        "18": (700, 1475),
        "19": (700, 1650),
        "11": (265, 1650),
        "12": (265, 1825),
        "13": (265, 2000),
        "14": (90, 2175),
        "15": (440, 2175),
        "16": (1000, 1300),
        "17": (1000, 1475),
    }
    for number, task in {
        "8": gate,
        "9": prep,
        "10": found,
        "11": send,
        COLLECTION_TASK: ask,
        "13": confirmed,
        "14": note_yes,
        "15": note_no,
        "16": pre_err,
        "17": err,
        "18": fallback,
        "19": retry,
    }.items():
        tasks[number] = at(task, *layout[number])
    at(tasks["5"], 265, 2350)
    pb["view"] = json.dumps(
        {
            "linkLabelsPosition": {},
            "paper": {"dimensions": {"height": 2500, "width": 1200, "x": 50, "y": 50}},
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
    body.update(
        {
            "id": AUTOMATION_ID,
            "name": AUTOMATION_NAME,
            "version": -1,
            "script": SCRIPT_FILE.read_text(),
            "comment": SCRIPT_FILE.read_text().split('"""')[1].strip(),
            "tags": ["CDA", "FIELD-TEST", "RQ-Communication"],
            "enabled": True,
            "system": False,
            "locked": False,
            "hidden": False,
            "arguments": [
                {
                    "name": "collection_task_id",
                    "description": "Playbook task number of the data-collection form the link "
                    "completes",
                    "defaultValue": COLLECTION_TASK,
                    "required": False,
                    "isArray": False,
                    "secret": False,
                },
                {
                    "name": "template_list",
                    "description": "XSIAM list holding the HTML email body",
                    "defaultValue": LIST_NAME,
                    "required": False,
                    "isArray": False,
                    "secret": False,
                },
                {
                    "name": "recipients",
                    "description": "Override: comma-separated recipients (the analyst fallback "
                    "passes the typed address)",
                    "required": False,
                    "isArray": True,
                    "secret": False,
                },
                {
                    "name": "cc",
                    "description": "Override for the CC line",
                    "required": False,
                    "isArray": True,
                    "secret": False,
                },
                {
                    "name": "cc_manager",
                    "description": "CC the source account's manager or TLA owner from Enrichment",
                    "defaultValue": "true",
                    "required": False,
                    "isArray": False,
                    "secret": False,
                    "auto": "PREDEFINED",
                    "predefined": ["true", "false"],
                },
            ],
            "outputs": [
                {
                    "contextPath": "RQEmail.Found",
                    "description": "true when a recipient was resolved and the fields were set",
                    "type": "boolean",
                },
                {"contextPath": "RQEmail.Recipients", "description": "To line", "type": "string"},
                {"contextPath": "RQEmail.CC", "description": "CC line", "type": "string"},
                {
                    "contextPath": "RQEmail.Subject",
                    "description": "Subject set on emailnewsubject",
                    "type": "string",
                },
                {
                    "contextPath": "RQEmail.Link",
                    "description": "Data-collection link embedded in the body",
                    "type": "string",
                },
                {
                    "contextPath": "RQEmail.Ticket",
                    "description": "ReliaQuest ticket number",
                    "type": "string",
                },
            ],
        }
    )
    return body


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument(
        "--profile", default="default", help="target tenant profile (default: default = PROD)"
    )
    parser.add_argument(
        "--commit", action="store_true", help="write to the tenant (otherwise build only)"
    )
    parser.add_argument("--timeout", type=int, default=120)
    parser.add_argument(
        "--only",
        choices=["list", "automation", "playbook"],
        default=None,
        help="with --commit: write just this one item (default: all three)",
    )
    args = parser.parse_args()

    target = Tenant(args.profile, timeout=args.timeout)
    shape_tenant = Tenant(SHAPE_AUTOMATION[0], timeout=args.timeout)

    print(f"source playbook {SOURCE_PLAYBOOK_ID[:8]} from {args.profile}")
    source_yaml = target.export_yaml(SOURCE_PLAYBOOK_ID)
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%S")
    backup = OUTPUT_DIR / f"playbook_{SOURCE_PLAYBOOK_ID[:8]}_{args.profile}_{stamp}.yml"
    backup.write_text(source_yaml)
    source = yaml.safe_load(source_yaml)
    print(
        f"  '{source.get('name')}' v{source.get('version')}, {len(source.get('tasks') or {})} "
        f"tasks, export kept at {backup}"
    )

    playbook = build_playbook(source)
    PLAYBOOK_FILE.write_text(
        yaml.safe_dump(playbook, sort_keys=False, allow_unicode=True, width=1000)
    )
    print(
        f"playbook  {PLAYBOOK_ID}  '{PLAYBOOK_NAME}'  {len(playbook['tasks'])} tasks -> "
        f"{PLAYBOOK_FILE.relative_to(HERE.parent)}"
    )

    shape = shape_tenant.call(f"/automation/load/{SHAPE_AUTOMATION[1]}", {})
    automation = build_automation(shape)
    print(
        f"automation {AUTOMATION_ID}  '{AUTOMATION_NAME}'  {len(automation['script'])} chars, "
        f"keys {sorted(automation)}"
    )

    template = TEMPLATE_FILE.read_text()
    print(f"list      '{LIST_NAME}'  {len(template)} chars of HTML")

    if not args.commit:
        print("\nbuild only; add --commit to write these three to the tenant")
        return 0

    ok = True
    want = lambda item: args.only in (None, item)  # noqa: E731
    # 1. list — /lists/save creates when the name is new and replaces otherwise.
    if want("list"):
        lists = XsoarClient(args.profile)
        existing = next(
            (row for row in lists.call(LISTS_PATH, "GET") or [] if row.get("name") == LIST_NAME),
            None,
        )
        item = existing or {
            "name": LIST_NAME,
            "type": "html",
            "data": "",
            "description": "ReliaQuest user-confirmation email body (FIELD TEST). Placeholders: "
            "%ALERT_NAME% %DATE% %SOURCE_HOST% %USERNAME% %DESC% %LINK% %CASEID% %RQTICKET%",
            "tags": ["FIELD-TEST"],
        }
        if existing:
            (OUTPUT_DIR / f"{LIST_NAME}.before-{stamp}.html").write_text(existing.get("data") or "")
        lists.call(LIST_SAVE_PATH, "POST", {**item, "data": template})
        fresh = next(
            (row for row in lists.call(LISTS_PATH, "GET") or [] if row.get("name") == LIST_NAME),
            None,
        )
        if fresh and (fresh.get("data") or "") == template:
            print(
                f"list      {LIST_NAME}: {'replaced' if existing else 'created'} and verified "
                f"({len(template)} chars)"
            )
        else:
            print(
                f"list      {LIST_NAME}: NOT VERIFIED "
                + ("(absent)" if not fresh else f"({len(fresh.get('data') or '')} chars read back)")
            )
            ok = False

    # 2. automation
    if want("automation"):
        ok = put_script(target, args.profile, automation) and ok

    # 3. playbook
    if want("playbook"):
        ok = put_yaml(target, args.profile, PLAYBOOK_FILE.read_text(), playbook) and ok

    print(
        (
            "\nall three written and verified"
            if args.only is None
            else f"\n{args.only} written and verified"
        )
        if ok
        else "\nsomething was not verified; see above"
    )
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
