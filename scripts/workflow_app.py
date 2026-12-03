"""A local page that walks a ticket through a workflow, step by step, using the toolkit.

    # start it; the page opens in the browser
    make app

    # another port, and do not open a browser
    python scripts/workflow_app.py --port 8790 --no-browser

What it is
----------
A small server bound to 127.0.0.1 and one page. A *case* is one Jira ticket
going through one workflow. Each step of the workflow is a card on the page
with the blast radius it has, and a button that runs the toolkit function
behind it. Everything a step reads is kept in the case folder,
``~/xsiam/output/cases/<TICKET>/``, never in the repository.

The first workflow that runs end to end is **Tune a rule**:

1. read the Jira ticket and its comments
2. read the deployed rule, and find the same rule on DEV by name
3. measure how many alerts the rule raised, per day and by resolution
4. read the rule's ADS page from Confluence
5. write the *evidence pack*: ``evidence.md`` and ``brief.md`` in the case folder
6. choose a solution from ``proposals.md``
7. dry run the chosen change on DEV, through ``update_correlation.py``
8. commit it to DEV
9. show the command that promotes it to PROD (the app never runs it)
10. update the ADS page
11. comment on the Jira ticket

*Create a rule* and *Create a report* are listed with their commands, as a
guide; their steps are run in a terminal for now.

Who writes the solutions
------------------------
Not this app. Step 5 puts the evidence in one folder with a brief that says
which files are wanted back: ``proposals.md`` (the options, each with a
``change`` block), ``ads_draft.xhtml`` (the new ADS page body) and
``jira_comment.md``. You write them, or hand the brief to a coding agent. The
app sends ticket and rule content nowhere.

A ``change`` block is JSON naming flags of ``update_correlation.py``::

    ## Option 1: Exclude the backup service account
    Why this one, what it costs, what it leaves open.

    ```change
    {"add_filter": "| filter user != \\"svc-backup\\"",
     "comment": "CSCD-1234 - backup job retry loop", "expires": "2027-03-01"}
    ```

Only the keys in ``CHANGE_FLAGS`` are accepted. A proposal cannot name a
profile, a write route or ``--commit``.

What it can change, and what stops it
-------------------------------------
* **Rule writes go to DEV only.** The commit step runs exactly the command the
  dry run ran, plus ``--commit``, and only against a profile whose name looks
  like a test tenant. ``update_correlation.py`` backs the rule up first and
  verifies it after; the page then shows the rule as re-read from the tenant.
  For PROD the page shows the command and nothing else.
* **Every write is typed back.** The DEV profile name for a rule commit, the
  page id for an ADS update, the ticket key for a Jira comment.
* **An ADS update refuses a page that moved.** The page is read again before
  the write; a version other than the one the diff was made against stops it.
* **Jira and Confluence are reached through an XSIAM tenant's integrations**
  (``--integration-profile``, DEV by default), in the war room of
  ``--investigation``. Every call leaves an entry there, and comments and page
  edits are authored by the integration's service account.
* **The server answers this machine only.** It binds 127.0.0.1, checks the
  Host header, and every call carries a token made at start-up.
"""

from __future__ import annotations

import argparse
import difflib
import hmac
import html
import json
import re
import secrets
import shlex
import subprocess
import sys
import threading
import webbrowser
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

SCRIPTS = Path(__file__).resolve().parent
REPO = SCRIPTS.parent
sys.path.insert(0, str(SCRIPTS))
sys.path.insert(0, str(REPO / "src"))

PAGE = SCRIPTS / "templates" / "workflow_app.html"
DEFAULT_CASES = Path.home() / "xsiam" / "output" / "cases"
KEY_RE = re.compile(r"^[A-Z][A-Z0-9]{1,9}-\d{1,7}$")
TEST_PROFILE = re.compile(r"dev|test|stag|sandbox|lab|qa|uat", re.I)
TOOL_TIMEOUT = 600
MAX_DAYS = 30

# ---------------------------------------------------------------------------
# The workflows
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Step:
    id: str
    title: str
    radius: str  # offline | read | quota | write
    what: str
    command: str = ""  # guide steps: the command to run in a terminal


TUNE_STEPS = [
    Step("ticket", "Read the Jira ticket", "read", "Summary, description and comments."),
    Step(
        "rule",
        "Read the deployed rule",
        "read",
        "The rule as the tenant holds it, and the rule of the same name on DEV.",
    ),
    Step(
        "volume",
        "Measure alert volume",
        "quota",
        "Alerts the rule raised, per day and by resolution. Runs one XQL query.",
    ),
    Step("ads", "Read the ADS page", "read", "The rule's ADS page body and version."),
    Step(
        "pack",
        "Write the evidence pack",
        "offline",
        "evidence.md and brief.md in the case folder, for whoever writes the proposals.",
    ),
    Step(
        "proposals",
        "Choose a solution",
        "offline",
        "Reads proposals.md from the case folder and shows each option.",
    ),
    Step(
        "dryrun",
        "Dry run on DEV",
        "read",
        "update_correlation.py without --commit: the diff and the payload. Sends nothing.",
    ),
    Step(
        "commit",
        "Commit to DEV",
        "write",
        "The same command with --commit. Backed up first, verified after.",
    ),
    Step(
        "promote",
        "Promote to PROD",
        "offline",
        "The command for PROD, to run in a terminal once DEV is seen working.",
    ),
    Step(
        "ads_update",
        "Update the ADS page",
        "write",
        "Diff of ads_draft.xhtml against the page, then the write.",
    ),
    Step(
        "comment",
        "Comment on the Jira ticket",
        "write",
        "Posts jira_comment.md, or what you type, as the integration's service account.",
    ),
]

WORKFLOWS: list[dict] = [
    {
        "id": "tune-rule",
        "title": "Tune a rule",
        "why": "A ticket says a rule is noisy or wrong. Evidence first, the change on DEV, "
        "then the ADS page and the ticket.",
        "runnable": True,
        "steps": [asdict(s) for s in TUNE_STEPS],
    },
    {
        "id": "create-rule",
        "title": "Create a rule",
        "why": "The query is the easy part. The wrapper — dedup, severity, field mapping — "
        "is where rules fail silently.",
        "runnable": False,
        "steps": [
            asdict(s)
            for s in [
                Step(
                    "intake",
                    "Fill the intake",
                    "offline",
                    "Dedup key, field mapping, exclusion expiry, acceptance criteria.",
                    "$EDITOR rule_creator/INTAKE_TEMPLATE.md",
                ),
                Step(
                    "fixture",
                    "Test against example events, offline",
                    "offline",
                    "Which fields does the query read that no example event carries?",
                    "make correlation FIXTURE=rule_creator/fixtures",
                ),
                Step(
                    "live",
                    "Push the example events to DEV",
                    "write",
                    "Asserts the rule fires. Needs the ingestion token.",
                    "XSOAR_PROFILE=xsiam_dev make correlation FIXTURE=rule_creator/fixtures "
                    "ARGS=--live",
                ),
                Step(
                    "mappings",
                    "Check the alert-field mappings",
                    "read",
                    "Mandatory fields and columns the query computes but never maps.",
                    'make correlation-mappings ARGS="--convention '
                    'config/correlation_convention.yaml --rule <id>"',
                ),
                Step(
                    "golive",
                    "Go-live check",
                    "quota",
                    "What the rule would have raised before it is enabled.",
                    'make go-live RULES="<id>" ARGS=--plan',
                ),
            ]
        ],
    },
    {
        "id": "create-report",
        "title": "Create a report",
        "why": "A report definition is a YAML of XQL panels: written once, rendered as a "
        "page and as a native dashboard.",
        "runnable": False,
        "steps": [
            asdict(s)
            for s in [
                Step(
                    "plan",
                    "List the queries and their windows",
                    "offline",
                    "Sends nothing.",
                    "make xql-report REPORT=reports/<definition>.yaml ARGS=--plan",
                ),
                Step(
                    "run",
                    "Run the report",
                    "quota",
                    "One XQL query per panel; the page lands outside the repository.",
                    "make xql-report REPORT=reports/<definition>.yaml ARGS=--html",
                ),
                Step(
                    "regression",
                    "Or: a rule's regression report",
                    "quota",
                    "What a rule matched, what it raised and what its filters drop.",
                    "make regression-report RULE=<id> ARGS=--plan",
                ),
                Step(
                    "dashboard",
                    "Make it a dashboard on DEV",
                    "write",
                    "The same definition as a native XSIAM dashboard. Dry run by default.",
                    "XSOAR_PROFILE=xsiam_dev make dashboard REPORT=reports/<definition>.yaml",
                ),
            ]
        ],
    },
]

# A proposal's change block: key -> (flag, kind). Nothing else reaches the tool.
CHANGE_FLAGS: dict[str, tuple[str, str]] = {
    "add_filter": ("--add-filter", "text"),
    "comment": ("--comment", "text"),
    "expires": ("--expires", "date"),
    "no_expiry": ("--no-expiry", "flag"),
    "anchor": ("--anchor", "text"),
    "query_file": ("--set-query-file", "file"),
    "set_severity": ("--set-severity", "text"),
    "set_search_window": ("--set-search-window", "text"),
    "set_suppression_fields": ("--set-suppression-fields", "text"),
    "set_suppression_duration": ("--set-suppression-duration", "text"),
    "set_description": ("--set-description", "text"),
    "set_alert_description": ("--set-alert-description", "text"),
    "add_mapping": ("--add-mapping", "list"),
    "enable": ("--enable", "flag"),
    "disable": ("--disable", "flag"),
}

WRITE_ACTIONS = {"commit", "ads_update", "comment"}


class Refused(RuntimeError):  # noqa: N818
    """A step that will not run as asked. The message is shown on the page."""


def now() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


# ---------------------------------------------------------------------------
# Pure helpers: Jira text, proposals, change blocks, diffs
# ---------------------------------------------------------------------------


def adf_text(node: Any) -> str:
    """Atlassian document JSON as plain text. A string passes through."""
    if node is None:
        return ""
    if isinstance(node, str):
        return node
    if isinstance(node, list):
        return "".join(adf_text(n) for n in node)
    if not isinstance(node, dict):
        return str(node)
    kind = node.get("type")
    if kind == "text":
        return str(node.get("text") or "")
    if kind == "hardBreak":
        return "\n"
    if kind in ("mention", "emoji", "status", "date", "inlineCard"):
        attrs = node.get("attrs") or {}
        return str(attrs.get("text") or attrs.get("url") or attrs.get("timestamp") or "")
    inner = adf_text(node.get("content"))
    if kind in ("paragraph", "heading", "codeBlock", "blockquote", "panel"):
        return inner.rstrip() + "\n\n"
    if kind == "listItem":
        return "- " + inner.strip() + "\n"
    if kind in ("bulletList", "orderedList"):
        return inner + "\n"
    if kind in ("tableCell", "tableHeader"):
        return inner.strip() + " | "
    if kind == "tableRow":
        return inner.rstrip() + "\n"
    return inner


def ticket_summary(issue: dict, comments: Any) -> dict:
    """The parts of a jira-get-issue reply a tuning decision reads."""
    fields = issue.get("fields") or {}

    def name(value: Any) -> str:
        if isinstance(value, dict):
            return str(value.get("displayName") or value.get("name") or "")
        return str(value or "")

    rows = comments.get("comments") if isinstance(comments, dict) else comments
    return {
        "key": issue.get("key") or "",
        "summary": str(fields.get("summary") or ""),
        "status": name(fields.get("status")),
        "type": name(fields.get("issuetype")),
        "priority": name(fields.get("priority")),
        "reporter": name(fields.get("reporter")),
        "assignee": name(fields.get("assignee")),
        "created": str(fields.get("created") or ""),
        "updated": str(fields.get("updated") or ""),
        "labels": list(fields.get("labels") or []),
        "description": adf_text(fields.get("description")).strip(),
        "comments": [
            {
                "author": name(c.get("author")),
                "created": str(c.get("created") or ""),
                "body": adf_text(c.get("body")).strip(),
            }
            for c in rows or []
            if isinstance(c, dict)
        ],
    }


def rule_summary(rule: dict) -> dict:
    return {
        "rule_id": rule.get("rule_id"),
        "name": rule.get("name"),
        "alert_name": rule.get("alert_name"),
        "severity": rule.get("severity"),
        "is_enabled": rule.get("is_enabled"),
        "search_window": rule.get("search_window"),
        "suppression_fields": rule.get("suppression_fields"),
        "suppression_duration": rule.get("suppression_duration"),
        "alert_fields": rule.get("alert_fields") or {},
        "xql_query": rule.get("xql_query") or "",
    }


OPTION_RE = re.compile(r"^##\s+(.+?)\s*$", re.M)
CHANGE_RE = re.compile(r"```change\s*\n(.*?)\n```", re.S)


def parse_proposals(text: str) -> list[dict]:
    """Split proposals.md into options: every ``## heading`` is one.

    An option's ``change`` block is parsed and checked here, so a block that
    cannot be applied is shown as that option's error and never reaches the
    tool. An option without a block proposes no rule change.
    """
    heads = list(OPTION_RE.finditer(text))
    options = []
    for i, head in enumerate(heads):
        end = heads[i + 1].start() if i + 1 < len(heads) else len(text)
        body = text[head.end() : end].strip()
        option: dict[str, Any] = {"index": i + 1, "title": head.group(1), "change": None}
        blocks = CHANGE_RE.findall(body)
        option["body"] = CHANGE_RE.sub("", body).strip()
        if len(blocks) > 1:
            option["error"] = "more than one change block; an option carries one change"
        elif blocks:
            try:
                change = json.loads(blocks[0])
                check_change(change)
                option["change"] = change
            except (ValueError, Refused) as exc:
                option["error"] = f"change block: {exc}"
        options.append(option)
    return options


def check_change(change: Any) -> None:
    if not isinstance(change, dict) or not change:
        raise Refused("a change block is a JSON object with at least one key")
    for key, value in change.items():
        if key not in CHANGE_FLAGS:
            raise Refused(f"'{key}' is not a change this app applies ({', '.join(CHANGE_FLAGS)})")
        kind = CHANGE_FLAGS[key][1]
        if kind == "flag":
            if value is not True:
                raise Refused(f"'{key}' is a switch: true, or leave it out")
        elif kind == "list":
            if not isinstance(value, list) or not all(isinstance(v, str) and v for v in value):
                raise Refused(f"'{key}' is a list of FIELD=COLUMN strings")
        elif not isinstance(value, str) or not value.strip():
            raise Refused(f"'{key}' needs a non-empty string")
        if kind == "date" and not re.fullmatch(r"\d{4}-\d{2}-\d{2}", value):
            raise Refused(f"'{key}' is a date, YYYY-MM-DD")
        if kind == "file" and (Path(value).name != value or value.startswith(".")):
            raise Refused(f"'{key}' names a file in the case folder, not a path")
    if change.get("enable") and change.get("disable"):
        raise Refused("enable and disable together")


def change_args(change: dict, case_dir: Path) -> list[str]:
    """The update_correlation.py flags for one change block.

    Every value is attached to its flag with ``=``, so no value can be read as
    a flag of its own.
    """
    check_change(change)
    args: list[str] = []
    for key, value in change.items():
        flag, kind = CHANGE_FLAGS[key]
        if kind == "flag":
            args.append(flag)
        elif kind == "list":
            args.extend(f"{flag}={item}" for item in value)
        elif kind == "file":
            path = case_dir / value
            if not path.is_file():
                raise Refused(f"{value} is not in the case folder ({case_dir})")
            args.append(f"{flag}={path}")
        else:
            args.append(f"{flag}={value}")
    return args


def storage_text(markup: str) -> list[str]:
    """Confluence storage markup as lines of text, for a diff a person can read."""
    text = re.sub(r"</(p|h\d|li|tr|table|ul|ol|div|pre)>|<br\s*/?>", "\n", markup)
    text = re.sub(r"</(td|th)>", " | ", text)
    text = html.unescape(re.sub(r"<[^>]+>", "", text))
    return [line.strip() for line in text.splitlines() if line.strip()]


def text_diff(before: list[str], after: list[str], a: str, b: str) -> str:
    return "\n".join(difflib.unified_diff(before, after, a, b, lineterm="", n=2))


def volume_query(rule_id: Any) -> str:
    return (
        f'dataset = alerts | filter alert_source = "CORRELATION" and rule_id = "{int(rule_id)}" '
        "| bin _time span = 1d "
        "| comp count() as alerts by _time, resolution_status "
        "| sort asc _time"
    )


def volume_table(rows: list[dict]) -> dict:
    by_day: dict[str, int] = {}
    by_resolution: dict[str, int] = {}
    for row in rows:
        count = int(row.get("alerts") or 0)
        stamp = row.get("_time")
        day = (
            datetime.fromtimestamp(int(stamp) / 1000, UTC).strftime("%Y-%m-%d")
            if str(stamp or "").isdigit()
            else str(stamp)
        )
        by_day[day] = by_day.get(day, 0) + count
        resolution = str(row.get("resolution_status") or "(none)")
        by_resolution[resolution] = by_resolution.get(resolution, 0) + count
    return {
        "total": sum(by_day.values()),
        "by_day": dict(sorted(by_day.items())),
        "by_resolution": dict(sorted(by_resolution.items(), key=lambda kv: -kv[1])),
    }


# ---------------------------------------------------------------------------
# The case folder
# ---------------------------------------------------------------------------


class CaseStore:
    """One folder per ticket, outside the repository."""

    def __init__(self, root: Path) -> None:
        root = root.expanduser().resolve()
        if root == REPO or REPO in root.parents:
            raise SystemExit(
                f"✗ refusing to keep cases inside the repository ({root}).\n"
                "  A case holds ticket text, rule content and alert counts."
            )
        self.root = root

    def dir(self, key: str) -> Path:
        if not KEY_RE.match(key or ""):
            raise Refused(f"'{key}' is not a ticket key (like CSCD-1234)")
        return self.root / key

    def load(self, key: str) -> dict:
        path = self.dir(key) / "case.json"
        if not path.is_file():
            raise Refused(f"no case {key}; open it first")
        return json.loads(path.read_text(encoding="utf-8"))

    def save(self, case: dict) -> None:
        folder = self.dir(case["key"])
        folder.mkdir(parents=True, exist_ok=True)
        folder.chmod(0o700)
        self.write(case["key"], "case.json", json.dumps(case, indent=2, default=str))

    def write(self, key: str, name: str, text: str) -> Path:
        path = self.dir(key) / name
        path.write_text(text, encoding="utf-8")
        path.chmod(0o600)
        return path

    def read(self, key: str, name: str) -> str | None:
        path = self.dir(key) / name
        return path.read_text(encoding="utf-8") if path.is_file() else None

    def read_json(self, key: str, name: str) -> Any:
        text = self.read(key, name)
        return json.loads(text) if text else None

    def list(self) -> list[dict]:
        cases = []
        for path in sorted(self.root.glob("*/case.json")):
            try:
                case = json.loads(path.read_text(encoding="utf-8"))
            except ValueError:
                continue
            cases.append(
                {
                    "key": case.get("key"),
                    "workflow": case.get("workflow"),
                    "title": case.get("title") or "",
                    "updated": case.get("updated") or "",
                }
            )
        return sorted(cases, key=lambda c: c["updated"], reverse=True)


# ---------------------------------------------------------------------------
# The tenant, Jira and Confluence
# ---------------------------------------------------------------------------


class Backend:
    """Everything that leaves this machine. Tests replace it whole."""

    def __init__(self, integration_profile: str, investigation: str, timeout: int) -> None:
        self.integration_profile = integration_profile
        self.investigation = investigation
        self.timeout = timeout
        self._integration = None

    def integration(self):
        if self._integration is None:
            import publish_playbook_docs as pp

            self._integration = pp.Confluence(
                self.integration_profile, self.investigation, self.timeout
            )
        return self._integration

    def tenant(self, profile: str) -> str:
        """The host a profile reaches, for naming the tenant on the page."""
        from xsoar_dev.config import load_base_url

        try:
            return re.sub(r"^https?://", "", load_base_url(profile) or "").strip("/")
        except Exception as exc:  # a missing profile is shown, not fatal
            return f"unavailable ({type(exc).__name__})"

    def jira_issue(self, key: str) -> dict:
        return self.integration().command("jira-get-issue", issue_id=key)

    def jira_comments(self, key: str) -> Any:
        return self.integration().command("jira-get-comments", issue_id=key)

    def jira_add_comment(self, key: str, text: str) -> None:
        self.integration().command(
            "jira-issue-add-comment", retry=False, issue_id=key, comment=text
        )

    def rules(self, profile: str, rule_id: int | None = None) -> list[dict]:
        import update_correlation as uc

        from xsoar_dev.client import CortexClient

        return uc.fetch_rules(CortexClient.from_profile(profile, timeout=self.timeout), rule_id)

    def xql(self, profile: str, query: str, days: int) -> dict:
        from xsoar_dev.client import CortexClient
        from xsoar_dev.xql import run_query

        result = run_query(
            CortexClient.from_profile(profile, timeout=self.timeout),
            query,
            minutes=days * 1440,
            limit=1000,
        )
        return {"rows": result.rows, "cost": result.cost, "remaining": result.remaining}

    def page(self, page_id: str) -> dict | None:
        """A Confluence page: title, storage body and version number."""
        integration = self.integration()
        page = integration.page(page_id)
        if not page:
            return None
        meta = integration.search(f"id={page_id}", "version")
        version = ((meta[0] if meta else {}).get("version") or {}).get("number")
        return {
            "id": str(page.get("id")),
            "title": page.get("title") or "",
            "body": ((page.get("body") or {}).get("storage") or {}).get("value") or "",
            "version": int(version) if version else None,
        }

    def page_update(self, page_id: str, version: int, title: str, body: str, message: str) -> None:
        self.integration().update(page_id, version, title, body, message)

    def check_markup(self, body: str) -> None:
        import publish_playbook_docs as pp

        pp.check_markup(body)

    def run_tool(self, argv: list[str]) -> tuple[int, str]:
        """Run update_correlation.py. It never gets a terminal to ask on."""
        done = subprocess.run(
            [sys.executable, str(SCRIPTS / "update_correlation.py"), *argv],
            capture_output=True,
            text=True,
            stdin=subprocess.DEVNULL,
            timeout=TOOL_TIMEOUT,
            cwd=REPO,
            check=False,
        )
        return done.returncode, (done.stdout + ("\n" + done.stderr if done.stderr else "")).strip()


# ---------------------------------------------------------------------------
# The steps
# ---------------------------------------------------------------------------


class App:
    def __init__(
        self,
        store: CaseStore,
        backend: Backend,
        *,
        prod_profile: str = "default",
        dev_profile: str = "xsiam_dev",
    ) -> None:
        if not TEST_PROFILE.search(dev_profile):
            raise SystemExit(f"✗ --dev-profile '{dev_profile}' does not look like a test tenant.")
        self.store = store
        self.backend = backend
        self.prod_profile = prod_profile
        self.dev_profile = dev_profile
        self.lock = threading.Lock()

    # -- the page's first call ------------------------------------------------

    def state(self) -> dict:
        return {
            "workflows": WORKFLOWS,
            "radii": {
                "offline": "Offline",
                "read": "Reads tenant",
                "quota": "Spends quota",
                "write": "Writes",
            },
            "cases": self.store.list(),
            "cases_root": str(self.store.root),
            "tenants": {
                "prod": {
                    "profile": self.prod_profile,
                    "host": self.backend.tenant(self.prod_profile),
                },
                "dev": {"profile": self.dev_profile, "host": self.backend.tenant(self.dev_profile)},
                "integration": {
                    "profile": self.backend.integration_profile,
                    "investigation": self.backend.investigation,
                },
            },
            "change_keys": sorted(CHANGE_FLAGS),
        }

    # -- dispatch ---------------------------------------------------------------

    def run(self, action: str, key: str, args: dict) -> dict:
        method = getattr(self, f"do_{action}", None)
        if method is None:
            raise Refused(f"no such step: {action}")
        with self.lock:
            if action == "open":
                return method(key, args)
            case = self.store.load(key)
            if action in WRITE_ACTIONS:
                expected = self.confirmation(action, case)
                if not hmac.compare_digest(str(args.get("confirm") or "").strip(), expected):
                    raise Refused(f"Not confirmed: type {expected} to send. Nothing was sent.")
            try:
                result = method(case, args)
            except Refused:
                raise
            except Exception as exc:
                self.mark(case, action, "error", str(exc)[:300])
                raise
            return {"result": result, "case": self.store.load(key)}

    def confirmation(self, action: str, case: dict) -> str:
        if action == "commit":
            return self.dev_profile
        if action == "ads_update":
            return str(case.get("ads_page_id") or "")
        return case["key"]

    def mark(self, case: dict, step: str, status: str, note: str = "") -> None:
        case.setdefault("steps", {})[step] = {"status": status, "at": now(), "note": note}
        case["updated"] = now()
        self.store.save(case)

    # -- steps ------------------------------------------------------------------

    def do_open(self, key: str, args: dict) -> dict:
        key = (key or "").strip().upper()
        folder = self.store.dir(key)
        if (folder / "case.json").is_file():
            case = self.store.load(key)
        else:
            workflow = args.get("workflow") or "tune-rule"
            if not any(w["id"] == workflow and w["runnable"] for w in WORKFLOWS):
                raise Refused(f"'{workflow}' has no steps to run here yet")
            case = {"key": key, "workflow": workflow, "created": now(), "steps": {}}
            case["updated"] = now()
            self.store.save(case)
        return {"result": self.snapshot(case), "case": case}

    def snapshot(self, case: dict) -> dict:
        """What earlier steps left in the case folder, for a page that is reopened."""
        key = case["key"]
        ticket = self.store.read_json(key, "ticket.json")
        rule = self.store.read_json(key, "rule.json")
        dev_rule = self.store.read_json(key, "dev_rule.json")
        ads = self.store.read_json(key, "ads_current.json")
        return {
            "dir": str(self.store.dir(key)),
            "ticket": ticket,
            "rule": rule_summary(rule) if rule else None,
            "dev_rule": rule_summary(dev_rule) if dev_rule else None,
            "volume": self.store.read_json(key, "volume.json"),
            "ads": {k: ads[k] for k in ("id", "title", "version")} if ads else None,
            "dryrun": self.store.read(key, "dryrun.txt"),
            "commit": self.store.read(key, "commit.txt"),
        }

    def do_ticket(self, case: dict, args: dict) -> dict:
        key = case["key"]
        issue = self.backend.jira_issue(key)
        if not isinstance(issue, dict) or not issue.get("fields"):
            raise Refused(f"Jira returned no ticket for {key}")
        ticket = ticket_summary(issue, self.backend.jira_comments(key))
        ticket["key"] = ticket["key"] or key
        self.store.write(key, "ticket.json", json.dumps(ticket, indent=2))
        case["title"] = ticket["summary"]
        self.mark(
            case, "ticket", "done", f"{ticket['status']} · {len(ticket['comments'])} comments"
        )
        return ticket

    def do_rule(self, case: dict, args: dict) -> dict:
        key = case["key"]
        try:
            rule_id = int(str(args.get("rule_id") or "").strip())
        except ValueError:
            raise Refused("rule id: a number, as the Correlations page lists it") from None
        profile = str(args.get("profile") or self.prod_profile)
        if profile not in (self.prod_profile, self.dev_profile):
            raise Refused(f"profile is {self.prod_profile} or {self.dev_profile}")
        found = self.backend.rules(profile, rule_id)
        rules = [r for r in found if str(r.get("rule_id")) == str(rule_id)]
        if not rules:
            raise Refused(f"no correlation rule {rule_id} on {profile}")
        rule = rules[0]
        self.store.write(key, "rule.json", json.dumps(rule, indent=2, default=str))

        note = ""
        if profile == self.dev_profile:
            dev_rule = rule
        else:
            same = [
                r for r in self.backend.rules(self.dev_profile) if r.get("name") == rule["name"]
            ]
            dev_rule = same[0] if len(same) == 1 else None
            if not same:
                note = (
                    f"No rule of this name on {self.dev_profile}. Copy it there first: "
                    f'make correlation-sync ARGS="--rule {rule_id}" (a dry run; add --commit).'
                )
            elif len(same) > 1:
                ids = ", ".join(str(r.get("rule_id")) for r in same)
                note = f"{len(same)} rules of this name on {self.dev_profile} ({ids}); not chosen."
        if dev_rule:
            self.store.write(key, "dev_rule.json", json.dumps(dev_rule, indent=2, default=str))
        else:
            (self.store.dir(key) / "dev_rule.json").unlink(missing_ok=True)

        case.update(
            rule_id=rule_id,
            rule_profile=profile,
            rule_name=rule.get("name"),
            dev_rule_id=dev_rule.get("rule_id") if dev_rule else None,
        )
        case.pop("dryrun_args", None)
        self.mark(case, "rule", "done", f"{profile} rule {rule_id}")
        same_query = (
            bool(dev_rule)
            and (dev_rule.get("xql_query") or "").strip() == (rule.get("xql_query") or "").strip()
        )
        return {
            "rule": rule_summary(rule),
            "profile": profile,
            "dev_rule": rule_summary(dev_rule) if dev_rule else None,
            "dev_same_query": same_query,
            "note": note,
        }

    def do_volume_plan(self, case: dict, args: dict) -> dict:
        self.need(case, "rule_id", "read the rule first")
        return {"query": volume_query(case["rule_id"]), "profile": case["rule_profile"]}

    def do_volume(self, case: dict, args: dict) -> dict:
        self.need(case, "rule_id", "read the rule first")
        days = int(args.get("days") or 7)
        if not 1 <= days <= MAX_DAYS:
            raise Refused(f"window: 1 to {MAX_DAYS} days")
        query = volume_query(case["rule_id"])
        reply = self.backend.xql(case["rule_profile"], query, days)
        volume = {
            "days": days,
            "profile": case["rule_profile"],
            "query": query,
            "cost": reply.get("cost"),
            "at": now(),
            **volume_table(reply["rows"]),
        }
        self.store.write(case["key"], "volume.json", json.dumps(volume, indent=2))
        self.mark(case, "volume", "done", f"{volume['total']} alerts in {days} d")
        return volume

    def do_ads(self, case: dict, args: dict) -> dict:
        page_id = str(args.get("page_id") or "").strip()
        if not page_id.isdigit():
            raise Refused("ADS page id: the number in the page's URL")
        page = self.backend.page(page_id)
        if not page:
            raise Refused(f"Confluence has no page {page_id}")
        if not page["version"]:
            raise Refused(f"page {page_id}: no version number in the reply; it cannot be updated")
        self.store.write(case["key"], "ads_current.json", json.dumps(page, indent=2))
        self.store.write(case["key"], "ads_current.xhtml", page["body"])
        case["ads_page_id"] = page_id
        self.mark(case, "ads", "done", f"{page['title']} · v{page['version']}")
        return {
            **{k: page[k] for k in ("id", "title", "version")},
            "text": storage_text(page["body"]),
        }

    def do_pack(self, case: dict, args: dict) -> dict:
        key = case["key"]
        folder = self.store.dir(key)
        ticket = self.store.read_json(key, "ticket.json")
        rule = self.store.read_json(key, "rule.json")
        if not ticket or not rule:
            raise Refused("read the ticket and the rule first")
        self.store.write(key, "evidence.md", self.evidence(case, ticket, rule))
        self.store.write(key, "brief.md", self.brief(case))
        self.mark(case, "pack", "done", "evidence.md, brief.md")
        return {
            "dir": str(folder),
            "files": ["evidence.md", "brief.md"],
            "prompt": f"Read {folder / 'brief.md'} and write the files it asks for, "
            "in that folder.",
        }

    def evidence(self, case: dict, ticket: dict, rule: dict) -> str:
        key = case["key"]
        r = rule_summary(rule)
        dev = self.store.read_json(key, "dev_rule.json")
        volume = self.store.read_json(key, "volume.json")
        ads = self.store.read_json(key, "ads_current.json")
        out = [
            f"# Evidence for {key}: {ticket['summary']}",
            "",
            f"Gathered {now()} by scripts/workflow_app.py. Tenant data: keep it in this folder.",
            "",
            "## Ticket",
            "",
            f"- Status: {ticket['status']} · Type: {ticket['type']} "
            f"· Priority: {ticket['priority']}",
            f"- Reporter: {ticket['reporter']} · Assignee: {ticket['assignee']}",
            f"- Created: {ticket['created']} · Updated: {ticket['updated']}",
            "",
            "### Description",
            "",
            ticket["description"] or "(empty)",
            "",
            f"### Comments ({len(ticket['comments'])})",
            "",
        ]
        for c in ticket["comments"]:
            out += [f"**{c['author']}**, {c['created']}:", "", c["body"], ""]
        out += [
            f"## Rule {r['rule_id']} on profile `{case['rule_profile']}`",
            "",
            f"- Name: {r['name']}",
            f"- Alert name: {r['alert_name']}",
            f"- Severity: {r['severity']} · Enabled: {r['is_enabled']}",
            f"- Search window: {r['search_window']}",
            f"- Suppression: {r['suppression_fields']} for {r['suppression_duration']}",
            "",
            "### Query",
            "",
            "```",
            r["xql_query"],
            "```",
            "",
            "### Alert-field mappings",
            "",
            *[f"- {field} ← {column}" for field, column in r["alert_fields"].items()],
            "",
            f"## The same rule on `{self.dev_profile}`",
            "",
        ]
        if dev:
            same = (dev.get("xql_query") or "").strip() == r["xql_query"].strip()
            out += [
                f"- rule_id {dev.get('rule_id')}, enabled: {dev.get('is_enabled')}",
                f"- Query {'identical' if same else 'DIFFERS from the one above (dev_rule.json)'}",
            ]
        else:
            out.append("- Not found by name. It has to be copied there before a change is tried.")
        out += ["", "## Alert volume", ""]
        if volume:
            out += [
                f"{volume['total']} alerts in the last {volume['days']} days "
                f"(profile `{volume['profile']}`, read {volume['at']}).",
                "",
                "| Day | Alerts |",
                "|---|---|",
                *[f"| {day} | {n} |" for day, n in volume["by_day"].items()],
                "",
                "| Resolution | Alerts |",
                "|---|---|",
                *[f"| {name} | {n} |" for name, n in volume["by_resolution"].items()],
            ]
        else:
            out.append("Not measured.")
        out += ["", "## ADS page", ""]
        if ads:
            out.append(
                f"Page {ads['id']} “{ads['title']}”, version {ads['version']}. "
                "Storage markup: ads_current.xhtml."
            )
        else:
            out.append("Not read.")
        return "\n".join(out) + "\n"

    def brief(self, case: dict) -> str:
        key = case["key"]
        keys = "\n".join(f"- `{k}` → `{flag}`" for k, (flag, _kind) in CHANGE_FLAGS.items())
        return f"""# Brief for {key}

Everything known about this ticket is in `evidence.md`, next to this file
(`rule.json`, `dev_rule.json` and `ads_current.xhtml` hold the raw objects).
Write three files in this folder. Do not change a tenant, Jira or Confluence:
the workflow page does that, after a person has chosen.

More evidence may be gathered read-only from the toolkit repository
({REPO}) — `docs/atlas.yaml` says what each tool can change. Quota is spent
only with the narrowest window.

## 1. `proposals.md`

Two to four options, most recommended first. Each option is a `##` heading,
then the reasoning: what it fixes, what it stops detecting, how many of the
measured alerts it would have removed, and what stays open. Then at most one
`change` block: JSON whose keys are flags of `scripts/update_correlation.py`.

    ## Option 1: Exclude the backup service account
    Reasoning, with numbers from the evidence.

    ```change
    {{"add_filter": "| filter user != \\"svc-backup\\"",
     "comment": "{key} - backup job retry loop", "expires": "2027-03-01"}}
    ```

Accepted keys:

{keys}

`add_filter` needs `expires` (a review date) or `"no_expiry": true`.
`query_file` names a file in this folder holding a whole replacement query.
An option that changes no rule (a playbook fix, "close as expected behaviour")
has no change block.

## 2. `ads_draft.xhtml`

The whole new body of the ADS page, in Confluence storage markup: start from
`ads_current.xhtml` and change only what the recommended option changes
(the query, the tuning or exclusions section, the change history). It must be
well-formed XML. Leave this file out if no ADS page was read.

## 3. `jira_comment.md`

The comment for {key}, in plain text: what was found, what was changed and
where (DEV first), what is waiting for a decision.
"""

    def do_proposals(self, case: dict, args: dict) -> dict:
        text = self.store.read(case["key"], "proposals.md")
        if text is None:
            raise Refused(f"no proposals.md in {self.store.dir(case['key'])} yet")
        options = parse_proposals(text)
        if not options:
            raise Refused("proposals.md has no '## ' option headings")
        return {"options": options, "selected": case.get("selected")}

    def do_select(self, case: dict, args: dict) -> dict:
        options = self.do_proposals(case, {})["options"]
        index = int(args.get("index") or 0)
        option = next((o for o in options if o["index"] == index), None)
        if option is None:
            raise Refused(f"no option {index}")
        if option.get("error"):
            raise Refused(f"option {index} cannot be applied: {option['error']}")
        case["selected"] = {
            "index": index,
            "title": option["title"],
            "change": option["change"],
        }
        case.pop("dryrun_args", None)
        self.mark(case, "proposals", "done", f"Option {index}: {option['title']}")
        return {"options": options, "selected": case["selected"]}

    def tool_args(self, case: dict) -> list[str]:
        selected = case.get("selected")
        if not selected:
            raise Refused("choose a solution first")
        if not selected.get("change"):
            raise Refused("the chosen option changes no rule; there is nothing to run")
        self.need(case, "dev_rule_id", f"the rule is not on {self.dev_profile}; see the rule step")
        return [
            f"--profile={self.dev_profile}",
            "--rule",
            str(case["dev_rule_id"]),
            *change_args(selected["change"], self.store.dir(case["key"])),
        ]

    def do_dryrun(self, case: dict, args: dict) -> dict:
        argv = self.tool_args(case)
        code, output = self.backend.run_tool(argv)
        self.store.write(case["key"], "dryrun.txt", output)
        if code != 0:
            case.pop("dryrun_args", None)
            self.mark(case, "dryrun", "error", f"exit {code}")
            return {"ok": False, "exit": code, "output": output, "command": self.command(argv)}
        case["dryrun_args"] = argv
        self.mark(case, "dryrun", "done", f"rule {case['dev_rule_id']} on {self.dev_profile}")
        return {"ok": True, "exit": 0, "output": output, "command": self.command(argv)}

    def do_commit(self, case: dict, args: dict) -> dict:
        argv = self.tool_args(case)
        if case.get("dryrun_args") != argv:
            raise Refused("dry run this exact change first; the choice or the rule has changed")
        code, output = self.backend.run_tool([*argv, "--commit"])
        self.store.write(case["key"], "commit.txt", output)
        case.pop("dryrun_args", None)
        held = [
            r
            for r in self.backend.rules(self.dev_profile, case["dev_rule_id"])
            if str(r.get("rule_id")) == str(case["dev_rule_id"])
        ]
        if held:
            self.store.write(
                case["key"], "dev_rule.json", json.dumps(held[0], indent=2, default=str)
            )
        self.mark(case, "commit", "done" if code == 0 else "error", f"exit {code}")
        return {
            "ok": code == 0,
            "exit": code,
            "output": output,
            "tenant": self.backend.tenant(self.dev_profile),
            "now_holds": rule_summary(held[0]) if held else None,
        }

    def do_promote(self, case: dict, args: dict) -> dict:
        selected = case.get("selected") or {}
        if not selected.get("change"):
            raise Refused("the chosen option changes no rule")
        if case.get("rule_profile") != self.prod_profile:
            raise Refused(f"this case started from {case.get('rule_profile')}, not PROD")
        argv = [
            f"--profile={self.prod_profile}",
            "--rule",
            str(case["rule_id"]),
            *change_args(selected["change"], self.store.dir(case["key"])),
        ]
        return {
            "tenant": self.backend.tenant(self.prod_profile),
            "dry_run": self.command(argv),
            "commit": self.command([*argv, "--commit"]),
            "committed_on_dev": (case.get("steps", {}).get("commit") or {}).get("status") == "done",
        }

    @staticmethod
    def command(argv: list[str]) -> str:
        return shlex.join([".venv/bin/python", "scripts/update_correlation.py", *argv])

    def ads_draft(self, case: dict) -> tuple[dict, str]:
        key = case["key"]
        current = self.store.read_json(key, "ads_current.json")
        if not current:
            raise Refused("read the ADS page first")
        draft = self.store.read(key, "ads_draft.xhtml")
        if draft is None:
            raise Refused(f"no ads_draft.xhtml in {self.store.dir(key)} yet")
        try:
            self.backend.check_markup(draft)
        except Exception as exc:
            raise Refused(f"ads_draft.xhtml is not well-formed: {exc}") from exc
        return current, draft

    def do_ads_preview(self, case: dict, args: dict) -> dict:
        current, draft = self.ads_draft(case)
        diff = text_diff(
            storage_text(current["body"]),
            storage_text(draft),
            f"page {current['id']} v{current['version']}",
            "ads_draft.xhtml",
        )
        return {
            "id": current["id"],
            "title": current["title"],
            "version": current["version"],
            "diff": diff,
            "same_markup": draft.strip() == current["body"].strip(),
        }

    def do_ads_update(self, case: dict, args: dict) -> dict:
        current, draft = self.ads_draft(case)
        live = self.backend.page(current["id"])
        if not live or live["version"] != current["version"]:
            found = live["version"] if live else "no page"
            raise Refused(
                f"page {current['id']} is at version {found}, the draft was made against "
                f"{current['version']}. Read the page again and redo the draft. Nothing was sent."
            )
        message = f"{case['key']}: {(case.get('selected') or {}).get('title') or 'ADS update'}"
        self.backend.page_update(
            current["id"], current["version"] + 1, current["title"], draft, message[:250]
        )
        held = self.backend.page(current["id"])
        if not held:
            raise Refused("the update was sent, but the page could not be read back")
        self.store.write(case["key"], "ads_current.json", json.dumps(held, indent=2))
        self.store.write(case["key"], "ads_current.xhtml", held["body"])
        matches = storage_text(held["body"]) == storage_text(draft)
        self.mark(
            case,
            "ads_update",
            "done" if matches else "error",
            f"v{held['version']}" + ("" if matches else ", text differs from the draft"),
        )
        return {
            "id": held["id"],
            "version": held["version"],
            "was": current["version"],
            "matches_draft": matches,
            "diff": ""
            if matches
            else text_diff(storage_text(draft), storage_text(held["body"]), "draft", "page now"),
        }

    def do_comment_preview(self, case: dict, args: dict) -> dict:
        return {"key": case["key"], "text": self.store.read(case["key"], "jira_comment.md") or ""}

    def do_comment(self, case: dict, args: dict) -> dict:
        key = case["key"]
        text = str(args.get("text") or "").strip()
        if not text:
            raise Refused("the comment is empty")
        before = len(ticket_summary({"fields": {}}, self.backend.jira_comments(key))["comments"])
        self.backend.jira_add_comment(key, text)
        after = ticket_summary({"fields": {}}, self.backend.jira_comments(key))["comments"]
        landed = len(after) == before + 1
        self.mark(
            case,
            "comment",
            "done" if landed else "error",
            f"{len(after)} comments on the ticket" + ("" if landed else f", was {before}"),
        )
        return {"landed": landed, "count": len(after), "last": after[-1] if after else None}

    @staticmethod
    def need(case: dict, field: str, message: str) -> None:
        if not case.get(field):
            raise Refused(message)


# ---------------------------------------------------------------------------
# The server
# ---------------------------------------------------------------------------


def make_handler(app: App, token: str, hosts: set[str]) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        server_version = "workflow_app"

        def log_message(self, *args: Any) -> None:  # the terminal stays quiet
            pass

        def reply(self, status: int, body: bytes, kind: str) -> None:
            self.send_response(status)
            self.send_header("Content-Type", kind)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header(
                "Content-Security-Policy",
                "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; "
                "connect-src 'self'; base-uri 'none'; form-action 'none'",
            )
            self.end_headers()
            self.wfile.write(body)

        def json(self, status: int, payload: dict) -> None:
            self.reply(status, json.dumps(payload, default=str).encode(), "application/json")

        def allowed(self, api: bool) -> bool:
            if self.headers.get("Host") not in hosts:
                self.json(403, {"ok": False, "error": "wrong host"})
                return False
            if api and not hmac.compare_digest(self.headers.get("X-App-Token") or "", token):
                self.json(403, {"ok": False, "error": "missing token; reload the page"})
                return False
            return True

        def do_GET(self) -> None:
            if self.path == "/":
                if self.allowed(api=False):
                    page = PAGE.read_text(encoding="utf-8").replace("__TOKEN__", token)
                    self.reply(200, page.encode(), "text/html; charset=utf-8")
            elif self.path == "/api/state":
                if self.allowed(api=True):
                    self.json(200, {"ok": True, **app.state()})
            else:
                self.json(404, {"ok": False, "error": "not found"})

        def do_POST(self) -> None:
            if self.path != "/api/run":
                self.json(404, {"ok": False, "error": "not found"})
                return
            if not self.allowed(api=True):
                return
            try:
                length = int(self.headers.get("Content-Length") or 0)
                body = json.loads(self.rfile.read(length) or b"{}")
                done = app.run(
                    str(body.get("action") or ""),
                    str(body.get("case") or ""),
                    body.get("args") or {},
                )
                self.json(200, {"ok": True, **done})
            except Refused as exc:
                self.json(200, {"ok": False, "error": str(exc)})
            except Exception as exc:  # a tenant or gateway error belongs on the page
                self.json(200, {"ok": False, "error": f"{type(exc).__name__}: {str(exc)[:600]}"})

    return Handler


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="workflow_app.py",
        description="Serve the workflow page on 127.0.0.1: a ticket walked through a workflow "
        "(tune a rule), each step run by the toolkit. Rule writes go to DEV only; every "
        "write is typed back on the page.",
    )
    parser.add_argument("--port", type=int, default=8787, help="port on 127.0.0.1 (default 8787)")
    parser.add_argument("--no-browser", action="store_true", help="do not open the page")
    parser.add_argument(
        "--cases",
        default=str(DEFAULT_CASES),
        help=f"where case folders are kept; outside the repository (default {DEFAULT_CASES})",
    )
    parser.add_argument(
        "--prod-profile", default="default", help="profile rules are read from (default: default)"
    )
    parser.add_argument(
        "--dev-profile",
        default="xsiam_dev",
        help="profile rule changes are made on; must look like a test tenant (default: xsiam_dev)",
    )
    parser.add_argument(
        "--integration-profile",
        default="xsiam_dev",
        help="tenant whose Jira and Confluence integrations are used (default: xsiam_dev)",
    )
    parser.add_argument(
        "--investigation",
        default="9701",
        help="issue whose war room runs the Jira and Confluence commands (default: 9701)",
    )
    parser.add_argument("--timeout", type=int, default=120, help="seconds per API call")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    store = CaseStore(Path(args.cases))
    store.root.mkdir(parents=True, exist_ok=True)
    backend = Backend(args.integration_profile, args.investigation, args.timeout)
    app = App(store, backend, prod_profile=args.prod_profile, dev_profile=args.dev_profile)
    token = secrets.token_urlsafe(24)
    hosts = {f"127.0.0.1:{args.port}", f"localhost:{args.port}"}
    server = ThreadingHTTPServer(("127.0.0.1", args.port), make_handler(app, token, hosts))
    url = f"http://127.0.0.1:{args.port}/"
    print(f"▸ workflow page: {url}")
    print(f"  rules read from '{args.prod_profile}', changed on '{args.dev_profile}' only")
    print(f"  Jira and Confluence through '{args.integration_profile}', issue {args.investigation}")
    print(f"  cases in {store.root}\n  Ctrl-C stops it.")
    if not args.no_browser:
        threading.Timer(0.4, webbrowser.open, [url]).start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n▸ stopped")
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
