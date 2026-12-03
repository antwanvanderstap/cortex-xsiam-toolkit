"""Offline tests for workflow_app.py.

The app can write a DEV rule, a Confluence page and a Jira comment, so the tests
are about what stops a write: the typed confirmation, a commit that is not the
dry run it follows, a page that moved, a change block that names something the
app does not apply — and that case data never lands in the repository.
Everything that would leave the machine is a fake.
"""

from __future__ import annotations

import http.client
import json
import threading
from http.server import ThreadingHTTPServer
from pathlib import Path

import pytest
import workflow_app as wa

RULE = {
    "rule_id": 1500,
    "name": "KB SIEM - Example Logon Anomaly",
    "alert_name": "KB SIEM - Example Logon Anomaly",
    "severity": "SEV_030_MEDIUM",
    "is_enabled": True,
    "xql_query": "dataset = example_raw\n| comp count() as n by user",
    "alert_fields": {"sourceaccount": "user"},
    "suppression_fields": ["user"],
    "suppression_duration": "1 hours",
}
DEV_RULE = {**RULE, "rule_id": 77}
ISSUE = {
    "key": "DEMO-12",
    "fields": {
        "summary": "Example rule is noisy",
        "status": {"name": "In Progress"},
        "issuetype": {"name": "Story"},
        "reporter": {"displayName": "Robin Example"},
        "description": {
            "type": "doc",
            "content": [
                {"type": "paragraph", "content": [{"type": "text", "text": "svc-demo loops."}]},
                {
                    "type": "bulletList",
                    "content": [
                        {
                            "type": "listItem",
                            "content": [
                                {
                                    "type": "paragraph",
                                    "content": [{"type": "text", "text": "host-a.example"}],
                                }
                            ],
                        }
                    ],
                },
            ],
        },
    },
}
PROPOSALS = """# Proposals

## Option 1: Exclude the service account
Removes **412** of 430 alerts.

```change
{"add_filter": "| filter user != \\"svc-demo\\"", "comment": "DEMO-12", "expires": "2027-03-01"}
```

## Option 2: Close as expected behaviour
No rule change.

## Option 3: Something the app does not do
```change
{"commit": true}
```
"""


class FakeBackend:
    integration_profile = "xsiam_dev"
    investigation = "1"

    def __init__(self) -> None:
        self.comments: list[dict] = []
        self.page_now = {"id": "900", "title": "ADS - Example", "body": "<p>old</p>", "version": 4}
        self.tool_calls: list[list[str]] = []
        self.updates: list[tuple] = []
        self.normalise = False

    def tenant(self, profile: str) -> str:
        return f"{profile}.example"

    def jira_issue(self, key: str) -> dict:
        return ISSUE

    def jira_comments(self, key: str) -> dict:
        return {"comments": list(self.comments)}

    def jira_add_comment(self, key: str, text: str) -> None:
        self.comments.append({"author": {"displayName": "svc"}, "created": "now", "body": text})

    def rules(self, profile: str, rule_id: int | None = None) -> list[dict]:
        rules = [DEV_RULE] if profile == "xsiam_dev" else [RULE]
        return [r for r in rules if rule_id in (None, r["rule_id"])]

    def xql(self, profile: str, query: str, days: int) -> dict:
        day = 1_800_000_000_000
        rows = [
            {"_time": day, "resolution_status": "Resolved - False Positive", "alerts": 9},
            {"_time": day, "resolution_status": None, "alerts": 1},
            {
                "_time": day + 86_400_000,
                "resolution_status": "Resolved - False Positive",
                "alerts": 5,
            },
        ]
        return {"rows": rows, "cost": 0.01, "remaining": 4.0}

    def page(self, page_id: str) -> dict | None:
        return dict(self.page_now) if page_id == self.page_now["id"] else None

    def page_update(self, page_id: str, version: int, title: str, body: str, message: str) -> None:
        self.updates.append((page_id, version, title, message))
        body = body.replace("<p>", "<p local-id='x'>") if self.normalise else body
        self.page_now = {**self.page_now, "body": body, "version": version}

    def check_markup(self, body: str) -> None:
        import xml.etree.ElementTree as ET

        ET.fromstring(f"<r>{body}</r>")

    def run_tool(self, argv: list[str]) -> tuple[int, str]:
        self.tool_calls.append(argv)
        return 0, "diff\n+ | filter user != svc-demo"


@pytest.fixture
def app(tmp_path: Path) -> wa.App:
    return wa.App(wa.CaseStore(tmp_path / "cases"), FakeBackend())


def ready(app: wa.App, key: str = "DEMO-12") -> str:
    """A case with the ticket, the rule and proposals.md in place, option 1 chosen."""
    app.run("open", key, {"workflow": "tune-rule"})
    app.run("ticket", key, {})
    app.run("rule", key, {"rule_id": "1500"})
    app.store.write(key, "proposals.md", PROPOSALS)
    app.run("select", key, {"index": 1})
    return key


# -- pure helpers -------------------------------------------------------------


def test_adf_text_reads_paragraphs_and_lists():
    text = wa.adf_text(ISSUE["fields"]["description"])
    assert "svc-demo loops." in text
    assert "- host-a.example" in text
    assert wa.adf_text("plain") == "plain"
    assert wa.adf_text(None) == ""


def test_parse_proposals_splits_options_and_checks_each_change():
    one, two, three = wa.parse_proposals(PROPOSALS)
    assert one["title"] == "Option 1: Exclude the service account"
    assert one["change"]["expires"] == "2027-03-01"
    assert "```" not in one["body"]
    assert two["change"] is None and "error" not in two
    assert three["change"] is None and "commit" in three["error"]


@pytest.mark.parametrize(
    "change",
    [
        {"profile": "default"},
        {"endpoint": "/public_api/v1/correlations/insert"},
        {"commit": True},
        {"enable": "yes"},
        {"enable": True, "disable": True},
        {"expires": "next week"},
        {"query_file": "../../etc/passwd"},
        {"query_file": "/tmp/q.xql"},
        {"add_filter": ""},
        {},
        ["--commit"],
    ],
)
def test_check_change_refuses_what_the_app_does_not_apply(change):
    with pytest.raises(wa.Refused):
        wa.check_change(change)


def test_change_args_bind_every_value_to_its_flag(tmp_path: Path):
    (tmp_path / "new.xql").write_text("dataset = x")
    args = wa.change_args(
        {
            "comment": "--commit",
            "add_mapping": ["a=b", "c=d"],
            "disable": True,
            "query_file": "new.xql",
        },
        tmp_path,
    )
    assert args == [
        "--comment=--commit",
        "--add-mapping=a=b",
        "--add-mapping=c=d",
        "--disable",
        f"--set-query-file={tmp_path / 'new.xql'}",
    ]
    assert "--commit" not in args
    with pytest.raises(wa.Refused):
        wa.change_args({"query_file": "missing.xql"}, tmp_path)


def test_volume_query_takes_a_number_only():
    assert 'rule_id = "1500"' in wa.volume_query("1500")
    with pytest.raises(ValueError):
        wa.volume_query('1" or 1 = 1')


def test_storage_text_and_diff():
    before = wa.storage_text(
        "<h1>ADS</h1><p>a &amp; b</p><table><tr><td>x</td><td>y</td></tr></table>"
    )
    assert before == ["ADS", "a & b", "x | y |"]
    assert "+new" in wa.text_diff(["old"], ["new"], "a", "b")


# -- the case folder ------------------------------------------------------------


def test_cases_are_refused_inside_the_repository():
    with pytest.raises(SystemExit):
        wa.CaseStore(wa.REPO / "cases")


@pytest.mark.parametrize("key", ["", "../x", "demo-1", "DEMO-", "DEMO-1/..", "A-1"])
def test_a_case_key_is_a_ticket_key(app: wa.App, key: str):
    with pytest.raises(wa.Refused):
        app.store.dir(key)


def test_a_dev_profile_has_to_look_like_a_test_tenant(tmp_path: Path):
    with pytest.raises(SystemExit):
        wa.App(wa.CaseStore(tmp_path), FakeBackend(), dev_profile="default")


def test_only_a_runnable_workflow_opens_a_case(app: wa.App):
    with pytest.raises(wa.Refused):
        app.run("open", "DEMO-1", {"workflow": "create-report"})


# -- reading ----------------------------------------------------------------------


def test_reads_fill_the_case_folder_and_the_pack(app: wa.App):
    key = ready(app)
    volume = app.run("volume", key, {"days": 7})["result"]
    assert volume["total"] == 15
    assert volume["by_resolution"]["Resolved - False Positive"] == 14
    assert len(volume["by_day"]) == 2
    app.run("ads", key, {"page_id": "900"})
    pack = app.run("pack", key, {})["result"]
    evidence = app.store.read(key, "evidence.md")
    assert "svc-demo loops." in evidence and "15 alerts" in evidence and "rule_id 77" in evidence
    assert "brief.md" in pack["prompt"]
    assert "`add_filter`" in app.store.read(key, "brief.md")
    case = app.store.load(key)
    assert case["dev_rule_id"] == 77 and case["title"] == "Example rule is noisy"
    assert {s for s, v in case["steps"].items() if v["status"] == "done"} >= {
        "ticket",
        "rule",
        "pack",
    }
    reopened = app.run("open", key, {})["result"]
    assert reopened["rule"]["rule_id"] == 1500 and reopened["volume"]["total"] == 15


def test_volume_window_is_bounded(app: wa.App):
    key = ready(app)
    with pytest.raises(wa.Refused):
        app.run("volume", key, {"days": 365})


def test_a_rule_missing_on_dev_is_said_and_blocks_the_dry_run(app: wa.App, monkeypatch):
    key = ready(app)
    monkeypatch.setattr(
        app.backend, "rules", lambda profile, rule_id=None: [] if profile == "xsiam_dev" else [RULE]
    )
    result = app.run("rule", key, {"rule_id": "1500"})["result"]
    assert result["dev_rule"] is None and "correlation-sync" in result["note"]
    with pytest.raises(wa.Refused, match="not on xsiam_dev"):
        app.run("dryrun", key, {})


# -- writing a rule -----------------------------------------------------------------


def test_dry_run_goes_to_dev_without_commit(app: wa.App):
    key = ready(app)
    result = app.run("dryrun", key, {})["result"]
    (argv,) = app.backend.tool_calls
    assert argv[:3] == ["--profile=xsiam_dev", "--rule", "77"]
    assert "--commit" not in argv and "--expires=2027-03-01" in argv
    assert result["ok"] and "update_correlation.py" in result["command"]


def test_commit_needs_the_profile_typed_and_the_same_dry_run(app: wa.App):
    key = ready(app)
    with pytest.raises(wa.Refused, match="dry run"):
        app.run("commit", key, {"confirm": "xsiam_dev"})
    app.run("dryrun", key, {})
    for typed in ("", "default", "yes"):
        with pytest.raises(wa.Refused, match="Not confirmed"):
            app.run("commit", key, {"confirm": typed})
    assert len(app.backend.tool_calls) == 1

    result = app.run("commit", key, {"confirm": "xsiam_dev"})["result"]
    dry, sent = app.backend.tool_calls
    assert sent == [*dry, "--commit"]
    assert result["ok"] and result["now_holds"]["rule_id"] == 77
    with pytest.raises(wa.Refused, match="dry run"):
        app.run("commit", key, {"confirm": "xsiam_dev"})


def test_choosing_another_option_voids_the_dry_run(app: wa.App):
    key = ready(app)
    app.run("dryrun", key, {})
    app.run("select", key, {"index": 2})
    with pytest.raises(wa.Refused, match="changes no rule"):
        app.run("commit", key, {"confirm": "xsiam_dev"})
    with pytest.raises(wa.Refused, match="cannot be applied"):
        app.run("select", key, {"index": 3})


def test_prod_is_a_command_to_copy_and_nothing_is_run(app: wa.App):
    key = ready(app)
    result = app.run("promote", key, {})["result"]
    assert "--profile=default --rule 1500" in result["dry_run"]
    assert result["commit"].endswith("--commit") and not result["committed_on_dev"]
    assert app.backend.tool_calls == []


# -- writing the ADS page and the comment ------------------------------------------


def test_ads_update_needs_the_page_id_and_an_unmoved_page(app: wa.App):
    key = ready(app)
    app.run("ads", key, {"page_id": "900"})
    with pytest.raises(wa.Refused, match="ads_draft"):
        app.run("ads_preview", key, {})
    app.store.write(key, "ads_draft.xhtml", "<p>old</p><p>tuned")
    with pytest.raises(wa.Refused, match="well-formed"):
        app.run("ads_preview", key, {})
    app.store.write(key, "ads_draft.xhtml", "<p>old</p><p>tuned</p>")
    assert "+tuned" in app.run("ads_preview", key, {})["result"]["diff"]

    with pytest.raises(wa.Refused, match="Not confirmed"):
        app.run("ads_update", key, {"confirm": "DEMO-12"})
    app.backend.page_now["version"] = 5  # somebody edited the page meanwhile
    with pytest.raises(wa.Refused, match="version 5"):
        app.run("ads_update", key, {"confirm": "900"})
    assert app.backend.updates == []

    app.run("ads", key, {"page_id": "900"})
    result = app.run("ads_update", key, {"confirm": "900"})["result"]
    assert app.backend.updates == [
        ("900", 6, "ADS - Example", "DEMO-12: Option 1: Exclude the service account")
    ]
    assert result["matches_draft"] and result["version"] == 6
    assert app.store.read_json(key, "ads_current.json")["version"] == 6


def test_ads_update_reports_the_page_as_read_back(app: wa.App):
    key = ready(app)
    app.run("ads", key, {"page_id": "900"})
    app.store.write(key, "ads_draft.xhtml", "<p>tuned</p>")
    app.backend.normalise = True  # markup differs, text does not
    assert app.run("ads_update", key, {"confirm": "900"})["result"]["matches_draft"]


def test_comment_needs_the_key_and_is_read_back(app: wa.App):
    key = ready(app)
    app.store.write(key, "jira_comment.md", "Tuned on DEV.")
    assert app.run("comment_preview", key, {})["result"]["text"] == "Tuned on DEV."
    with pytest.raises(wa.Refused, match="Not confirmed"):
        app.run("comment", key, {"confirm": "DEMO-13", "text": "Tuned on DEV."})
    with pytest.raises(wa.Refused, match="empty"):
        app.run("comment", key, {"confirm": key, "text": "  "})
    assert app.backend.comments == []
    result = app.run("comment", key, {"confirm": key, "text": "Tuned on DEV."})["result"]
    assert result["landed"] and result["last"]["body"] == "Tuned on DEV."


# -- the server ------------------------------------------------------------------------


@pytest.fixture
def server(app: wa.App):
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), None)
    port = httpd.server_address[1]
    httpd.RequestHandlerClass = wa.make_handler(app, "tok", {f"127.0.0.1:{port}"})
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    yield port
    httpd.shutdown()
    httpd.server_close()


def ask(port: int, method: str, path: str, headers: dict, body: dict | None = None):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    conn.request(method, path, json.dumps(body) if body else None, headers)
    reply = conn.getresponse()
    return reply.status, reply.read().decode()


def test_the_server_answers_its_own_page_only(server: int):
    host = {"Host": f"127.0.0.1:{server}"}
    status, page = ask(server, "GET", "/", host)
    assert status == 200 and 'TOKEN = "tok"' in page and "__TOKEN__" not in page

    assert ask(server, "GET", "/", {"Host": "evil.example"})[0] == 403
    assert ask(server, "GET", "/api/state", host)[0] == 403
    assert ask(server, "POST", "/api/run", host, {"action": "open", "case": "DEMO-1"})[0] == 403

    status, text = ask(server, "GET", "/api/state", {**host, "X-App-Token": "tok"})
    state = json.loads(text)
    assert status == 200 and state["tenants"]["dev"]["profile"] == "xsiam_dev"
    assert [w["id"] for w in state["workflows"]] == ["tune-rule", "create-rule", "create-report"]

    status, text = ask(
        server,
        "POST",
        "/api/run",
        {**host, "X-App-Token": "tok"},
        {"action": "nope", "case": "X-1"},
    )
    assert json.loads(text) == {"ok": False, "error": "no such step: nope"}


def test_the_page_loads_nothing_from_the_network():
    page = wa.PAGE.read_text(encoding="utf-8")
    assert "http://" not in page and "https://" not in page
    assert "innerHTML" not in page
