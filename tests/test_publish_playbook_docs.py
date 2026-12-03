"""Offline tests for publish_playbook_docs.py.

The script writes Confluence pages, so the tests are about the markup it sends
(well-formed, and nothing a task name can break), what it calls missing, current
and stale, and what it will not touch: anything without --apply, and a page
somebody made by hand without --force.
"""

from __future__ import annotations

import document_playbooks as dp
import publish_playbook_docs as pp
import pytest

TITLES = {"key-cda-error-handling": "Key - CDA - Error Handling"}

PAGE = """# Key - CDA - Demo

Does a thing & more.

|  |  |
|---|---|
| Role | Sub-playbook |
| Playbook id | `abc` |

## Flow

Tasks in order. *Next* names task numbers.

| # | Task | What it does |
|---|---|---|
| 1 | **yes** when a < b | `!ad-get-user` attributes=*; name=${x} \\| y |
| 2 | ***Is a CMD Line*** | Sub-playbook [Key - CDA - Error Handling](key-cda-error-handling.md) |
| 3 | User.SN_User_Results | [gone](not-published.md), [docs](https://example.com/a?b=1&c=2) |

- `Print` — system script
- _Prints text_

---
_Generated from https://tenant on 2026-11-09 by `scripts/document_playbooks.py`; export v3._
"""


def doc(name: str, version: int = 3, system: bool = False) -> dp.Doc:
    data = {"name": name, "version": version, "system": system, "tasks": {"0": {}, "1": {}}}
    return dp.Doc(pid=f"id-{name}", data=data, slug=name.lower().replace(" ", "-"))


def test_markup_is_well_formed_and_keeps_the_text():
    body = pp.markdown_to_storage(PAGE, TITLES)
    pp.check_markup(body)
    assert "Key - CDA - Demo" not in body  # the title line is Confluence's own
    assert "Generated from https://tenant" not in body  # the footer is replaced by the panel
    assert "<h1>Flow</h1>" in body
    assert "Does a thing &amp; more." in body
    assert "<th><p>Role</p></th><td><p>Sub-playbook</p></td>" in body  # facts table, no header
    assert "<th><p>#</p></th>" in body
    assert "<strong>yes</strong> when a &lt; b" in body
    assert "attributes=*; name=${x} | y" in body  # a lone asterisk and an escaped pipe
    assert "***Is a CMD Line***" in body  # decoration, not emphasis
    assert "User.SN_User_Results" in body  # underscores inside a word are not italics
    assert "<em>Prints text</em>" in body and "<em>Next</em>" in body
    assert "<li><p><code>Print</code> — system script</p></li>" in body


def test_links_go_to_pages_by_title_or_stay_text():
    body = pp.markdown_to_storage(PAGE, TITLES)
    assert '<ri:page ri:content-title="Key - CDA - Error Handling" />' in body
    assert "<![CDATA[Key - CDA - Error Handling]]>" in body
    assert "gone," in body and "not-published" not in body
    assert '<a href="https://example.com/a?b=1&amp;c=2">docs</a>' in body


def test_malformed_markup_is_refused():
    with pytest.raises(pp.ET.ParseError):
        pp.check_markup("<p><strong>a</p></strong>")


def test_summary_panel_carries_the_mark_and_the_version():
    pull = dp.Pull(tenant="https://tenant", pulled_at="2026-11-09 17:44 UTC")
    panel = pp.summary_panel(doc("A", version=144), pull)
    pp.check_markup(panel)
    assert pp.MARK in panel
    assert pp.VERSION_RE.search(panel).group(1) == "144"


def test_version_is_read_from_a_page_confluence_reformatted():
    stored = '<p local-id="x"><strong>Summary</strong><br />Tenant Version: 144<br />Tasks: 24</p>'
    assert pp.VERSION_RE.search(stored).group(1) == "144"
    by_hand = "<td><p>Version on tenant</p></td><td><p>48</p></td>"
    assert pp.VERSION_RE.search(by_hand).group(1) == "48"
    assert pp.VERSION_RE.search("ID: cb1b Version on tenant: 33 Tasks: 17").group(1) == "33"


class FakeConfluence:
    def __init__(self, bodies: dict[str, str]) -> None:
        self.bodies = bodies

    def page(self, page_id: str) -> dict:
        return {
            "id": page_id,
            "version": {"number": 2},
            "body": {"storage": {"value": self.bodies[page_id]}},
        }


def test_plan_states():
    docs = [doc("New"), doc("Same"), doc("Behind", version=9), doc("Hand", version=9), doc("Odd")]
    pages = [
        {"id": "1", "title": "same"},  # titles match without case
        {"id": "2", "title": "Behind"},
        {"id": "3", "title": "Hand"},
        {"id": "4", "title": "Odd"},
        {"id": "5", "title": "Email Sub-Playbook"},
    ]
    bodies = {
        "1": f"Tenant Version: 3 {pp.MARK}",
        "2": f"Tenant Version: 4 {pp.MARK}",
        "3": "Tenant Version: 4",
        "4": "<p>written by hand, no version</p>",
    }
    rows = {r.doc.name: r for r in pp.plan(docs, pages, FakeConfluence(bodies))}
    assert rows["New"].state == "missing" and rows["New"].action == "create"
    assert rows["Same"].state == "current" and rows["Same"].action == ""
    assert rows["Behind"].state == "stale" and rows["Behind"].action == "update"
    assert rows["Hand"].state == "stale" and "--force" in rows["Hand"].action
    assert rows["Odd"].state == "unknown" and rows["Odd"].action == ""
    assert rows["Behind"].page["version"]["number"] == 2


def test_select_takes_custom_playbooks_unless_told():
    docs = {d.pid: d for d in (doc("Key - A"), doc("Vendor", system=True))}
    assert [d.name for d in pp.select(docs, False, [])] == ["Key - A"]
    assert {d.name for d in pp.select(docs, True, [])} == {"Key - A", "Vendor"}
    assert [d.name for d in pp.select(docs, False, ["key - a"])] == ["Key - A"]
    with pytest.raises(SystemExit):
        pp.select(docs, False, ["Nope"])


def test_search_follows_the_cursor_and_stops_on_a_repeat():
    class Paged(pp.Confluence):
        def __init__(self) -> None:
            self.calls: list = []

        def command(self, name, **args):
            self.calls.append(args.get("next_page_token"))
            if args.get("next_page_token") is None:
                return {"results": [{"id": "1"}], "_links": {"next": "/rest/x?cursor=abc&limit=1"}}
            return {"results": [{"id": "2"}, {"id": "1"}], "_links": {}}

    c = Paged()
    assert [r["id"] for r in c.search("q", "version")] == ["1", "2"]
    assert c.calls == [None, "abc"]


def test_command_raises_on_an_error_entry_and_parses_json():
    class Canned(pp.Confluence):
        def __init__(self, entries) -> None:
            self.entries = entries
            self.investigation = "1"
            self.sent = None

        def _request(self, path, method, body=None, response_type="object"):
            self.sent = body
            return self.entries

    ok = Canned([{"type": 1, "contents": '{"id": "77"}'}])
    assert ok.command("confluence-cloud-page-create", title="T", body_value='<p>"x"</p>') == {
        "id": "77"
    }
    assert ok.sent["data"] == "!confluence-cloud-page-create raw-response=true"
    assert ok.sent["args"]["body_value"] == {"simple": '<p>"x"</p>'}  # no command-line quoting
    with pytest.raises(pp.ConfluenceError, match="no permission"):
        Canned([{"type": 4, "contents": "no permission"}]).command("x")


def test_nothing_is_written_without_apply(tmp_path, monkeypatch, capsys):
    pull = dp.Pull(tenant="https://tenant", pulled_at="now")
    monkeypatch.setattr(dp.Pull, "load", classmethod(lambda cls, folder: pull))
    monkeypatch.setattr(dp, "build", lambda pull, audit: ({"a": doc("Key - A")}, {}))

    class ReadOnly:
        def __init__(self, *a) -> None:
            pass

        def search(self, cql, expand):
            return []

        def __getattr__(self, name):
            raise AssertionError(f"{name} called without --apply")

    monkeypatch.setattr(pp, "Confluence", ReadOnly)
    assert pp.main(["--parent", "1", "--from-dir", str(tmp_path)]) == 0
    out = capsys.readouterr().out
    assert "missing" in out and "Nothing was written" in out
