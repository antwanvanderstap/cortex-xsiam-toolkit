"""Offline tests for sync_content.py.

Two copies of one playbook seeded onto two tenants differ in everything the
server stamps and in nothing that runs; that is what the comparison has to
see through. And what DEV changed since is DEV's, held unless said otherwise.
"""

from __future__ import annotations

import json
from types import SimpleNamespace

import pytest
import sync_content as sc
import update_correlation as uc


@pytest.fixture(autouse=True)
def backups_in_tmp(monkeypatch, tmp_path):
    """No test writes a backup into ~/xsiam/output."""
    monkeypatch.setattr(sc, "OUTPUT_DIR", tmp_path)


def task(n, script=None, sub=None, inner_id="x"):
    inner = {"id": inner_id, "name": f"t{n}", "version": n, "modified": "2026-01-01"}
    if script:
        inner["scriptId"] = script
    if sub:
        inner["playbookId"] = sub
    return {"id": str(n), "taskId": inner_id, "task": inner, "sizeInBytes": 10 * n}


def playbook(pid, name, *tasks, version=1, modified="2026-07-01", **extra):
    return {
        "id": pid,
        "name": name,
        "version": version,
        "modified": modified,
        "OWNER": {"id": "someone"},
        "RELATIONS": ["EDIT"],
        "sizeInBytes": 4000 + version,
        "inputs": None,
        "tasks": {t["id"]: t for t in tasks},
        **extra,
    }


def automation(aid, name, script, version=1, modified="2026-07-01"):
    return {"id": aid, "name": name, "script": script, "version": version, "modified": modified}


class Reader:
    """A tenant that holds what it is given and refuses what it is told to."""

    def __init__(self, items, forbidden=()):
        self.items = dict(items)
        self.forbidden = set(forbidden)
        self.imported = []

    def _get(self, item_id):
        if item_id in self.forbidden:
            raise RuntimeError("(403) Forbidden: Playbook X is not permitted to user")
        if item_id not in self.items:
            raise RuntimeError('(400) {"id":"findAutomationErr"}')
        return self.items[item_id]

    playbook = automation = _get

    def call(self, path, body):
        if path.endswith("/search"):
            key = "playbooks" if "playbook" in path else "scripts"
            wanted = body["query"].split('"')[1]
            return {key: [i for i in self.items.values() if i.get("name") == wanted]}
        raise AssertionError(path)


SEEDED = playbook("pb1", "Triage", task(1, script="a1", inner_id="p1"), task(2, inner_id="p2"))
# The same playbook on the other tenant: every stamp differs, nothing that runs does.
COPY = playbook(
    "pb1",
    "Triage",
    task(1, script="a1", inner_id="d1"),
    task(2, inner_id="d2"),
    version=9,
    modified="2026-07-23",
    inputs=[],
    OWNER={"id": "other"},
)


def test_two_seeded_copies_are_the_same_playbook():
    assert sc.shape(SEEDED) == sc.shape(COPY)
    assert (
        sc.plan(Reader({"pb1": SEEDED}), Reader({"pb1": COPY}), {"playbook": ["pb1"]})[0].state
        == sc.SAME
    )


def test_states_absent_source_newer_target_newer_and_unread():
    edited = playbook(
        "pb1", "Triage", task(1, script="a1"), task(2), task(3), modified="2026-09-18"
    )
    older = playbook("pb1", "Triage", task(1, script="a1"), modified="2026-06-01")
    source = Reader({"pb1": SEEDED, "pb2": playbook("pb2", "New", task(1))}, forbidden=["pb3"])
    states = {
        "pb1 vs edited": sc.plan(source, Reader({"pb1": edited}), {"playbook": ["pb1"]})[0].state,
        "pb1 vs older": sc.plan(source, Reader({"pb1": older}), {"playbook": ["pb1"]})[0].state,
        "pb2 absent": sc.plan(source, Reader({}), {"playbook": ["pb2"]})[0].state,
        "pb3 forbidden": sc.plan(source, Reader({}), {"playbook": ["pb3"]})[0].state,
    }
    assert states == {
        "pb1 vs edited": sc.TARGET_NEWER,
        "pb1 vs older": sc.SOURCE_NEWER,
        "pb2 absent": sc.ABSENT,
        "pb3 forbidden": sc.UNREAD,
    }
    held = sc.plan(source, Reader({"pb1": edited}), {"playbook": ["pb1"]})[0]
    assert not held.goes(False) and held.goes(True)
    unread = sc.plan(source, Reader({}), {"playbook": ["pb3"]})[0]
    assert unread.unread == sc.one_line(RuntimeError("(403) not permitted")) and not unread.goes(
        True
    )


def test_dependencies_go_first_and_what_the_target_lacks_is_named():
    parent = playbook(
        "parent", "Parent", task(1, sub="child"), task(2, script="a1"), task(3, script="a9")
    )
    child = playbook("child", "Child", task(1))
    source = Reader({"parent": parent, "child": child, "a1": automation("a1", "A1", "x")})
    target = Reader({})
    items = sc.plan(source, target, {"playbook": ["parent", "child"], "automation": ["a1"]})
    assert [(i.kind, i.item_id) for i in items] == [
        ("automation", "a1"),
        ("playbook", "child"),
        ("playbook", "parent"),
    ]
    assert items[2].missing == ["automation a9"]  # a1 and child are in the batch


def yaml_of(pb):
    return "id: " + pb["id"] + "\n# " + json.dumps(pb, sort_keys=True, default=str)


def with_yaml(reader):
    """The fake tenant's export/import pair: YAML carries the playbook JSON in a comment."""
    reader.export_yaml = lambda pid: yaml_of(reader.items[pid])

    def import_yaml(text):
        body = json.loads(text.split("# ", 1)[1])
        was = reader.items.get(body["id"], {}).get("version", 0)
        reader.items[body["id"]] = {**body, "version": was + 1}

    reader.import_yaml = import_yaml
    reader.profile = SimpleNamespace(name="fake")
    return reader


def test_a_playbook_is_backed_up_as_yaml_and_the_import_is_verified_by_rereading(
    monkeypatch, tmp_path, capsys
):
    monkeypatch.setattr(sc, "OUTPUT_DIR", tmp_path)
    newer = playbook(
        "pb1", "Triage", task(1, script="a1"), task(2), task(3), version=13, modified="2026-09-10"
    )
    source, target = with_yaml(Reader({"pb1": newer})), with_yaml(Reader({"pb1": COPY}))
    item = sc.plan(source, target, {"playbook": ["pb1"]})[0]
    assert item.state == sc.SOURCE_NEWER
    assert sc.send(source, target, "xsiam_dev", item)
    out = capsys.readouterr().out
    assert "backed up xsiam_dev's copy" in out and "verified: playbook 'Triage' is v10" in out
    (saved,) = tmp_path.glob("playbook_pb1_xsiam_dev_*.yml")
    assert saved.read_text().startswith("id: pb1")  # DEV's copy as the console exports it
    assert sc.shape(target.items["pb1"]) == sc.shape(newer)
    # and the backup goes back the same way
    assert sc.restore(target, "xsiam_dev", saved)
    assert sc.shape(target.items["pb1"]) == sc.shape(COPY)
    with pytest.raises(uc.Refused):
        sc.restore(target, "default", saved)


def test_a_write_that_left_a_namesake_behind_is_not_verified(capsys):
    """What /automation/import did on 2026-09-24: matched by name, made a second one."""
    newer = playbook("pb1", "Triage", task(1, script="a1"), task(2), modified="2026-09-10")
    source, target = with_yaml(Reader({"pb1": newer})), with_yaml(Reader({"pb1": COPY}))
    real = target.import_yaml

    def import_yaml(text):
        real(text)
        target.items["pb-dup"] = {**target.items["pb1"], "id": "pb-dup"}

    target.import_yaml = import_yaml
    item = sc.plan(source, target, {"playbook": ["pb1"]})[0]
    assert not sc.send(source, target, "xsiam_dev", item)
    assert "2 items named 'Triage'" in capsys.readouterr().out


def test_a_target_that_keeps_something_else_is_not_verified(capsys):
    newer = playbook("pb1", "Triage", task(1, script="a1"), task(2), task(3), modified="2026-09-10")
    source, target = with_yaml(Reader({"pb1": newer})), with_yaml(Reader({"pb1": COPY}))
    target.import_yaml = lambda text: None  # says yes, changes nothing
    item = sc.plan(source, target, {"playbook": ["pb1"]})[0]
    assert not sc.send(source, target, "xsiam_dev", item)
    assert "NOT VERIFIED" in capsys.readouterr().out


def test_an_automation_is_saved_wrapped_under_its_id(monkeypatch, tmp_path, capsys):
    monkeypatch.setattr(sc, "OUTPUT_DIR", tmp_path)
    old = automation("a1", "A1", "x = 1", version=4, modified="2026-07-01")
    new = automation("a1", "A1", "x = 2", version=40, modified="2026-09-01")
    source, target = Reader({"a1": new}), Reader({"a1": old})

    def call(path, body):
        if path.endswith("/search"):
            return Reader.call(target, path, body)
        assert path == "/automation" and body["script"]["version"] == 4  # the lock the target holds
        target.items["a1"] = {**body["script"], "version": 5}

    target.call = call
    item = sc.plan(source, target, {"automation": ["a1"]})[0]
    assert item.state == sc.SOURCE_NEWER and sc.send(source, target, "xsiam_dev", item)
    assert target.items["a1"]["script"] == "x = 2"
    assert "verified: automation 'A1' is v5" in capsys.readouterr().out
    (saved,) = tmp_path.glob("automation_a1_xsiam_dev_*.json")
    assert json.loads(saved.read_text())["script"] == "x = 1"


def test_from_demand_names_what_ran(tmp_path):
    (tmp_path / "demand.json").write_text(
        json.dumps(
            {
                "pairs": [{"playbook_id": "p1"}, {"playbook_id": "p2"}, {"playbook_id": "p1"}],
                "automations": {"a1": {}},
            }
        )
    )
    assert sc.from_demand(tmp_path) == {"playbook": ["p1", "p2"], "automation": ["a1"]}
    with pytest.raises(uc.Refused):
        sc.from_demand(tmp_path / "nowhere")


def test_the_target_must_be_a_test_tenant(monkeypatch):
    monkeypatch.setattr(
        sc,
        "load_profile",
        lambda name: SimpleNamespace(name=name or "default", public_api_url=f"https://{name}"),
    )
    with pytest.raises(uc.Refused, match="does not look like a test tenant"):
        sc.main(["--to", "prod2", "--playbook", "x"])
