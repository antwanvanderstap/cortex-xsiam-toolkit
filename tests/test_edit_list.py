"""Offline tests for the XSOAR list editor.

The script lives in scripts/ and nothing in `xsoar_dev` imports it; these tests
import it the same way a user runs it, and stand in a fake XSOAR client so both
list shapes — plain text and JSON — are exercised without a key.

The cases that matter here are the ones where a wrong answer is quiet and
destructive. `/lists/save` replaces the whole object, so the failure mode is not
an error: it is a list that came back shorter, or reformatted, or emptied, with
a 200 on the way. So the assertions are mostly about what is *preserved* —
untouched lines, ordering, unknown fields — and about the refusals that stop a
whole-object write from being made on a guess.
"""

from __future__ import annotations

import json

import edit_list as el
import pytest

# A plain-text exemption list as a tenant returns it: entries one per line,
# with the trailing newline and the odd bit of padding a human left behind.
PLAIN = {
    "id": "autoclose-exempt",
    "name": "AutoClose_Exemptions",
    "type": "plain_text",
    "version": 7,
    "data": "printscout\nbackupagent\n  spooler  \n",
    "propagationLabels": ["all"],
}

JSON_ARRAY = {
    "id": "exempt-json",
    "name": "Exempt_JSON",
    "type": "JSON",
    "version": 2,
    "data": '["printscout", "backupagent"]',
}

JSON_OBJECT = {
    "id": "exempt-map",
    "name": "Exempt_Map",
    "type": "JSON",
    "version": 3,
    "data": {"printscout": "PRB0012345", "backupagent": "PRB0067890"},
}


class FakeClient:
    """Answers /lists and records what /lists/save was sent."""

    def __init__(self, lists: list[dict]) -> None:
        self.lists = [dict(item) for item in lists]
        self.saved: list[dict] = []

    def call(self, path: str, method: str, body: dict | None = None):
        if path == el.LISTS_PATH:
            return self.lists
        if path == el.LIST_SAVE_PATH:
            assert body is not None
            self.saved.append(body)
            # The tenant's own behaviour: the saved object becomes the list.
            self.lists = [body if i["name"] == body["name"] else i for i in self.lists]
            return {"name": body["name"]}
        raise AssertionError(f"unexpected path {path}")

    def resolved(self, path: str) -> str:
        return f"/xsoar{path}"


def args(**kwargs):
    """The parsed namespace for a change, with the defaults the CLI would set."""
    defaults = {
        "add": None,
        "remove": None,
        "contains": False,
        "force": False,
        "commit": False,
        "out": None,
    }
    return type("Args", (), {**defaults, **kwargs})()


# --------------------------------------------------------------------------
# Reading both shapes
# --------------------------------------------------------------------------


def test_plain_text_entries_are_stripped_but_the_raw_lines_are_kept():
    items, kind, parsed = el.entries(PLAIN)
    assert kind == el.PLAIN_TEXT
    assert items == ["printscout", "backupagent", "spooler"]
    assert parsed is None


def test_json_array_and_object_both_yield_entries():
    assert el.entries(JSON_ARRAY)[0] == ["printscout", "backupagent"]
    assert el.entries(JSON_OBJECT)[0] == ["printscout", "backupagent"]


def test_a_list_whose_declared_type_and_content_disagree_is_refused():
    """The case that corrupts a list silently: a line-edit written into JSON."""
    broken = {**PLAIN, "data": ["printscout"]}
    with pytest.raises(SystemExit, match="disagree"):
        el.entries(broken)

    unparseable = {**JSON_ARRAY, "data": "printscout\nbackupagent"}
    with pytest.raises(SystemExit, match="does not parse"):
        el.entries(unparseable)


def test_an_empty_list_reads_as_no_entries_rather_than_failing():
    assert el.entries({**PLAIN, "data": None})[0] == []
    assert el.entries({**JSON_ARRAY, "data": ""})[0] == []


# --------------------------------------------------------------------------
# Matching
# --------------------------------------------------------------------------


def test_entries_match_whole_and_case_insensitively():
    items = ["PRINTSCOUT", "printscout-prd"]
    assert el.matching(items, "printscout", exact=True) == ["PRINTSCOUT"]
    assert el.matching(items, "printscout", exact=False) == items


def test_find_list_accepts_the_id_as_well_as_the_name():
    lists = [PLAIN]
    assert el.find_list(lists, "AutoClose_Exemptions")["id"] == "autoclose-exempt"
    assert el.find_list(lists, "autoclose-exempt")["name"] == "AutoClose_Exemptions"


def test_a_near_miss_names_the_lists_that_contain_it():
    """'Not found' is the wrong answer when the name is one character off."""
    with pytest.raises(SystemExit, match="AutoClose_Exemptions"):
        el.find_list([PLAIN], "AutoClose")


# --------------------------------------------------------------------------
# Rebuilding — what a whole-object write must preserve
# --------------------------------------------------------------------------


def test_removing_a_line_leaves_every_other_line_exactly_as_it_was():
    """Including the padding: this rewrites the whole field, so anything
    reconstructed rather than passed through is anything lost."""
    items, kind, parsed = el.entries(PLAIN)
    data = el.rebuild(PLAIN, kind, parsed, ["backupagent", "spooler"], ["printscout"])
    assert data == "backupagent\n  spooler  "
    assert "printscout" not in data


def test_removing_from_a_json_array_keeps_it_a_json_array():
    items, kind, parsed = el.entries(JSON_ARRAY)
    data = el.rebuild(JSON_ARRAY, kind, parsed, ["backupagent"], ["printscout"])
    assert data == ["backupagent"]


def test_removing_from_a_json_object_keeps_the_other_values():
    items, kind, parsed = el.entries(JSON_OBJECT)
    data = el.rebuild(JSON_OBJECT, kind, parsed, ["backupagent"], ["printscout"])
    assert data == {"backupagent": "PRB0067890"}


def test_adding_appends_without_disturbing_what_is_there():
    items, kind, parsed = el.entries(PLAIN)
    assert el.appended(PLAIN, kind, parsed, "newhost").endswith("  spooler  \nnewhost")
    _, kind, parsed = el.entries(JSON_ARRAY)
    assert el.appended(JSON_ARRAY, kind, parsed, "newhost")[-1] == "newhost"


# --------------------------------------------------------------------------
# The refusals — what stops a bad whole-object write
# --------------------------------------------------------------------------


def test_a_dry_run_sends_nothing():
    client = FakeClient([PLAIN])
    assert el.apply_change(client, PLAIN, args(remove="printscout")) == 0
    assert client.saved == []


def test_a_commit_saves_the_whole_object_with_every_other_field_intact(tmp_path):
    client = FakeClient([PLAIN])
    code = el.apply_change(client, PLAIN, args(remove="printscout", commit=True, out=str(tmp_path)))
    assert code == 0
    (sent,) = client.saved
    assert sent["data"] == "backupagent\n  spooler  "
    # The fields this tool does not understand must survive the round trip:
    # /lists/save replaces the object, so an omitted field is a cleared field.
    assert sent["version"] == 7
    assert sent["propagationLabels"] == ["all"]
    assert sent["type"] == "plain_text"


def test_a_commit_writes_a_backup_before_the_change(tmp_path):
    client = FakeClient([PLAIN])
    el.apply_change(client, PLAIN, args(remove="printscout", commit=True, out=str(tmp_path)))
    backups = list(tmp_path.glob("AutoClose_Exemptions.before-*.json"))
    assert len(backups) == 1
    assert json.loads(backups[0].read_text())["data"] == PLAIN["data"]


def test_removing_something_that_is_not_there_fails_rather_than_writing(tmp_path):
    client = FakeClient([PLAIN])
    args_ = args(remove="absent", commit=True, out=str(tmp_path))
    assert el.apply_change(client, PLAIN, args_) == 1
    assert client.saved == []


def test_an_ambiguous_removal_is_refused_rather_than_resolved(tmp_path):
    """Two hosts share a prefix. Picking one of them is the wrong answer."""
    two = {**PLAIN, "data": "printscout\nprintscout-dr\nbackupagent\n"}
    client = FakeClient([two])
    code = el.apply_change(
        client, two, args(remove="printscout", contains=True, commit=True, out=str(tmp_path))
    )
    assert code == 1
    assert client.saved == []

    # Named exactly, the same removal goes through and leaves the sibling alone.
    client = FakeClient([two])
    code = el.apply_change(client, two, args(remove="printscout", commit=True, out=str(tmp_path)))
    assert code == 0
    assert client.saved[0]["data"] == "printscout-dr\nbackupagent"


def test_emptying_a_list_needs_force(tmp_path):
    """A playbook reading an empty exemption list exempts nothing, which looks
    exactly like the tuning working."""
    single = {**PLAIN, "data": "printscout\n"}
    client = FakeClient([single])
    empty_args = args(remove="printscout", commit=True, out=str(tmp_path))
    assert el.apply_change(client, single, empty_args) == 1
    assert client.saved == []

    client = FakeClient([single])
    forced = args(remove="printscout", commit=True, force=True, out=str(tmp_path))
    code = el.apply_change(client, single, forced)
    assert code == 0
    assert client.saved[0]["data"] == ""


def test_adding_something_already_there_is_a_no_op(tmp_path):
    client = FakeClient([PLAIN])
    args_ = args(add="printscout", commit=True, out=str(tmp_path))
    assert el.apply_change(client, PLAIN, args_) == 0
    assert client.saved == []


def test_the_change_is_verified_by_re_reading_not_by_the_status_code(tmp_path):
    """A tenant that accepts the request and changes nothing must not be
    reported as a success."""

    class DeafClient(FakeClient):
        def call(self, path, method, body=None):
            if path == el.LIST_SAVE_PATH:
                self.saved.append(body)
                return {"ok": True}  # accepted, and nothing changed
            return self.lists

    client = DeafClient([PLAIN])
    deaf = args(remove="printscout", commit=True, out=str(tmp_path))
    code = el.apply_change(client, PLAIN, deaf)
    assert client.saved  # it was sent
    assert code == 1  # and it was still reported as a failure


# --------------------------------------------------------------------------
# Output safety
# --------------------------------------------------------------------------


def test_writing_tenant_data_inside_the_repository_is_refused():
    with pytest.raises(SystemExit, match="refusing to write"):
        el.safe_output_dir(str(el.Path(__file__).resolve().parent))


def test_the_output_directory_is_private(tmp_path):
    out = el.safe_output_dir(str(tmp_path / "output"))
    assert out.stat().st_mode & 0o777 == 0o700
    path = el.write_json(out, "AutoClose_Exemptions", PLAIN)
    assert path.stat().st_mode & 0o777 == 0o600
