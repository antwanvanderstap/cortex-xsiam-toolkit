"""Offline tests for the capability-map builder.

Two things can go wrong silently here and both are covered: the argparse
parser can misread a help block (a flag dropped, a continuation line lost,
a section description mistaken for a positional), and the builder can run a
tool it was told not to. The second is the one that matters — it is the
difference between describing ``sample_call.py`` and calling the tenant.

Nothing here runs a real ``--help``; every runner is a fake.
"""

from __future__ import annotations

import json
from pathlib import Path

import build_capability_map as bcm
import pytest

# Captured from `python scripts/edit_list.py --help` — a section with its own
# description line, a mutually exclusive pair, and a multi-line help string.
EDIT_LIST_HELP = """\
usage: edit_list.py [-h] [-p PROFILE] [--list LIST_NAME] [--match MATCH]
                    [--show] [--add ENTRY | --remove ENTRY] [--commit]

List, read and edit XSOAR lists.

options:
  -h, --help            show this help message and exit
  -p PROFILE, --profile PROFILE
                        profile in ~/.xsoar/credentials.yaml
  --list LIST_NAME      the list to read or change, by name or id
  --contains            match --remove as a substring rather than a whole
                        entry

changing a list:
  Dry run by default; nothing is sent without --commit.

  --add ENTRY           add one entry
  --commit              actually send the change

Dry run by default; nothing is sent without --commit.
"""

# Captured from `python scripts/clone_dataset.py --help` — subcommands.
CLONE_HELP = """\
usage: clone_dataset [-h] {capture,replay,compare} ...

Capture a dataset from one tenant, replay it into another, and diff a rule
change over it.

positional arguments:
  {capture,replay,compare}
    capture             pull events out of the source (PROD) tenant
    replay              push a capture into the target (DEV) tenant
    compare             diff a rule change over the replayed events

options:
  -h, --help            show this help message and exit

Captures are production data: written outside the repo, 0600.
"""

CAPTURE_HELP = """\
usage: clone_dataset capture [-h] [--dataset DATASET] [--minutes N]

options:
  -h, --help         show this help message and exit
  --dataset DATASET  the dataset to capture, e.g. gcp_audit_raw
  --minutes N        window to scan (default 60; 0 for the tenant's own default)
"""


# --------------------------------------------------------------------------
# parse_help
# --------------------------------------------------------------------------


def test_flags_and_their_help_are_read() -> None:
    parsed = bcm.parse_help(EDIT_LIST_HELP)
    flags = dict(parsed.flags)
    assert flags["--list LIST_NAME"] == "the list to read or change, by name or id"
    assert flags["--add ENTRY"] == "add one entry"


def test_help_that_wraps_onto_the_next_line_is_joined() -> None:
    flags = dict(bcm.parse_help(EDIT_LIST_HELP).flags)
    assert flags["--contains"] == "match --remove as a substring rather than a whole entry"


def test_a_spec_too_long_for_its_column_still_gets_its_help() -> None:
    """argparse puts the help on the next line when the flag spec is wide."""
    flags = dict(bcm.parse_help(EDIT_LIST_HELP).flags)
    assert flags["-p PROFILE, --profile PROFILE"] == "profile in ~/.xsoar/credentials.yaml"


def test_dash_h_is_dropped() -> None:
    assert not any(spec.startswith("-h") for spec, _ in bcm.parse_help(EDIT_LIST_HELP).flags)


def test_a_section_description_is_not_mistaken_for_a_flag() -> None:
    """'Dry run by default; …' sits where a flag would, and is not one."""
    specs = [spec for spec, _ in bcm.parse_help(EDIT_LIST_HELP).flags]
    assert not any(spec.startswith("Dry run") for spec in specs)


def test_the_epilog_is_kept() -> None:
    assert (
        bcm.parse_help(EDIT_LIST_HELP).epilog
        == "Dry run by default; nothing is sent without --commit."
    )


def test_subcommands_are_listed_with_their_help() -> None:
    parsed = bcm.parse_help(CLONE_HELP)
    assert [s["name"] for s in parsed.subcommands] == ["capture", "replay", "compare"]
    assert parsed.subcommands[0]["help"] == "pull events out of the source (PROD) tenant"
    assert parsed.flags == []  # only -h, which is dropped


def test_garbage_yields_nothing_rather_than_raising() -> None:
    assert bcm.parse_help("HTTP 500\nInternal Server Error\n").flags == []


# --------------------------------------------------------------------------
# describe: what runs, and what must not
# --------------------------------------------------------------------------


def tool(**kwargs: object) -> dict:
    base = {
        "id": "x.py",
        "script": "scripts/x.py",
        "group": "G",
        "radius": "read",
        "purpose": "p",
        "call": "c",
    }
    base.update(kwargs)
    return base


def test_a_tool_marked_help_false_is_never_executed() -> None:
    """The property this whole builder exists to keep."""
    calls: list[list[str]] = []

    def runner(cmd: list[str]) -> str:
        calls.append(cmd)
        return CLONE_HELP

    row = bcm.describe(
        tool(id="sample_call.py", help=False, flags=[["<endpoint>", "route"]]), runner
    )
    assert calls == []
    assert row["flags"] == [["<endpoint>", "route"]]
    assert row["verified"] is False


def test_real_help_replaces_the_fallback_flags() -> None:
    row = bcm.describe(tool(flags=[["--stale", "from yaml"]]), lambda _c: EDIT_LIST_HELP)
    assert ["--stale", "from yaml"] not in row["flags"]
    assert ["--add ENTRY", "add one entry"] in row["flags"]
    assert row["verified"] is True
    assert row["note"].startswith("Dry run by default")


def test_a_help_that_could_not_run_keeps_the_fallback_and_says_so() -> None:
    row = bcm.describe(tool(flags=[["--fallback", "still here"]]), lambda _c: None)
    assert row["flags"] == [["--fallback", "still here"]]
    assert row["verified"] is False


def test_subcommands_get_their_own_help_run() -> None:
    def runner(cmd: list[str]) -> str | None:
        if cmd[-1] == "capture":
            return CAPTURE_HELP
        if cmd[-1].endswith("x.py"):
            return CLONE_HELP
        return None

    row = bcm.describe(tool(subcommands=["capture"]), runner)
    assert row["subcommands"][0]["name"] == "capture"
    assert row["subcommands"][0]["help"] == "pull events out of the source (PROD) tenant"
    assert ["--dataset DATASET", "the dataset to capture, e.g. gcp_audit_raw"] in row[
        "subcommands"
    ][0]["flags"]


def test_a_tool_with_no_way_to_run_is_refused() -> None:
    with pytest.raises(bcm.AtlasError, match="neither script"):
        bcm.command_for({"id": "ghost"})


# --------------------------------------------------------------------------
# the sidecar
# --------------------------------------------------------------------------


def sidecar(tmp_path: Path, text: str) -> Path:
    path = tmp_path / "atlas.yaml"
    path.write_text(text, encoding="utf-8")
    return path


GOOD = """\
radii: {offline: Offline, read: Reads tenant, quota: Spends quota, write: Writes}
workflows:
  - title: T
    why: W
    radius: read
    steps:
      - {text: t, command: c}
tools:
  - {id: a.py, script: scripts/a.py, group: G, radius: read, purpose: p, call: c}
"""


def test_a_valid_sidecar_loads(tmp_path: Path) -> None:
    assert bcm.load_sidecar(sidecar(tmp_path, GOOD))["tools"][0]["id"] == "a.py"


def test_an_unknown_radius_names_the_tool(tmp_path: Path) -> None:
    bad = GOOD.replace("radius: read, purpose", "radius: nuclear, purpose")
    with pytest.raises(bcm.AtlasError, match="a.py.*radius"):
        bcm.load_sidecar(sidecar(tmp_path, bad))


def test_help_false_without_flags_is_refused(tmp_path: Path) -> None:
    """A tool nobody may run and nobody described would be an empty row."""
    bad = GOOD.replace("script: scripts/a.py", "help: false")
    with pytest.raises(bcm.AtlasError, match="help: false but no flags"):
        bcm.load_sidecar(sidecar(tmp_path, bad))


def test_a_runnable_tool_needs_a_way_to_run(tmp_path: Path) -> None:
    bad = GOOD.replace("script: scripts/a.py, ", "")
    with pytest.raises(bcm.AtlasError, match="needs script: or module:"):
        bcm.load_sidecar(sidecar(tmp_path, bad))


def test_a_duplicate_id_is_refused(tmp_path: Path) -> None:
    bad = (
        GOOD + "  - {id: a.py, script: scripts/a.py, group: G, radius: read, purpose: p, call: c}\n"
    )
    with pytest.raises(bcm.AtlasError, match="listed twice"):
        bcm.load_sidecar(sidecar(tmp_path, bad))


# --------------------------------------------------------------------------
# build
# --------------------------------------------------------------------------


TEMPLATE = "<title>T</title><script>const ATLAS = __ATLAS_DATA__;</script>"


def test_build_is_deterministic(tmp_path: Path) -> None:
    """Same inputs, byte-identical page."""
    data = bcm.load_sidecar(sidecar(tmp_path, GOOD))
    one = bcm.build(data, TEMPLATE, runner=lambda _c: EDIT_LIST_HELP, make_targets=3)
    two = bcm.build(data, TEMPLATE, runner=lambda _c: EDIT_LIST_HELP, make_targets=3)
    assert one == two
    assert bcm.TOKEN not in one


def test_the_page_carries_the_data(tmp_path: Path) -> None:
    data = bcm.load_sidecar(sidecar(tmp_path, GOOD))
    page = bcm.build(data, TEMPLATE, runner=lambda _c: EDIT_LIST_HELP, make_targets=3)
    blob = page.split("const ATLAS = ", 1)[1].split(";</script>", 1)[0].replace("<\\/", "</")
    atlas = json.loads(blob)
    assert atlas["make_targets"] == 3
    assert atlas["tools"][0]["verified"] is True
    assert ["--add ENTRY", "add one entry"] in atlas["tools"][0]["flags"]


def test_a_closing_script_tag_in_help_cannot_break_the_page(tmp_path: Path) -> None:
    data = bcm.load_sidecar(sidecar(tmp_path, GOOD))
    nasty = EDIT_LIST_HELP.replace("add one entry", "add </script><b>x")
    page = bcm.build(data, TEMPLATE, runner=lambda _c: nasty, make_targets=0)
    assert "</script><b>x" not in page
    assert page.count("</script>") == 1


def test_the_real_template_carries_the_token_exactly_once() -> None:
    """The mini template above cannot catch a token leaking into a comment;
    only the file on disk can. This is the test that would have caught it."""
    real = bcm.TEMPLATE.read_text(encoding="utf-8")
    assert real.count(bcm.TOKEN) == 1
    assert f"const ATLAS = {bcm.TOKEN};" in real


def test_the_rendered_page_injects_into_the_script_not_a_comment(tmp_path: Path) -> None:
    data = bcm.load_sidecar(sidecar(tmp_path, GOOD))
    page = bcm.build(
        data, bcm.TEMPLATE.read_text(encoding="utf-8"), runner=lambda _c: None, make_targets=0
    )
    assert bcm.TOKEN not in page
    assert 'const ATLAS = {"' in page


def test_a_token_that_appears_twice_is_refused(tmp_path: Path) -> None:
    data = bcm.load_sidecar(sidecar(tmp_path, GOOD))
    twice = f"<!-- {bcm.TOKEN} -->" + TEMPLATE
    with pytest.raises(bcm.AtlasError, match="exactly once, found 2"):
        bcm.build(data, twice, runner=lambda _c: None, make_targets=0)


def test_a_template_without_the_token_is_refused(tmp_path: Path) -> None:
    data = bcm.load_sidecar(sidecar(tmp_path, GOOD))
    with pytest.raises(bcm.AtlasError, match="exactly once, found 0"):
        bcm.build(data, "<title>no token</title>", runner=lambda _c: None, make_targets=0)


def test_make_targets_are_counted_the_way_make_help_counts_them(tmp_path: Path) -> None:
    mk = tmp_path / "Makefile"
    mk.write_text("a: ## one\n\tx\nb:\n\ty\nc-d: ## three\n\tz\n", encoding="utf-8")
    assert bcm.count_make_targets(mk) == 2


def test_indented_prose_in_an_epilog_is_not_a_flag():
    """A docstring used as the epilog wraps its bullets two spaces in, exactly
    where argparse puts an entry. Only a positional section lists bare names."""
    text = (
        "usage: tool [-h] [--commit] path\n\n"
        "positional arguments:\n  path        what to read\n\n"
        "options:\n  --commit    actually send it\n\n"
        "The guards:\n* re-read and compared against what was\n  changed.\n"
    )
    assert bcm.parse_help(text).flags == [
        ["path", "what to read"],
        ["--commit", "actually send it"],
    ]


def test_a_docstring_passed_as_the_epilog_is_not_shown_as_a_closing_line():
    head = "usage: tool [-h]\n\noptions:\n  --commit    actually send it\n\n"
    assert bcm.parse_help(head + "Dry run by default.\n").epilog == "Dry run by default."
    assert bcm.parse_help(head + "Uses ``--commit`` to send.\n").epilog == ""
    assert bcm.parse_help(head + "word " * 100 + "\n").epilog == ""


def test_help_reads_the_same_on_every_machine():
    """A default under the home directory must not name whoever built the
    page — on either kind of path."""
    mac = "default: /Users/someone/xsiam/output/rule-compare.html); refused"
    win = 'default: C:\\Users\\someone\\xsiam\\output\\rule-compare.html); "C:\\Users\\other\\x"'
    assert bcm.portable(mac, "/Users/someone") == (
        "default: ~/xsiam/output/rule-compare.html); refused"
    )
    assert bcm.portable(win, "C:\\Users\\someone") == (
        'default: ~/xsiam/output/rule-compare.html); "C:\\Users\\other\\x"'
    )


def test_help_is_asked_for_unwrapped(monkeypatch):
    seen = {}

    def fake_run(command, **kwargs):
        seen.update(kwargs["env"])
        return bcm.subprocess.CompletedProcess(command, 0, "usage: x\n", "")

    monkeypatch.setattr(bcm.subprocess, "run", fake_run)
    assert bcm.run_help(["x"]) == "usage: x\n"
    assert int(seen["COLUMNS"]) >= 1000


def test_a_script_without_an_entry_is_reported(tmp_path: Path) -> None:
    for name in ("a.py", "by_id.py", "new_tool.py", "_private.py"):
        (tmp_path / name).write_text("")
    data = {
        "tools": [
            {"id": "a.py", "script": "scripts/a.py"},
            {"id": "by_id.py"},
            {"id": "pkg", "module": "pkg"},
        ]
    }
    assert bcm.unlisted_scripts(data, tmp_path) == ["new_tool.py"]


def test_every_script_in_the_repo_has_an_entry() -> None:
    assert bcm.unlisted_scripts(bcm.load_sidecar()) == []


def test_the_page_is_never_written_inside_the_repository(capsys):
    assert not bcm.OUTPUT.is_relative_to(bcm.REPO)
    assert bcm.main(["--out", str(bcm.REPO / "docs" / "atlas.html")]) == 1
    assert "refusing" in capsys.readouterr().out
    assert not (bcm.REPO / "docs" / "atlas.html").exists()
