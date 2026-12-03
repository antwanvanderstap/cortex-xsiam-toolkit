"""Build the atlas page — the toolkit's capability map — from the tools themselves.

    python scripts/build_capability_map.py            # writes ~/xsiam/output/atlas.html
    python scripts/build_capability_map.py --check    # exit 1 if it cannot be built
    python scripts/build_capability_map.py --out ~/Desktop/atlas.html

What this is for
----------------
Fifteen scripts, four modules and thirty-odd make targets is past the point
where anyone holds the whole toolkit in their head, and a page that lists them
is only useful while it is true. This builds that page from two sources, and
the split between them is the point:

* **What a tool can say about itself** — its flags and their help text — is
  read from the tool at build time by running its ``--help``. It cannot be
  transcribed here, because transcriptions drift the first time a flag is
  renamed and nobody notices until the page sends someone down a dead flag.

* **What a tool cannot say about itself** — whether it reads a tenant, spends
  quota, or writes; what it is *for*; the workflows that chain tools together —
  lives in ``docs/atlas.yaml``, hand-written, because a tool cannot classify
  its own consequences.

The page is generated and is **not** kept in the repository: like every other
file a tool here produces, it is written under ``~/xsiam/output`` and an
``--out`` inside the repository is refused. The repository holds the sources
(``docs/atlas.yaml``, ``docs/atlas.template.html``, the tools); the page is
rebuilt from them on any machine with ``make ui``. ``make ui-check`` builds it
in memory and writes nothing: it fails when the YAML is malformed, a workflow
step lacks a command, or a script in ``scripts/`` has no entry. The output
carries no timestamp, so the same sources always give the same page.

What it will not run
--------------------
A tool marked ``help: false`` in the YAML is never executed. That exists for
``sample_call.py``, which has no argparse: it takes the endpoint positionally,
so ``sample_call.py --help`` is a live, authenticated call to whatever route
``--help`` is. The generator's job is to describe tools, not to exercise them,
and it refuses to guess which ones are safe.

Every ``--help`` runs with a timeout. Some modules import heavy things before
they can print usage, and a build that hangs on one of them is worse than a
page that says, for that one row, that its flags came from the YAML instead.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

REPO = Path(__file__).resolve().parent.parent
SIDECAR = REPO / "docs" / "atlas.yaml"
TEMPLATE = REPO / "docs" / "atlas.template.html"
OUTPUT = Path.home() / "xsiam" / "output" / "atlas.html"
TOKEN = "__ATLAS_DATA__"

RADII = ("offline", "read", "quota", "write")
HELP_TIMEOUT = 25
EPILOG_MAX = 300

# argparse's help layout. Entries are indented two spaces; subcommand entries
# under a `{a,b,c}` positional are indented four; continuation lines of a help
# string are indented further still. Section headers sit at column zero and
# end with a colon. None of this is documented as stable, which is why the
# parser is tested against captured output rather than trusted.
SECTION_RE = re.compile(r"^(\S.*):$")
ENTRY_RE = re.compile(r"^  (?P<spec>\S.*?)(?:\s{2,}(?P<help>\S.*))?$")
SUB_ENTRY_RE = re.compile(r"^    (?P<spec>\S[^\s]*)(?:\s{2,}(?P<help>\S.*))?$")
CONTINUATION_RE = re.compile(r"^\s{6,}(?P<text>\S.*)$")
MAKE_TARGET_RE = re.compile(r"^[a-zA-Z_-]+:.*?## ")


class AtlasError(RuntimeError):
    """The sidecar is malformed, or the build cannot proceed."""


@dataclass
class ParsedHelp:
    """What one ``--help`` run said: its flags, subcommands and closing line."""

    flags: list[list[str]] = field(default_factory=list)
    subcommands: list[dict[str, Any]] = field(default_factory=list)
    epilog: str = ""


# --------------------------------------------------------------------------
# Reading --help
# --------------------------------------------------------------------------


def parse_help(text: str) -> ParsedHelp:
    """Turn argparse's help output into flags, subcommands and an epilog.

    Skips the usage block and the description, then walks sections. A line
    with a double-space gap is a flag and its help; a line without one is
    either a positional, a section description (skipped) or a subcommand
    listing. ``-h, --help`` is dropped because every tool has it and it
    tells the reader nothing.
    """
    lines = text.splitlines()
    parsed = ParsedHelp()

    # Skip usage: from the `usage:` line to the first blank line.
    i = 0
    while i < len(lines) and not lines[i].startswith("usage:"):
        i += 1
    while i < len(lines) and lines[i].strip():
        i += 1

    section: str | None = None
    current: list[str] | None = None
    tail: list[str] = []

    for line in lines[i:]:
        if not line.strip():
            current = None
            continue

        header = SECTION_RE.match(line)
        if header:
            section = header.group(1).lower()
            current = None
            tail = []
            continue

        if section is None:
            continue  # still inside the description

        sub = SUB_ENTRY_RE.match(line)
        if sub and section.startswith("positional"):
            entry = {"name": sub.group("spec"), "help": (sub.group("help") or "").strip()}
            parsed.subcommands.append(entry)
            current = None
            continue

        entry_match = ENTRY_RE.match(line)
        if entry_match:
            spec = entry_match.group("spec").strip()
            help_text = (entry_match.group("help") or "").strip()
            if spec.startswith("-h,") or spec == "-h":
                current = None
                continue
            if spec.startswith("{") and spec.endswith("}"):
                current = None  # the `{a,b,c}` line itself; its children follow
                continue
            if not help_text and " " in spec and not spec.startswith("-"):
                current = None  # a section's own description line
                continue
            if not spec.startswith("-") and not section.startswith("positional"):
                current = None  # prose from an epilog, indented like an entry
                continue
            current = [spec, help_text]
            parsed.flags.append(current)
            continue

        cont = CONTINUATION_RE.match(line)
        if cont and current is not None:
            current[1] = f"{current[1]} {cont.group('text').strip()}".strip()
            continue

        if not line.startswith(" "):
            tail.append(line.strip())
            current = None

    # An epilog is a closing line. A tool that passes its module docstring as
    # one hands back pages of reStructuredText, which joined into a sentence is
    # noise: the page links to the script, and that is where the essay belongs.
    epilog = " ".join(tail).strip()
    parsed.epilog = "" if len(epilog) > EPILOG_MAX or "``" in epilog or "**" in epilog else epilog
    return parsed


# Wide enough that argparse never wraps a help text.
HELP_COLUMNS = 10_000


def run_help(command: list[str], timeout: int = HELP_TIMEOUT) -> str | None:
    """Run ``<command> --help`` and return its output, or None if it could not.

    ``None`` rather than raising: one module that cannot print usage on this
    machine should cost that one row its verified flags, not the whole build.
    """
    env = dict(os.environ)
    env["PYTHONPATH"] = str(REPO / "src") + (
        os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else ""
    )
    # A help text is not the same on every machine unless it is made so. The
    # width argparse wraps to follows the terminal, and a default under the
    # home directory is as long as the name of whoever built the page, which
    # moves every line break after it. So nothing is wrapped at all, and the
    # home directory is written "~" afterwards (see ``portable``). Without
    # both, the page differs on a second laptop and the drift gate blocks
    # every commit made there.
    env.update(COLUMNS=str(HELP_COLUMNS), LINES="24")
    try:
        result = subprocess.run(
            [*command, "--help"],
            cwd=REPO,
            env=env,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except (subprocess.TimeoutExpired, OSError):
        return None
    if result.returncode != 0 or "usage:" not in result.stdout:
        return None
    return portable(result.stdout)


def portable(text: str, home: str | None = None) -> str:
    """``text`` with paths under the home directory written ``~/…``, forward slashes."""
    home = home or str(Path.home())
    under_home = re.compile(re.escape(home) + r"[^\s\"']*")
    return under_home.sub(lambda m: "~" + m.group(0)[len(home) :].replace("\\", "/"), text)


def command_for(tool: dict[str, Any]) -> list[str]:
    """How to invoke a tool so that ``--help`` can be appended."""
    if tool.get("script"):
        return [sys.executable, str(REPO / tool["script"])]
    if tool.get("module"):
        return [sys.executable, "-m", tool["module"]]
    raise AtlasError(f"tool {tool['id']!r} has neither script: nor module:")


# --------------------------------------------------------------------------
# The sidecar
# --------------------------------------------------------------------------


def load_sidecar(path: Path = SIDECAR) -> dict[str, Any]:
    """Read and validate docs/atlas.yaml, naming the entry that is wrong."""
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    except (OSError, yaml.YAMLError) as exc:
        raise AtlasError(f"cannot read {path}: {exc}") from exc

    for key in ("radii", "workflows", "tools"):
        if key not in data:
            raise AtlasError(f"{path} is missing the top-level `{key}:` key")
    if set(data["radii"]) != set(RADII):
        raise AtlasError(f"radii must be exactly {', '.join(RADII)}")

    seen: set[str] = set()
    for tool in data["tools"]:
        tid = tool.get("id")
        if not tid:
            raise AtlasError("a tool entry has no id")
        if tid in seen:
            raise AtlasError(f"tool {tid!r} is listed twice")
        seen.add(tid)
        for key in ("group", "radius", "purpose", "call"):
            if not tool.get(key):
                raise AtlasError(f"tool {tid!r} is missing `{key}:`")
        if tool["radius"] not in RADII:
            raise AtlasError(f"tool {tid!r}: radius must be one of {', '.join(RADII)}")
        if tool.get("help", True) is False:
            if not tool.get("flags"):
                raise AtlasError(f"tool {tid!r} has help: false but no flags: to show instead")
        elif not (tool.get("script") or tool.get("module")):
            raise AtlasError(f"tool {tid!r} needs script: or module: (or help: false)")

    for number, flow in enumerate(data["workflows"], start=1):
        for key in ("title", "why", "radius", "steps"):
            if not flow.get(key):
                raise AtlasError(f"workflow {number} is missing `{key}:`")
        if flow["radius"] not in RADII:
            raise AtlasError(
                f"workflow {flow['title']!r}: radius must be one of {', '.join(RADII)}"
            )
        for step in flow["steps"]:
            if not step.get("text") or not step.get("command"):
                raise AtlasError(f"workflow {flow['title']!r}: every step needs text: and command:")

    return data


def count_make_targets(makefile: Path = REPO / "Makefile") -> int:
    """How many targets ``make help`` lists — the same regex it uses."""
    try:
        return sum(
            1
            for line in makefile.read_text(encoding="utf-8").splitlines()
            if MAKE_TARGET_RE.match(line)
        )
    except OSError:
        return 0


# --------------------------------------------------------------------------
# Building
# --------------------------------------------------------------------------


def describe(tool: dict[str, Any], runner=run_help) -> dict[str, Any]:
    """One tool's row for the page: sidecar fields plus what --help said.

    ``runner`` is a parameter so tests can assert that a ``help: false`` tool
    is never executed, which is the property that matters most here.
    """
    row: dict[str, Any] = {
        "id": tool["id"],
        "group": tool["group"],
        "radius": tool["radius"],
        "purpose": tool["purpose"],
        "call": tool["call"],
        "warn": tool.get("warn", ""),
        "flags": [list(f) for f in tool.get("flags", [])],
        "subcommands": [],
        "note": "",
        "verified": False,
    }
    if tool.get("help", True) is False:
        return row

    base = command_for(tool)
    text = runner(base)
    if text is None:
        return row

    parsed = parse_help(text)
    row["flags"] = parsed.flags
    row["note"] = parsed.epilog
    row["verified"] = True

    wanted = tool.get("subcommands") or [s["name"] for s in parsed.subcommands]
    listed = {s["name"]: s["help"] for s in parsed.subcommands}
    for name in wanted:
        sub_text = runner([*base, name])
        sub: dict[str, Any] = {"name": name, "help": listed.get(name, ""), "flags": []}
        if sub_text is not None:
            sub["flags"] = parse_help(sub_text).flags
        row["subcommands"].append(sub)
    return row


def assemble(
    sidecar: dict[str, Any], runner=run_help, make_targets: int | None = None
) -> dict[str, Any]:
    """Everything the page needs, as data: the sidecar plus what each --help said."""
    return {
        "radii": sidecar["radii"],
        "workflows": sidecar["workflows"],
        "tools": [describe(t, runner) for t in sidecar["tools"]],
        "make_targets": count_make_targets() if make_targets is None else make_targets,
    }


def render(data: dict[str, Any], template: str) -> str:
    """The page. Deterministic: same data, byte-identical output."""
    # Exactly once. The first draft of the template mentioned the token in its
    # own header comment, the replace hit the comment, and the page shipped
    # with `const ATLAS = __ATLAS_DATA__;` still in its script — every test
    # green, every row invisible. A count is cheaper than remembering that.
    occurrences = template.count(TOKEN)
    if occurrences != 1:
        raise AtlasError(f"template must contain {TOKEN} exactly once, found {occurrences}")
    payload = json.dumps(data, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    # `</script>` inside a JSON string would end the page's script block early.
    payload = payload.replace("</", "<\\/")
    banner = "<!-- GENERATED by scripts/build_capability_map.py — do not edit. Run `make ui`. -->\n"
    return banner + template.replace(TOKEN, payload, 1)


def build(
    sidecar: dict[str, Any], template: str, runner=run_help, make_targets: int | None = None
) -> str:
    """assemble + render, for callers that want the page in one step."""
    return render(assemble(sidecar, runner, make_targets), template)


def unlisted_scripts(sidecar: dict[str, Any], folder: Path = REPO / "scripts") -> list[str]:
    """Scripts in scripts/ that no tool entry names: a tool nobody can find in the atlas."""
    listed = {Path(tool.get("script") or tool["id"]).name for tool in sidecar["tools"]}
    present = {path.name for path in folder.glob("*.py") if not path.name.startswith("_")}
    return sorted(present - listed)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="build_capability_map",
        description="Build the atlas page, outside the repository, from docs/atlas.yaml and "
        "each tool's own --help.",
        epilog="Runs each tool with --help (never one marked help: false); writes one file.",
    )
    parser.add_argument(
        "--out",
        type=Path,
        default=OUTPUT,
        help="where to write; refused inside the repository (default ~/xsiam/output/atlas.html)",
    )
    parser.add_argument(
        "--check", action="store_true", help="build to memory, write nothing; exit 1 if it fails"
    )
    parser.add_argument(
        "--timeout", type=int, default=HELP_TIMEOUT, metavar="SECS", help="per --help run"
    )
    args = parser.parse_args(argv)
    out = args.out.expanduser().resolve()
    if not args.check and out.is_relative_to(REPO):
        print(
            f"✗ refusing to write the page inside the repository ({out}).\n"
            "  Generated files live outside it; a bare run writes ~/xsiam/output/atlas.html"
        )
        return 1

    try:
        sidecar = load_sidecar()
        missing = unlisted_scripts(sidecar)
        if missing:
            raise AtlasError(
                f"{SIDECAR.name} has no entry for {', '.join(missing)}: add one under `tools:`"
            )
        template = TEMPLATE.read_text(encoding="utf-8")
        data = assemble(sidecar, runner=lambda cmd: run_help(cmd, args.timeout))
        page = render(data, template)
    except AtlasError as exc:
        print(f"✗ {exc}")
        return 1

    # Say which rows fell back to the YAML, because a page that quietly shows
    # transcribed flags for a tool whose --help timed out is the drift this
    # builder exists to prevent — it should be visible at the terminal too.
    skipped = {t["id"] for t in sidecar["tools"] if t.get("help", True) is False}
    for row in data["tools"]:
        if not row["verified"] and row["id"] not in skipped:
            print(f"  ⚠ {row['id']}: --help could not be read; flags shown are from {SIDECAR.name}")
    verified = sum(1 for row in data["tools"] if row["verified"])
    total = len(data["tools"])
    print(f"  {verified} of {total} tools described from their own --help,")
    print(f"  {len(skipped)} never run by design (help: false)")

    if args.check:
        print(f"✓ the atlas builds ({len(page):,} bytes); nothing written")
        return 0

    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(page, encoding="utf-8")
    print(f"✓ wrote {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
