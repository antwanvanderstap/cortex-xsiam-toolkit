"""Scaffold a modeling rule — the content that maps a raw dataset into XDM.

    python scripts/new_modeling_rule.py                       # a placeholder pack
    python scripts/new_modeling_rule.py --pack KeyBank \\
        --name CyberArkVault --dataset cyberark_vault_raw

Why a generator
---------------
A modeling rule is not one file. It is a directory of three that have to agree
with each other: the ``.xif`` holding the mapping, a ``_schema.json`` declaring
the raw fields it reads, and a ``.yml`` of metadata whose ``id`` the platform
keys on. Get one of the three wrong — a field mapped but not declared, a name
that does not match its directory — and ``demisto-sdk validate`` rejects the
pack with a message about the file rather than about the mismatch.

Typing them by hand is where that goes wrong, so this writes the skeleton with
the three already consistent, and leaves the mapping itself as TODOs. It does
not know your fields; it knows the shape.

There is no API for this
------------------------
Unlike lookup rows, modeling rules cannot be pushed over ``public_api``: the
routes for modeling rules, parsing rules, content and packs all answer with the
gateway's waitress 500, i.e. they do not exist. ``public_api`` is a data plane.
Content reaches a tenant through the console or through ``demisto-sdk upload``,
which is why this writes files rather than calling anything.

Where it writes
---------------
``Packs/<Pack>/`` at the repository root — the layout demisto-sdk expects, since
it resolves the content root from git and reads ``<root>/Packs`` on import.
Putting packs anywhere else means a shim, and the shim is the thing that breaks
on the next SDK release.

What to do next
---------------
1. Fill in the ``alter`` block and the schema with your real fields.
2. ``make validate`` — demisto-sdk checks the files agree.
3. ``demisto-sdk upload -i Packs/<Pack>`` to put it on the tenant.
4. ``python scripts/run_xql.py --datamodel <dataset>`` to confirm the mapping
   took, and which fields actually carry values.

Modeling applies at ingest, so a new rule governs data arriving after it, not
what is already stored.
"""

from __future__ import annotations

import argparse
import json
import re
from pathlib import Path

# Dataset names are lower snake case; rule and pack names are CamelCase
# directories. Checked here because the failure otherwise surfaces much later,
# out of demisto-sdk, as a message about a file rather than about a name.
DATASET_NAME = re.compile(r"^[a-z][a-z0-9_]*$")
CONTENT_NAME = re.compile(r"^[A-Za-z][A-Za-z0-9_]*$")

# XSIAM-only content. A pack without this is offered to XSOAR too, where a
# modeling rule means nothing.
MARKETPLACE = "marketplacev2"
FROM_VERSION = "6.10.0"

XIF_TEMPLATE = """\
[MODEL: dataset = {dataset}]
// Map {dataset} into the Cortex Data Model.
//
// Every field assigned here must also appear in {name}_schema.json, and every
// XDM field must exist in the data model — `datamodel dataset = {dataset}`
// in the XQL editor lists what is available once this is uploaded.
//
// Constants live under XDM_CONST (XDM_CONST.OUTCOME_SUCCESS and so on) rather
// than being written as bare strings.
alter
    // TODO: replace these with the dataset's real fields.
    xdm.source.ipv4          = src_ip,
    xdm.target.host.hostname = lowercase(dst_host),
    xdm.event.type           = event_type,
    xdm.event.outcome        = if(status = "success", XDM_CONST.OUTCOME_SUCCESS,
                                                      XDM_CONST.OUTCOME_FAILED);
"""

YML_TEMPLATE = """\
id: {name}_ModelingRule
name: {title} Modeling Rule
fromversion: {fromversion}
tags: []
rules: ''
schema: ''
marketplaces:
- {marketplace}
"""


def schema_skeleton(dataset: str) -> dict:
    """The raw fields the .xif reads, with their types.

    Keys must match the fields used in the mapping; the two files are the same
    statement made twice, and validate compares them.
    """
    return {
        dataset: {
            "src_ip": {"type": "string", "is_array": False},
            "dst_host": {"type": "string", "is_array": False},
            "event_type": {"type": "string", "is_array": False},
            "status": {"type": "string", "is_array": False},
        }
    }


# demisto-sdk rejects a pack without these three (PA128), and the message names
# the pack rather than the missing file. Both ignore files are legitimately
# empty to begin with: they exist to hold exceptions you have not needed yet.
PACK_README = """\
# {pack}

Cortex XSIAM content for {pack}.

## Modeling rules

| Rule | Dataset | Maps |
|---|---|---|
| `{name}` | `{dataset}` | TODO |

Modeling applies at ingest: a change here governs data arriving afterwards, not
what is already stored.
"""

PACK_IGNORE = """\
# Validations to skip, per file. Empty is the right starting point — add an
# entry only when a validation is wrong about this pack, with a comment saying
# why, e.g.
#
# [file:MyRule.yml]
# ignore=BA101
"""

SECRETS_IGNORE = """\
# False positives from the secrets scanner, one per line. Empty until something
# in this pack legitimately looks like a credential and is not one.
"""


def pack_metadata(pack: str) -> dict:
    return {
        "name": pack,
        "description": f"{pack} content for Cortex XSIAM.",
        "support": "internal",
        "currentVersion": "1.0.0",
        "author": pack,
        "url": "",
        "email": "",
        "created": "2020-01-01T00:00:00Z",
        "categories": [],
        "tags": [],
        "useCases": [],
        "keywords": [],
        "marketplaces": [MARKETPLACE],
    }


def titlecase(name: str) -> str:
    """ "PlaceholderRaw" -> "Placeholder Raw", for the human-facing name.

    Every internal capital is a word boundary, so "CyberArkVault" becomes
    "Cyber Ark Vault". Nothing generic knows better; it is a display name, so
    edit the .yml when it reads wrong.
    """
    return re.sub(r"(?<=[a-z0-9])(?=[A-Z])", " ", name).replace("_", " ")


def display(path: Path) -> str:
    """A path relative to where you are standing, when that is shorter.

    The default root is the repository, so the absolute form is both long and
    the same for every line.
    """
    try:
        return str(path.resolve().relative_to(Path.cwd()))
    except ValueError:
        return str(path)


def write(path: Path, content: str, *, force: bool) -> str:
    """Write one file, refusing to clobber an edited one.

    A generator that overwrites is a generator you cannot re-run, which is when
    people stop using it and start copying directories by hand.
    """
    if path.exists() and not force:
        return f"  – {display(path)} exists, left alone (--force to overwrite)"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content)
    return f"  ✓ {display(path)}"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="new_modeling_rule",
        description="Scaffold the three files of an XSIAM modeling rule.",
        epilog="Writes files only; nothing is sent to the tenant.",
    )
    parser.add_argument("--pack", default="Placeholder", help="content pack (default: Placeholder)")
    parser.add_argument("--name", default="PlaceholderRaw", help="modeling rule name, CamelCase")
    parser.add_argument("--dataset", default="placeholder_raw", help="dataset it maps, snake_case")
    parser.add_argument(
        "--root",
        default=str(Path(__file__).resolve().parent.parent),
        help="content root holding Packs/ (default: the repository root)",
    )
    parser.add_argument("--force", action="store_true", help="overwrite files that exist")
    args = parser.parse_args(argv)

    if not DATASET_NAME.match(args.dataset):
        raise SystemExit(
            f"✗ dataset {args.dataset!r} is not a valid dataset name.\n"
            "  Lower case, starting with a letter, underscores allowed: my_vendor_raw"
        )
    for label, value in (("pack", args.pack), ("name", args.name)):
        if not CONTENT_NAME.match(value):
            raise SystemExit(
                f"✗ {label} {value!r} is not a valid content name.\n"
                "  Letters and digits, starting with a letter, CamelCase by convention."
            )

    pack_dir = Path(args.root) / "Packs" / args.pack
    rule_dir = pack_dir / "ModelingRules" / args.name

    print(f"→ {display(rule_dir)}")
    results = [
        write(
            pack_dir / "pack_metadata.json",
            json.dumps(pack_metadata(args.pack), indent=4) + "\n",
            force=args.force,
        ),
        write(
            rule_dir / f"{args.name}.xif",
            XIF_TEMPLATE.format(dataset=args.dataset, name=args.name),
            force=args.force,
        ),
        write(
            rule_dir / f"{args.name}.yml",
            YML_TEMPLATE.format(
                name=args.name,
                title=titlecase(args.name),
                fromversion=FROM_VERSION,
                marketplace=MARKETPLACE,
            ),
            force=args.force,
        ),
        write(
            rule_dir / f"{args.name}_schema.json",
            json.dumps(schema_skeleton(args.dataset), indent=4) + "\n",
            force=args.force,
        ),
        write(
            pack_dir / "README.md",
            PACK_README.format(pack=args.pack, name=args.name, dataset=args.dataset),
            force=args.force,
        ),
        write(pack_dir / ".pack-ignore", PACK_IGNORE, force=args.force),
        write(pack_dir / ".secrets-ignore", SECRETS_IGNORE, force=args.force),
    ]
    for line in results:
        print(line)

    print(
        "\nNext:\n"
        f"  1. Edit {args.name}.xif and {args.name}_schema.json — they must agree.\n"
        "  2. make validate\n"
        f"  3. demisto-sdk upload -i {display(pack_dir)}\n"
        f"  4. python scripts/run_xql.py --datamodel {args.dataset}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
