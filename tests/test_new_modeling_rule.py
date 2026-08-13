"""Offline tests for the modeling-rule scaffolder.

The generator's whole value is that the three files it writes agree with each
other — the .xif maps fields, the schema declares them, the .yml names the rule.
These assert that agreement, because a skeleton whose parts disagree is worse
than no skeleton: demisto-sdk rejects it with a message about a file rather than
about the mismatch, and you go looking in the wrong place.

The shape itself was verified against `demisto-sdk validate` on the generated
placeholder pack, which passes; these keep it that way without needing the SDK.
"""

from __future__ import annotations

import json
from pathlib import Path

import new_modeling_rule as nmr
import pytest
import yaml


def generate(root: Path, argv: list[str] | None = None) -> Path:
    assert nmr.main(["--root", str(root), *(argv or [])]) == 0
    return root / "Packs" / "Placeholder"


def test_writes_every_file_the_sdk_requires(tmp_path: Path) -> None:
    """PA128: a pack without these three is rejected, naming the pack."""
    pack = generate(tmp_path)
    rule = pack / "ModelingRules" / "PlaceholderRaw"
    for path in (
        pack / "pack_metadata.json",
        pack / "README.md",
        pack / ".pack-ignore",
        pack / ".secrets-ignore",
        rule / "PlaceholderRaw.xif",
        rule / "PlaceholderRaw.yml",
        rule / "PlaceholderRaw_schema.json",
    ):
        assert path.is_file(), f"missing {path}"


def test_the_xif_and_schema_agree(tmp_path: Path) -> None:
    """Every raw field the mapping reads must be declared in the schema."""
    pack = generate(tmp_path)
    rule = pack / "ModelingRules" / "PlaceholderRaw"
    xif = rule / "PlaceholderRaw.xif"
    schema = json.loads((rule / "PlaceholderRaw_schema.json").read_text())

    declared = set(schema["placeholder_raw"])
    body = xif.read_text()
    for field in declared:
        assert field in body, f"{field} declared in the schema but unused by the mapping"


def test_the_schema_is_keyed_by_the_dataset(tmp_path: Path) -> None:
    """The schema keys the dataset, not the rule — they are different names."""
    generate(tmp_path, ["--name", "MyRule", "--dataset", "vendor_product_raw"])
    schema = json.loads(
        (tmp_path / "Packs/Placeholder/ModelingRules/MyRule/MyRule_schema.json").read_text()
    )
    assert list(schema) == ["vendor_product_raw"]


def test_the_xif_binds_the_named_dataset(tmp_path: Path) -> None:
    generate(tmp_path, ["--dataset", "vendor_product_raw"])
    xif = (
        tmp_path / "Packs/Placeholder/ModelingRules/PlaceholderRaw/PlaceholderRaw.xif"
    ).read_text()
    assert xif.startswith("[MODEL: dataset = vendor_product_raw]")


def test_the_yml_is_parseable_and_xsiam_only(tmp_path: Path) -> None:
    """A pack without marketplacev2 is offered to XSOAR, where this means nothing."""
    pack = generate(tmp_path)
    meta = yaml.safe_load((pack / "ModelingRules/PlaceholderRaw/PlaceholderRaw.yml").read_text())
    assert meta["id"] == "PlaceholderRaw_ModelingRule"
    assert meta["marketplaces"] == ["marketplacev2"]
    assert json.loads((pack / "pack_metadata.json").read_text())["marketplaces"] == [
        "marketplacev2"
    ]


def test_an_edited_file_is_not_clobbered(tmp_path: Path) -> None:
    """Re-running must be safe, or people stop re-running it."""
    pack = generate(tmp_path)
    xif = pack / "ModelingRules/PlaceholderRaw/PlaceholderRaw.xif"
    xif.write_text("// my real mapping\n")
    generate(tmp_path)
    assert xif.read_text() == "// my real mapping\n"


def test_force_overwrites(tmp_path: Path) -> None:
    pack = generate(tmp_path)
    xif = pack / "ModelingRules/PlaceholderRaw/PlaceholderRaw.xif"
    xif.write_text("// my real mapping\n")
    generate(tmp_path, ["--force"])
    assert "MODEL: dataset" in xif.read_text()


@pytest.mark.parametrize("dataset", ["Vendor_Raw", "9lives", "with-dash", "with space"])
def test_invalid_dataset_names_are_refused(tmp_path: Path, dataset: str) -> None:
    """Caught here rather than surfacing later as an SDK message about a file."""
    with pytest.raises(SystemExit) as caught:
        nmr.main(["--root", str(tmp_path), "--dataset", dataset])
    assert "not a valid dataset name" in str(caught.value)


@pytest.mark.parametrize("name", ["my rule", "1Rule", "rule-name"])
def test_invalid_content_names_are_refused(tmp_path: Path, name: str) -> None:
    with pytest.raises(SystemExit) as caught:
        nmr.main(["--root", str(tmp_path), "--name", name])
    assert "not a valid content name" in str(caught.value)


def test_nothing_is_written_when_a_name_is_refused(tmp_path: Path) -> None:
    with pytest.raises(SystemExit):
        nmr.main(["--root", str(tmp_path), "--dataset", "Not Valid"])
    assert not list(tmp_path.iterdir())


@pytest.mark.parametrize(
    ("name", "expected"),
    [
        ("PlaceholderRaw", "Placeholder Raw"),
        ("MyVendor", "My Vendor"),
        # Every internal capital is a word boundary, so a name that is itself
        # camel-cased splits: "CyberArkVault" -> "Cyber Ark Vault". No generic
        # rule knows otherwise, and this is a display name — edit the .yml if
        # it matters.
        ("CyberArkVault", "Cyber Ark Vault"),
    ],
)
def test_titlecase(name: str, expected: str) -> None:
    assert nmr.titlecase(name) == expected
