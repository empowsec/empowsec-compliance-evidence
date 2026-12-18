"""manifest.json, SHA256SUMS and verification."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from conftest import FakeApi, MakeCollector
from empowsec_evidence.files import RunWriter, safe_name
from empowsec_evidence.manifest import MANIFEST_SCHEMA, run_files, verify_run, write_manifest


def _run(tmp_path: Path) -> Path:
    writer = RunWriter(tmp_path / "run")
    writer.write_json("reports/a.json", {"a": 1}, source="test", description="A")
    writer.write_csv("reports/a.csv", [{"x": 1, "y": None}, {"x": 2, "z": True}], source="test", description="A")
    write_manifest(writer.root, {"schema": MANIFEST_SCHEMA}, writer.files)
    return writer.root


def test_a_fresh_run_verifies(tmp_path: Path) -> None:
    root = _run(tmp_path)
    result = verify_run(root)
    assert result.ok
    assert result.checked == 3
    assert result.unlisted == []
    assert [item.path for item in run_files(root)] == ["reports/a.csv", "reports/a.json", "manifest.json", "SHA256SUMS"]


def test_csv_columns_and_bom(tmp_path: Path) -> None:
    root = _run(tmp_path)
    content = (root / "reports/a.csv").read_bytes()
    assert content.startswith(b"\xef\xbb\xbf")
    assert content.decode("utf-8-sig").splitlines() == ["x,y,z", "1,,", "2,,true"]


def test_a_changed_file_is_reported(tmp_path: Path) -> None:
    root = _run(tmp_path)
    (root / "reports/a.json").write_text('{"a": 2}\n')
    result = verify_run(root)
    assert result.problems == ["changed: reports/a.json (SHA-256 differs from manifest.json)"]


def test_a_missing_file_is_reported(tmp_path: Path) -> None:
    root = _run(tmp_path)
    (root / "reports/a.csv").unlink()
    assert verify_run(root).problems == ["missing: reports/a.csv"]


def test_a_changed_manifest_is_reported(tmp_path: Path) -> None:
    root = _run(tmp_path)
    manifest = json.loads((root / "manifest.json").read_text())
    manifest["files"] = manifest["files"][:1]
    (root / "manifest.json").write_text(json.dumps(manifest))
    problems = verify_run(root).problems
    assert "changed: manifest.json (SHA-256 differs from SHA256SUMS)" in problems
    assert "SHA256SUMS lists reports/a.json, which manifest.json does not" in problems


def test_missing_sums_and_extra_files(tmp_path: Path) -> None:
    root = _run(tmp_path)
    (root / "SHA256SUMS").unlink()
    (root / "notes.txt").write_text("added later")
    result = verify_run(root)
    assert result.problems == ["missing: SHA256SUMS"]
    assert result.unlisted == ["notes.txt"]


def test_not_a_run_folder(tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError):
        verify_run(tmp_path)
    (tmp_path / "manifest.json").write_text('{"schema": "other"}')
    with pytest.raises(ValueError, match="not a manifest of this tool"):
        verify_run(tmp_path)


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("A.8.16", "A.8.16"),
        ("CC6.1", "CC6.1"),
        ("PR.AT", "PR.AT"),
        ("a/b\\c:d*e", "a-b-c-d-e"),
        ("..", "item"),
        ("CON", "_CON"),
        ("nul.txt", "_nul.txt"),
        ("x" * 150, "x" * 100),
    ],
)
def test_safe_names(text: str, expected: str) -> None:
    assert safe_name(text) == expected


def test_collected_run_lists_every_file(api: FakeApi, make_collector: MakeCollector) -> None:
    root = make_collector().run().run_dir
    files = run_files(root)
    assert files[-2].path == "manifest.json"
    assert files[-1].path == "SHA256SUMS"
    assert len({item.path for item in files}) == len(files)
