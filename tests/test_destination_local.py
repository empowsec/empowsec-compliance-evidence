"""Uploading to a folder or network share: idempotent, never overwrites, never deletes."""

from __future__ import annotations

from pathlib import Path

import pytest

from conftest import FakeApi, MakeCollector
from empowsec_evidence.destinations import DestinationError, LocalDestination, open_destination, upload_run
from empowsec_evidence.manifest import verify_run


@pytest.fixture
def run_dir(api: FakeApi, make_collector: MakeCollector) -> Path:
    return make_collector().run().run_dir


def test_upload_then_upload_again_skips_everything(run_dir: Path, tmp_path: Path) -> None:
    share = tmp_path / "share"
    first = upload_run(run_dir, LocalDestination(share))
    copied = share / "2026-11" / run_dir.name
    assert first.ok
    assert first.uploaded[-2:] == [f"2026-11/{run_dir.name}/manifest.json", f"2026-11/{run_dir.name}/SHA256SUMS"]
    assert not first.skipped
    assert verify_run(copied).ok

    second = upload_run(run_dir, LocalDestination(share))
    assert second.uploaded == []
    assert len(second.skipped) == len(first.uploaded)
    assert not list(share.rglob("*.partial"))


def test_a_different_existing_file_is_left_alone(run_dir: Path, tmp_path: Path) -> None:
    share = tmp_path / "share"
    target = share / "2026-11" / run_dir.name / "reports" / "training.json"
    target.parent.mkdir(parents=True)
    target.write_text("someone else's file")
    unrelated = share / "2026-11" / "older-run" / "keep.txt"
    unrelated.parent.mkdir(parents=True)
    unrelated.write_text("keep me")

    report = upload_run(run_dir, LocalDestination(share))

    assert report.conflicts == [f"2026-11/{run_dir.name}/reports/training.json"]
    assert not report.ok
    assert target.read_text() == "someone else's file"
    assert unrelated.read_text() == "keep me"


def test_a_changed_run_is_not_uploaded(run_dir: Path, tmp_path: Path) -> None:
    (run_dir / "reports" / "training.json").write_text("{}")
    with pytest.raises(DestinationError, match="does not match its manifest"):
        upload_run(run_dir, LocalDestination(tmp_path / "share"))
    assert not (tmp_path / "share").exists()


def test_open_destination_paths(tmp_path: Path) -> None:
    plain = open_destination(str(tmp_path / "a"))
    assert isinstance(plain, LocalDestination)
    assert plain.root == tmp_path / "a"
    assert isinstance(open_destination("file:///srv/evidence"), LocalDestination)
    windows = open_destination("file:///C:/Evidence")
    assert isinstance(windows, LocalDestination)
    assert str(windows.root).replace("\\", "/") == "C:/Evidence"
    with pytest.raises(DestinationError, match="Unknown destination"):
        open_destination("ftp://example.com/evidence")
    plain.close()
