"""The empowsec-evidence command: exit codes, messages, upload and verify."""

from __future__ import annotations

import argparse
from pathlib import Path

import httpx
import pytest

from conftest import BASE_URL, CAPABILITY_403, COMPANY_KEY, FakeApi, forbidden
from empowsec_evidence.cli import build_parser, main


@pytest.fixture
def key(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("EMPOWSEC_API_KEY", COMPANY_KEY)


def _collect(tmp_path: Path, *extra: str) -> list[str]:
    return ["collect", "--period", "2026-11", "--base-url", BASE_URL, "--output", str(tmp_path / "out"), *extra]


@pytest.mark.usefixtures("key")
def test_collect_and_copy_to_a_share(api: FakeApi, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    share = tmp_path / "share"
    assert main(_collect(tmp_path, "--dest", str(share))) == 0
    out, err = capsys.readouterr()
    run_dir = Path(out.strip())
    assert run_dir.parent == tmp_path / "out" / "2026-11"
    assert (share / "2026-11" / run_dir.name / "SHA256SUMS").is_file()
    assert "Evidence written to" in err
    assert "0 conflict(s)" in err
    assert COMPANY_KEY not in out + err


@pytest.mark.usefixtures("key")
def test_upload_twice_and_verify(api: FakeApi, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(_collect(tmp_path)) == 0
    run_dir = Path(capsys.readouterr().out.strip())
    share = tmp_path / "share"

    assert main(["upload", str(run_dir), "--dest", str(share)]) == 0
    assert ", 0 already there" in capsys.readouterr().err
    assert main(["upload", str(run_dir), "--dest", str(share)]) == 0
    assert "0 uploaded" in capsys.readouterr().err

    copied = share / "2026-11" / run_dir.name
    assert main(["verify", str(copied)]) == 0
    assert "OK:" in capsys.readouterr().err

    (copied / "reports" / "training.json").write_text("{}")
    assert main(["verify", str(copied)]) == 1
    assert "changed: reports/training.json" in capsys.readouterr().err


@pytest.mark.usefixtures("key")
def test_upload_conflict_exit_code(api: FakeApi, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    main(_collect(tmp_path))
    run_dir = Path(capsys.readouterr().out.strip())
    target = tmp_path / "share" / "2026-11" / run_dir.name / "summary.md"
    target.parent.mkdir(parents=True)
    target.write_text("different")
    assert main(["upload", str(run_dir), "--dest", str(tmp_path / "share")]) == 3
    assert "1 conflict(s)" in capsys.readouterr().err


def test_missing_credentials(api: FakeApi, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(_collect(tmp_path)) == 1
    err = capsys.readouterr().err
    assert "EMPOWSEC_API_KEY" in err
    assert "Company Admin" in err


@pytest.mark.usefixtures("key")
def test_invalid_base_url(tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("EMPOWSEC_API_KEY", COMPANY_KEY)
    argv = ["collect", "--period", "2026-11", "--base-url", "http://api.example.com", "--output", str(tmp_path)]
    assert main(argv) == 1
    assert "must use https://" in capsys.readouterr().err


@pytest.mark.usefixtures("key")
def test_rejected_key(api: FakeApi, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    api.training.mock(return_value=httpx.Response(401, json={"error": {"code": "UNAUTHORIZED", "message": "Invalid"}}))
    assert main(_collect(tmp_path)) == 1
    assert "rejected the credential (401 UNAUTHORIZED)" in capsys.readouterr().err


@pytest.mark.usefixtures("key")
def test_partial_collection_exit_code(api: FakeApi, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    api.voice.mock(return_value=forbidden("Missing required scope: phishing:read"))
    assert main(_collect(tmp_path)) == 3
    assert "1 section(s) failed: report:phishing-voice" in capsys.readouterr().err


@pytest.mark.usefixtures("key")
def test_governance_required(api: FakeApi, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    api.packs.mock(return_value=forbidden(CAPABILITY_403))
    assert main(_collect(tmp_path, "--governance", "require")) == 1
    assert "Email Security (mail_security)" in capsys.readouterr().err


@pytest.mark.usefixtures("key")
def test_governance_unavailable_is_not_an_error(
    api: FakeApi, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    api.packs.mock(return_value=forbidden(CAPABILITY_403))
    assert main(_collect(tmp_path, "--quiet")) == 0
    err = capsys.readouterr().err
    assert "Email Security (mail_security)" in err
    assert "Evidence written" not in err


@pytest.mark.usefixtures("key")
def test_unknown_destination(api: FakeApi, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(_collect(tmp_path, "--dest", "ftp://example.com/x", "--no-export")) == 1
    assert "Unknown destination" in capsys.readouterr().err


@pytest.mark.parametrize(
    ("argv", "message"),
    [
        (["collect", "--period", "2026-13"], "month must be 01 to 12"),
        (["collect", "--period", "2026-11", "--reports", "training,payroll"], "unknown report(s) payroll"),
        (["collect"], "--period"),
        (["frobnicate"], "invalid choice"),
    ],
)
def test_usage_errors(argv: list[str], message: str, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(argv) == 2
    assert message in capsys.readouterr().err


def test_upload_needs_a_folder(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["upload", str(tmp_path / "missing"), "--dest", str(tmp_path)]) == 2
    assert "is not a folder" in capsys.readouterr().err


def test_upload_of_a_folder_that_is_not_a_run(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["verify", str(tmp_path)]) == 1
    assert "not an evidence run folder" in capsys.readouterr().err


def test_version(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["--version"]) == 0
    assert "empowsec-evidence 0.1.0 (empowsec 0.1." in capsys.readouterr().out


def test_every_option_is_documented() -> None:
    readme = (Path(__file__).resolve().parent.parent / "README.md").read_text(encoding="utf-8")
    parser = build_parser()
    subparsers = next(action for action in parser._actions if isinstance(action, argparse._SubParsersAction))
    for name, command in subparsers.choices.items():
        assert f"empowsec-evidence {name}" in readme, name
        for action in command._actions:
            for option in action.option_strings:
                if option.startswith("--") and option != "--help":
                    assert option in readme, option
