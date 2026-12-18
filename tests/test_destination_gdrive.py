"""Google Drive (shared drive folder, service account), mocked with respx."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import httpx
import pytest
import respx

from empowsec_evidence.destinations import DestinationError, DriveDestination, upload_run
from empowsec_evidence.destinations.gdrive import FOLDER_MIME, parse_gdrive_uri
from empowsec_evidence.files import RunWriter
from empowsec_evidence.manifest import MANIFEST_SCHEMA, write_manifest

DRIVE = "https://www.googleapis.com/drive/v3/files"
UPLOAD = "https://www.googleapis.com/upload/drive/v3/files"


class FakeDrive:
    def __init__(self, router: respx.MockRouter) -> None:
        self.items: dict[str, dict[str, Any]] = {}
        self.content: dict[str, bytes] = {}
        self.pending: dict[str, dict[str, Any]] = {}
        self.report_sha256 = True
        self.search = router.get(DRIVE).mock(side_effect=self._search)
        self.create_folder = router.post(DRIVE).mock(side_effect=self._create_folder)
        self.start = router.post(UPLOAD).mock(side_effect=self._start)
        self.put = router.put(url__regex=r"^https://upload\.example\.test/session/(?P<session>\d+)$").mock(
            side_effect=self._put
        )

    def _new_id(self) -> str:
        return f"id{len(self.items) + len(self.pending) + 1}"

    def _search(self, request: httpx.Request) -> httpx.Response:
        params = request.url.params
        assert params["supportsAllDrives"] == "true"
        assert params["includeItemsFromAllDrives"] == "true"
        query = params["q"]
        parent = query.split("'")[1]
        name = query.split("name = '")[1].split("' and trashed")[0].replace("\\'", "'")
        folder = f"mimeType = '{FOLDER_MIME}'" in query
        found = [
            item
            for item in self.items.values()
            if parent in item["parents"] and item["name"] == name and (item["mimeType"] == FOLDER_MIME) == folder
        ]
        files = []
        for item in found:
            entry = {"id": item["id"], "name": item["name"], "appProperties": item.get("appProperties", {})}
            if self.report_sha256 and item["id"] in self.content:
                entry["sha256Checksum"] = hashlib.sha256(self.content[item["id"]]).hexdigest()
            files.append(entry)
        return httpx.Response(200, json={"files": files})

    def _create_folder(self, request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        assert body["mimeType"] == FOLDER_MIME
        item = {"id": self._new_id(), **body}
        self.items[item["id"]] = item
        return httpx.Response(200, json={"id": item["id"]})

    def _start(self, request: httpx.Request) -> httpx.Response:
        assert request.url.params["uploadType"] == "resumable"
        body = json.loads(request.content)
        session = str(len(self.pending) + 1)
        self.pending[session] = {"mimeType": "application/octet-stream", **body}
        return httpx.Response(200, headers={"Location": f"https://upload.example.test/session/{session}"})

    def _put(self, request: httpx.Request, session: str) -> httpx.Response:
        item = {"id": self._new_id(), **self.pending.pop(session)}
        self.items[item["id"]] = item
        self.content[item["id"]] = request.content
        return httpx.Response(200, json={"id": item["id"]})

    def path_of(self, item_id: str) -> str:
        item = self.items[item_id]
        parent = item["parents"][0]
        return item["name"] if parent == "ROOTFOLDER" else f"{self.path_of(parent)}/{item['name']}"


@pytest.fixture
def drive() -> Iterator[FakeDrive]:
    with respx.mock(assert_all_mocked=True, assert_all_called=False) as router:
        yield FakeDrive(router)


@pytest.fixture
def run_dir(tmp_path: Path) -> Path:
    writer = RunWriter(tmp_path / "evidence" / "2026-11" / "20261218T100000Z")
    writer.write_json("reports/training.json", {"summary": {}}, source="t", description="t")
    writer.write_json("reports/phishing.json", {"summary": {}}, source="t", description="t")
    write_manifest(writer.root, {"schema": MANIFEST_SCHEMA}, writer.files)
    return writer.root


def _destination() -> DriveDestination:
    return DriveDestination(
        "ROOTFOLDER", "EmpowSec/Evidence", lambda: "drive-token", http=httpx.Client(), sleep=lambda _: None
    )


def _uploaded(drive: FakeDrive) -> list[str]:
    return sorted(drive.path_of(item_id) for item_id in drive.content)


def test_upload_creates_folders_and_rerun_skips(drive: FakeDrive, run_dir: Path) -> None:
    first = upload_run(run_dir, _destination())
    assert first.ok
    prefix = "EmpowSec/Evidence/2026-11/20261218T100000Z"
    assert _uploaded(drive) == [
        f"{prefix}/SHA256SUMS",
        f"{prefix}/manifest.json",
        f"{prefix}/reports/phishing.json",
        f"{prefix}/reports/training.json",
    ]
    folders = sorted(item["name"] for item in drive.items.values() if item["mimeType"] == FOLDER_MIME)
    assert folders == ["2026-11", "20261218T100000Z", "EmpowSec", "Evidence", "reports"]
    stored = next(item for item in drive.items.values() if item["name"] == "training.json")
    assert (
        stored["appProperties"]["empowsecSha256"]
        == hashlib.sha256((run_dir / "reports/training.json").read_bytes()).hexdigest()
    )

    second = upload_run(run_dir, _destination())
    assert second.uploaded == []
    assert len(second.skipped) == 4
    assert drive.create_folder.call_count == 5
    assert drive.put.call_count == 4


def test_app_property_hash_when_drive_reports_no_checksum(drive: FakeDrive, run_dir: Path) -> None:
    upload_run(run_dir, _destination())
    drive.report_sha256 = False
    assert len(upload_run(run_dir, _destination()).skipped) == 4


def test_existing_different_file_is_a_conflict(drive: FakeDrive, run_dir: Path) -> None:
    upload_run(run_dir, _destination())
    training = next(item_id for item_id, item in drive.items.items() if item["name"] == "training.json")
    drive.content[training] = b"changed"
    drive.items[training]["appProperties"] = {}
    report = upload_run(run_dir, _destination())
    assert report.conflicts == ["2026-11/20261218T100000Z/reports/training.json"]
    assert drive.content[training] == b"changed"


def test_names_with_quotes_are_escaped(drive: FakeDrive, tmp_path: Path) -> None:
    writer = RunWriter(tmp_path / "e" / "2026-11" / "r1")
    writer.write_text("it's.txt", "x", source="t", description="t")
    write_manifest(writer.root, {"schema": MANIFEST_SCHEMA}, writer.files)
    upload_run(writer.root, _destination())
    assert "name = 'it\\'s.txt'" in [call.request.url.params["q"] for call in drive.search.calls][-3]
    assert upload_run(writer.root, _destination()).uploaded == []


def test_missing_upload_location(drive: FakeDrive, run_dir: Path) -> None:
    drive.start.side_effect = lambda request: httpx.Response(200)
    with pytest.raises(DestinationError, match="no upload URL"):
        upload_run(run_dir, _destination())


def test_parse_uri() -> None:
    assert parse_gdrive_uri("gdrive://1AbCdEf/Evidence/EmpowSec/") == ("1AbCdEf", "Evidence/EmpowSec")
    assert parse_gdrive_uri("gdrive://1AbCdEf") == ("1AbCdEf", "")
    with pytest.raises(DestinationError):
        parse_gdrive_uri("gdrive:///Evidence")
