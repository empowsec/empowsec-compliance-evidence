"""S3 and S3-compatible storage, with a stub of the two boto3 client methods used."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from empowsec_evidence.destinations import DestinationError, S3Destination, upload_run
from empowsec_evidence.destinations.s3 import parse_s3_uri
from empowsec_evidence.files import RunWriter
from empowsec_evidence.manifest import MANIFEST_SCHEMA, write_manifest


class ClientError(Exception):
    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.response = {"Error": {"Code": code}}


class StubS3:
    def __init__(self) -> None:
        self.objects: dict[str, dict[str, Any]] = {}
        self.puts = 0
        self.fail_head: str | None = None

    def head_object(self, *, Bucket: str, Key: str) -> dict[str, Any]:  # noqa: N803 - boto3 names
        if self.fail_head:
            raise ClientError(self.fail_head)
        stored = self.objects.get(f"{Bucket}/{Key}")
        if stored is None:
            raise ClientError("404")
        return {"ContentLength": len(stored["Body"]), "Metadata": stored["Metadata"]}

    def put_object(self, **kwargs: Any) -> dict[str, Any]:
        self.puts += 1
        self.objects[f"{kwargs['Bucket']}/{kwargs['Key']}"] = kwargs
        return {}


@pytest.fixture
def run_dir(tmp_path: Path) -> Path:
    writer = RunWriter(tmp_path / "evidence" / "2026-Q4" / "20270101T060000Z")
    writer.write_json("reports/training.json", {"summary": {}}, source="t", description="t")
    writer.write_text("summary.md", "# Summary\n", source="t", description="t")
    write_manifest(writer.root, {"schema": MANIFEST_SCHEMA}, writer.files)
    return writer.root


def test_upload_and_rerun(run_dir: Path) -> None:
    s3 = StubS3()
    first = upload_run(run_dir, S3Destination("audit-bucket", "empowsec/", s3))
    assert first.ok
    key = "audit-bucket/empowsec/2026-Q4/20270101T060000Z/reports/training.json"
    assert s3.objects[key]["ContentType"] == "application/json"
    assert len(s3.objects[key]["Metadata"]["sha256"]) == 64
    assert s3.objects["audit-bucket/empowsec/2026-Q4/20270101T060000Z/summary.md"]["ContentType"].startswith(
        "text/markdown"
    )
    second = upload_run(run_dir, S3Destination("audit-bucket", "empowsec", s3))
    assert second.uploaded == []
    assert len(second.skipped) == 4
    assert s3.puts == 4


def test_conflict_is_not_overwritten(run_dir: Path) -> None:
    s3 = StubS3()
    key = "2026-Q4/20270101T060000Z/reports/training.json"
    s3.objects[f"b/{key}"] = {"Body": b"{}", "Metadata": {"sha256": "0" * 64}}
    report = upload_run(run_dir, S3Destination("b", "", s3))
    assert report.conflicts == [key]
    assert s3.objects[f"b/{key}"]["Body"] == b"{}"


def test_access_denied(run_dir: Path) -> None:
    s3 = StubS3()
    s3.fail_head = "AccessDenied"
    with pytest.raises(DestinationError, match=r"access denied \(AccessDenied\).*s3:ListBucket"):
        upload_run(run_dir, S3Destination("b", "p", s3))
    s3.fail_head = "InternalError"
    with pytest.raises(DestinationError, match="InternalError"):
        upload_run(run_dir, S3Destination("b", "p", s3))


def test_put_failure(run_dir: Path) -> None:
    class Failing(StubS3):
        def put_object(self, **kwargs: Any) -> dict[str, Any]:
            raise ClientError("SlowDown")

    with pytest.raises(DestinationError, match="SlowDown"):
        upload_run(run_dir, S3Destination("b", "p", Failing()))


def test_parse_uri() -> None:
    assert parse_s3_uri("s3://bucket/a/b/") == ("bucket", "a/b")
    assert parse_s3_uri("s3://bucket") == ("bucket", "")
    assert S3Destination("bucket", "", StubS3()).describe() == "s3://bucket"
    with pytest.raises(DestinationError):
        parse_s3_uri("s3:///x")
