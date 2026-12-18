"""SharePoint / OneDrive through Microsoft Graph, mocked with respx."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Iterator
from pathlib import Path
from typing import Any
from urllib.parse import unquote

import httpx
import pytest
import respx

from empowsec_evidence.destinations import DestinationError, GraphDestination, open_destination, upload_run
from empowsec_evidence.destinations.quickxor import quickxor_file
from empowsec_evidence.destinations.sharepoint import (
    ClientSecretToken,
    ManagedIdentityToken,
    graph_token_from_environment,
    parse_sharepoint_uri,
)
from empowsec_evidence.files import RunWriter
from empowsec_evidence.manifest import MANIFEST_SCHEMA, write_manifest

GRAPH = "https://graph.microsoft.com/v1.0"
LOGIN = "https://login.microsoftonline.com/00000000-0000-0000-0000-000000000000/oauth2/v2.0/token"
DRIVE = "b!drive-1"
ROOT = f"{GRAPH}/drives/b%21drive-1/root:/"


class FakeGraph:
    """A drive that stores uploaded files by path and reports their hashes like SharePoint does."""

    def __init__(self, router: respx.MockRouter, tmp: Path, *, hash_kind: str = "quickXorHash") -> None:
        self.tmp = tmp
        self.files: dict[str, bytes] = {}
        self.hash_kind = hash_kind
        self.tokens = 0
        self.sessions: dict[str, bytearray] = {}
        router.post(LOGIN).mock(side_effect=self._token)
        router.get(f"{GRAPH}/sites/example.sharepoint.com:/sites/Compliance").mock(
            return_value=httpx.Response(200, json={"id": "example.sharepoint.com,site-1,web-1"})
        )
        router.get(f"{GRAPH}/sites/example.sharepoint.com%2Csite-1%2Cweb-1/drive").mock(
            return_value=httpx.Response(200, json={"id": DRIVE, "name": "Documents"})
        )
        router.get(f"{GRAPH}/sites/example.sharepoint.com%2Csite-1%2Cweb-1/drives").mock(
            return_value=httpx.Response(200, json={"value": [{"id": "b!other", "name": "Audit"}]})
        )
        self.lookup = router.get(url__regex=rf"^{ROOT}(?P<path>[^:?]+)(\?.*)?$").mock(side_effect=self._lookup)
        self.put = router.put(url__regex=rf"^{ROOT}(?P<path>[^:?]+):/content").mock(side_effect=self._put)
        self.session = router.post(url__regex=rf"^{ROOT}(?P<path>[^:?]+):/createUploadSession").mock(
            side_effect=self._create_session
        )
        self.chunk = router.put(url__regex=r"^https://upload\.example\.sharepoint\.com/(?P<path>.+)$").mock(
            side_effect=self._chunk
        )

    def _token(self, request: httpx.Request) -> httpx.Response:
        self.tokens += 1
        form = dict(item.split("=", 1) for item in request.content.decode().split("&"))
        assert form["grant_type"] == "client_credentials"
        assert unquote(form["scope"]) == "https://graph.microsoft.com/.default"
        return httpx.Response(200, json={"access_token": f"graph-token-{self.tokens}", "expires_in": 3599})

    def _item(self, path: str) -> dict[str, Any]:
        content = self.files[path]
        if self.hash_kind == "sha256Hash":
            hashes = {"sha256Hash": hashlib.sha256(content).hexdigest().upper()}
        else:
            tmp = self.tmp / "hash.bin"
            tmp.write_bytes(content)
            hashes = {"quickXorHash": quickxor_file(tmp)}
        return {"id": path, "size": len(content), "file": {"hashes": hashes}}

    def _lookup(self, request: httpx.Request, path: str) -> httpx.Response:
        assert request.headers["authorization"].startswith("Bearer graph-token-")
        path = unquote(path)
        if path not in self.files:
            return httpx.Response(404, json={"error": {"code": "itemNotFound"}})
        return httpx.Response(200, json=self._item(path))

    def _put(self, request: httpx.Request, path: str) -> httpx.Response:
        assert request.url.params["@microsoft.graph.conflictBehavior"] == "fail"
        path = unquote(path)
        if path in self.files:
            return httpx.Response(409, json={"error": {"code": "nameAlreadyExists"}})
        self.files[path] = request.content
        return httpx.Response(201, json=self._item(path))

    def _create_session(self, request: httpx.Request, path: str) -> httpx.Response:
        assert json.loads(request.content) == {"item": {"@microsoft.graph.conflictBehavior": "fail"}}
        self.sessions[unquote(path)] = bytearray()
        return httpx.Response(200, json={"uploadUrl": f"https://upload.example.sharepoint.com/{path}"})

    def _chunk(self, request: httpx.Request, path: str) -> httpx.Response:
        assert "authorization" not in request.headers  # pre-authenticated URL
        path = unquote(path)
        start_end, total = request.headers["content-range"].removeprefix("bytes ").split("/")
        start, end = (int(value) for value in start_end.split("-"))
        buffer = self.sessions[path]
        assert start == len(buffer)
        buffer.extend(request.content)
        assert end == len(buffer) - 1
        if len(buffer) < int(total):
            return httpx.Response(202, json={"nextExpectedRanges": [f"{len(buffer)}-"]})
        self.files[path] = bytes(buffer)
        return httpx.Response(201, json=self._item(path))


@pytest.fixture
def graph(tmp_path: Path) -> Iterator[FakeGraph]:
    with respx.mock(assert_all_mocked=True, assert_all_called=False) as router:
        yield FakeGraph(router, tmp_path)


def _destination(graph: FakeGraph, sleeps: list[float], **kwargs: Any) -> GraphDestination:
    http = httpx.Client()
    token = ClientSecretToken("00000000-0000-0000-0000-000000000000", "app-id", "app-secret", http)
    return GraphDestination(
        "example.sharepoint.com",
        "sites/Compliance",
        "Evidence/EmpowSec",
        token,
        http=http,
        sleep=sleeps.append,
        **kwargs,
    )


@pytest.fixture
def run_dir(tmp_path: Path) -> Path:
    writer = RunWriter(tmp_path / "evidence" / "2026-11" / "20261218T100000Z")
    writer.write_json("reports/training.json", {"summary": {"completion_rate": 75.0}}, source="t", description="t")
    writer.write_text("controls/iso 27001/A.6.3#1/evidence.csv", "a,b\n1,2\n", source="t", description="t")
    write_manifest(writer.root, {"schema": MANIFEST_SCHEMA}, writer.files)
    return writer.root


def test_upload_and_idempotent_rerun(graph: FakeGraph, run_dir: Path) -> None:
    sleeps: list[float] = []
    first = upload_run(run_dir, _destination(graph, sleeps))
    assert first.ok
    assert sorted(graph.files) == [
        "Evidence/EmpowSec/2026-11/20261218T100000Z/SHA256SUMS",
        "Evidence/EmpowSec/2026-11/20261218T100000Z/controls/iso 27001/A.6.3#1/evidence.csv",
        "Evidence/EmpowSec/2026-11/20261218T100000Z/manifest.json",
        "Evidence/EmpowSec/2026-11/20261218T100000Z/reports/training.json",
    ]
    assert (
        graph.files["Evidence/EmpowSec/2026-11/20261218T100000Z/reports/training.json"]
        == (run_dir / "reports/training.json").read_bytes()
    )

    second = upload_run(run_dir, _destination(graph, sleeps))
    assert second.uploaded == []
    assert len(second.skipped) == 4
    assert graph.put.call_count == 4
    assert sleeps == []


def test_sha256_hash_is_used_when_reported(graph: FakeGraph, run_dir: Path) -> None:
    graph.hash_kind = "sha256Hash"
    sleeps: list[float] = []
    upload_run(run_dir, _destination(graph, sleeps))
    assert len(upload_run(run_dir, _destination(graph, sleeps)).skipped) == 4


def test_a_different_file_is_a_conflict_and_stays(graph: FakeGraph, run_dir: Path) -> None:
    path = "Evidence/EmpowSec/2026-11/20261218T100000Z/reports/training.json"
    graph.files[path] = b"other content"
    report = upload_run(run_dir, _destination(graph, []))
    assert report.conflicts == ["2026-11/20261218T100000Z/reports/training.json"]
    assert graph.files[path] == b"other content"


def test_large_files_use_an_upload_session(graph: FakeGraph, run_dir: Path) -> None:
    destination = _destination(graph, [], simple_upload_limit=10, chunk_size=16)
    upload_run(run_dir, destination)
    assert graph.session.call_count == 3  # everything but the 9-byte CSV
    assert graph.chunk.call_count > 3
    path = "Evidence/EmpowSec/2026-11/20261218T100000Z/manifest.json"
    assert graph.files[path] == (run_dir / "manifest.json").read_bytes()


def test_throttling_honours_retry_after(graph: FakeGraph, run_dir: Path) -> None:
    original = FakeGraph._put
    calls = {"count": 0}

    def throttled(request: httpx.Request, path: str) -> httpx.Response:
        calls["count"] += 1
        if calls["count"] == 1:
            return httpx.Response(429, headers={"Retry-After": "7"})
        return original(graph, request, path)

    graph.put.side_effect = throttled
    sleeps: list[float] = []
    assert upload_run(run_dir, _destination(graph, sleeps)).ok
    assert sleeps == [7.0]


def test_errors_do_not_show_the_secret(graph: FakeGraph, run_dir: Path) -> None:
    graph.put.side_effect = lambda request, path: httpx.Response(403, json={"error": {"code": "accessDenied"}})
    destination = _destination(graph, [])
    with pytest.raises(DestinationError, match="HTTP 403") as caught:
        upload_run(run_dir, destination)
    assert "app-secret" not in str(caught.value)
    assert "graph-token" not in str(caught.value)
    assert "app-secret" not in repr(destination._token)


def test_named_library(graph: FakeGraph, run_dir: Path) -> None:
    destination = _destination(graph, [], library="Missing")
    with pytest.raises(DestinationError, match="no document library named 'Missing'"):
        upload_run(run_dir, destination)
    assert "library Missing" in destination.describe()


def test_token_is_reused(graph: FakeGraph, run_dir: Path) -> None:
    upload_run(run_dir, _destination(graph, []))
    assert graph.tokens == 1


def test_managed_identity(run_dir: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("IDENTITY_ENDPOINT", "http://localhost:8081/msi/token")
    monkeypatch.setenv("IDENTITY_HEADER", "identity-header-value")
    with respx.mock(assert_all_mocked=True) as router:
        route = router.get("http://localhost:8081/msi/token").mock(
            return_value=httpx.Response(200, json={"access_token": "mi-token", "expires_on": "4102444800"})
        )
        provider = graph_token_from_environment(httpx.Client())
        assert isinstance(provider, ManagedIdentityToken)
        assert provider() == "mi-token"
        assert provider() == "mi-token"
        request = route.calls.last.request
        assert request.headers["x-identity-header"] == "identity-header-value"
        assert request.url.params["resource"] == "https://graph.microsoft.com"
        assert route.call_count == 1


def test_environment_credentials(monkeypatch: pytest.MonkeyPatch) -> None:
    with pytest.raises(DestinationError, match="EMPOWSEC_EVIDENCE_GRAPH_TENANT_ID"):
        graph_token_from_environment(httpx.Client())
    monkeypatch.setenv("EMPOWSEC_EVIDENCE_GRAPH_TENANT_ID", "tenant")
    monkeypatch.setenv("EMPOWSEC_EVIDENCE_GRAPH_CLIENT_ID", "client")
    monkeypatch.setenv("EMPOWSEC_EVIDENCE_GRAPH_CLIENT_SECRET", "secret")
    assert isinstance(graph_token_from_environment(httpx.Client()), ClientSecretToken)
    destination = open_destination("sharepoint://example.sharepoint.com/sites/Compliance/Evidence")
    assert isinstance(destination, GraphDestination)
    assert destination.describe() == "sharepoint://example.sharepoint.com/sites/Compliance/Evidence"
    destination.close()


@pytest.mark.parametrize(
    ("uri", "expected"),
    [
        ("sharepoint://example.sharepoint.com/sites/Compliance", ("example.sharepoint.com", "sites/Compliance", "")),
        (
            "sharepoint://example.sharepoint.com/teams/Audit/Evidence/2026/",
            ("example.sharepoint.com", "teams/Audit", "Evidence/2026"),
        ),
        (
            "onedrive://example-my.sharepoint.com/personal/jane_example_com/Evidence",
            ("example-my.sharepoint.com", "personal/jane_example_com", "Evidence"),
        ),
    ],
)
def test_parse_uri(uri: str, expected: tuple[str, str, str]) -> None:
    assert parse_sharepoint_uri(uri) == expected


def test_parse_uri_errors() -> None:
    with pytest.raises(DestinationError, match="sharepoint://<host>/sites/<site>"):
        parse_sharepoint_uri("sharepoint://example.sharepoint.com/Shared Documents")
