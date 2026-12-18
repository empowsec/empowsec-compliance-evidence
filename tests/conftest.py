"""Shared fixtures. Every test runs offline: respx answers all HTTP requests and refuses unmocked ones."""

from __future__ import annotations

import datetime as dt
import hashlib
import json
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import httpx
import pytest
import respx
from empowsec import CompanyClient

from empowsec_evidence.collector import CollectOptions, Collector
from empowsec_evidence.periods import parse_period
from empowsec_evidence.recorder import RequestRecorder
from spec_helpers import example

BASE_URL = "https://api.empowsec.test"
COMPANY_KEY = "csk_test_EXAMPLEcompanyKEY0000000000000000"
NOW = dt.datetime(2026, 12, 18, 10, 0, 0, tzinfo=dt.timezone.utc)
C = "/api/v1/company"

_ENVIRONMENT = (
    "EMPOWSEC_API_KEY",
    "EMPOWSEC_CLIENT_ID",
    "EMPOWSEC_CLIENT_SECRET",
    "EMPOWSEC_BASE_URL",
    "EMPOWSEC_EVIDENCE_GRAPH_TENANT_ID",
    "EMPOWSEC_EVIDENCE_GRAPH_CLIENT_ID",
    "EMPOWSEC_EVIDENCE_GRAPH_CLIENT_SECRET",
    "IDENTITY_ENDPOINT",
    "IDENTITY_HEADER",
)


@pytest.fixture(autouse=True)
def _clean_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in _ENVIRONMENT:
        monkeypatch.delenv(name, raising=False)


def forbidden(message: str, code: str = "FORBIDDEN") -> httpx.Response:
    return httpx.Response(403, json={"error": {"code": code, "message": message}})


CAPABILITY_403 = "Mail security capability is required for governance reports."


@dataclass
class FakeApi:
    """respx routes for every operation the tool uses, answering the examples of the OpenAPI description."""

    router: respx.MockRouter
    export_statuses: list[str] = field(default_factory=lambda: ["ready"])
    """Status of the created export in successive list answers (the last one repeats)."""
    evidence_pages: list[list[dict[str, Any]]] | None = None
    control_links: list[dict[str, Any]] | None = None
    download_body: bytes = field(
        default_factory=lambda: (json.dumps(example("companyDownloadEvidenceExport"), indent=2) + "\n").encode()
    )
    """The export file the download answers with."""
    download_checksum: str | None = None
    """The X-EmpowSec-Checksum-SHA256 header (default: the SHA-256 of the body; empty string: no header)."""
    listed_checksum: str | None = None
    """``checksum_sha256`` of the export in the list (default: the SHA-256 of the body)."""
    list_calls: int = 0
    evidence_calls: int = 0

    def __post_init__(self) -> None:
        def data(operation_id: str) -> httpx.Response:
            return httpx.Response(200, json=example(operation_id))

        router = self.router
        self.training = router.get(f"{C}/reports/training").mock(return_value=data("companyTrainingReport"))
        self.phishing = router.get(f"{C}/reports/phishing").mock(return_value=data("companyPhishingReport"))
        self.sms = router.get(f"{C}/reports/phishing-sms").mock(return_value=data("companySmsReport"))
        self.voice = router.get(f"{C}/reports/phishing-voice").mock(return_value=data("companyVoiceReport"))
        self.risk = router.get(f"{C}/reports/risk-scores").mock(return_value=data("companyRiskScores"))
        self.governance_report = router.get(f"{C}/reports/governance").mock(
            return_value=data("companyGovernanceReport")
        )
        self.packs = router.get(f"{C}/governance/compliance-packs").mock(
            return_value=data("companyListCompliancePacks")
        )
        self.control = router.get(path__regex=rf"{C}/governance/compliance-controls/(?P<control>\d+)/evidence").mock(
            side_effect=self._control
        )
        self.evidence = router.get(f"{C}/governance/evidence").mock(side_effect=self._evidence)
        self.siem = router.get(f"{C}/governance/siem-connectors/health").mock(return_value=data("companySiemHealth"))
        self.export_create = router.post(f"{C}/governance/evidence-exports").mock(
            return_value=httpx.Response(
                202, json={"data": {**example("companyCreateEvidenceExport")["data"], "status": "pending"}}
            )
        )
        self.export_list = router.get(f"{C}/governance/evidence-exports").mock(side_effect=self._exports)
        self.download = router.get(path__regex=rf"{C}/governance/evidence-exports/(?P<export>\d+)/download").mock(
            side_effect=self._download
        )

    @property
    def body_sha256(self) -> str:
        return hashlib.sha256(self.download_body).hexdigest()

    def _download(self, request: httpx.Request, export: str) -> httpx.Response:
        headers = {
            "Content-Type": "application/json",
            "Content-Disposition": f"attachment; filename=empowsec-evidence-export-{export}-2026-12-18.json",
            "Cache-Control": "no-store, private",
        }
        checksum = self.body_sha256 if self.download_checksum is None else self.download_checksum
        if checksum:
            headers["X-EmpowSec-Checksum-SHA256"] = checksum
        return httpx.Response(200, content=self.download_body, headers=headers)

    def _control(self, request: httpx.Request, control: str) -> httpx.Response:
        body = example("companyGetControlEvidence")
        body["data"]["control"]["id"] = int(control)
        if self.control_links is not None:
            body["data"]["evidence"] = self.control_links
        return httpx.Response(200, json=body)

    def _evidence(self, request: httpx.Request) -> httpx.Response:
        if self.evidence_pages is None:
            return httpx.Response(200, json=example("companyListGovernanceEvidence"))
        self.evidence_calls += 1
        index = min(self.evidence_calls - 1, len(self.evidence_pages) - 1)
        return httpx.Response(200, json={"data": self.evidence_pages[index]})

    def _exports(self, request: httpx.Request) -> httpx.Response:
        self.list_calls += 1
        status = self.export_statuses[min(self.list_calls - 1, len(self.export_statuses) - 1)]
        listed = example("companyListEvidenceExports")["data"]
        created = {
            **listed[0],
            "id": 16,
            "status": status,
            "checksum_sha256": self.body_sha256 if self.listed_checksum is None else self.listed_checksum,
            "metadata": {"event_count": 1, "signed": True},
        }
        return httpx.Response(200, json={"data": [created, *listed]})

    def sent_json(self, route: respx.Route) -> Any:
        return json.loads(route.calls.last.request.content)


@pytest.fixture
def api() -> Iterator[FakeApi]:
    with respx.mock(base_url=BASE_URL, assert_all_called=False, assert_all_mocked=True) as router:
        yield FakeApi(router)


class FakeTime:
    """A clock for polling: ``sleep`` advances ``monotonic`` and records the waits."""

    def __init__(self) -> None:
        self.now = 1000.0
        self.sleeps: list[float] = []

    def monotonic(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.sleeps.append(seconds)
        self.now += seconds


@pytest.fixture
def fake_time() -> FakeTime:
    return FakeTime()


@pytest.fixture
def recorder() -> RequestRecorder:
    return RequestRecorder()


@pytest.fixture
def company(api: FakeApi, recorder: RequestRecorder) -> Iterator[CompanyClient]:
    with CompanyClient(COMPANY_KEY, base_url=BASE_URL, http_client=recorder.http_client(), max_retries=0) as client:
        yield client


MakeCollector = Callable[..., Collector]


@pytest.fixture
def make_collector(
    company: CompanyClient, recorder: RequestRecorder, tmp_path: Path, fake_time: FakeTime
) -> MakeCollector:
    def make(period: str = "2026-11", **options: Any) -> Collector:
        settings = CollectOptions(
            period=parse_period(period, today=NOW.date()), output_dir=tmp_path / "evidence", **options
        )
        return Collector(
            company,
            recorder,
            settings,
            clock=lambda: NOW,
            sleep=fake_time.sleep,
            monotonic=fake_time.monotonic,
        )

    return make
