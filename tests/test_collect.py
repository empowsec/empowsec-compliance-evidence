"""A full collection against the mocked API: files, manifest, request parameters, polling and errors."""

from __future__ import annotations

import csv
import datetime as dt
import hashlib
import json
from pathlib import Path
from typing import Any

import httpx
import pytest
from empowsec import CompanyClient

from conftest import BASE_URL, CAPABILITY_403, C, FakeApi, FakeTime, MakeCollector, forbidden
from empowsec_evidence.collector import CollectionError
from empowsec_evidence.download import check_export, download_export
from empowsec_evidence.manifest import verify_run
from empowsec_evidence.recorder import RequestRecorder
from spec_helpers import example


def _json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def _csv(path: Path) -> list[dict[str, str]]:
    with path.open(encoding="utf-8-sig", newline="") as handle:
        return list(csv.DictReader(handle))


def test_full_collection_writes_a_verifiable_folder(api: FakeApi, make_collector: MakeCollector) -> None:
    result = make_collector().run()

    run_dir = result.run_dir
    assert run_dir.name == "20261218T100000Z"
    assert run_dir.parent.name == "2026-11"
    assert [path.name for path in run_dir.parent.iterdir()] == ["20261218T100000Z"]  # no .partial left
    for relative in (
        "reports/training.json",
        "reports/training-summary.csv",
        "reports/training-by_department.csv",
        "reports/phishing.json",
        "reports/phishing-by_campaign.csv",
        "reports/phishing-sms.json",
        "reports/phishing-voice.json",
        "governance/compliance-packs.json",
        "governance/compliance-controls.csv",
        "governance/governance-report.json",
        "governance/governance-report-control_evidence.csv",
        "governance/evidence-events.json",
        "governance/evidence-events.csv",
        "governance/siem-connector-health.csv",
        "governance/evidence-export.json",
        "governance/empowsec-evidence-export-16-2026-12-18.json",
        "controls/iso-27001/A.8.20/evidence.json",
        "controls/iso-27001/A.8.20/evidence.csv",
        "summary.md",
        "index.html",
        "manifest.json",
        "SHA256SUMS",
    ):
        assert (run_dir / relative).is_file(), relative

    assert [section.status for section in result.sections] == ["ok"] * len(result.sections)
    assert verify_run(run_dir).ok

    manifest = _json(run_dir / "manifest.json")
    assert manifest["period"] == {
        "label": "2026-11",
        "start": "2026-11-01",
        "end": "2026-11-30",
        "start_at": "2026-11-01T00:00:00+00:00",
        "end_at": "2026-11-30T23:59:59+00:00",
    }
    assert manifest["collected"]["period_complete"] is True
    assert manifest["api"]["base_url"] == "https://api.empowsec.test"
    for entry in manifest["files"]:
        content = (run_dir / entry["path"]).read_bytes()
        assert entry["sha256"] == hashlib.sha256(content).hexdigest()
        assert entry["bytes"] == len(content)
    listed = {entry["path"] for entry in manifest["files"]}
    on_disk = {path.relative_to(run_dir).as_posix() for path in run_dir.rglob("*") if path.is_file()}
    assert on_disk - listed == {"manifest.json", "SHA256SUMS"}

    sums: dict[str, str] = {}
    for line in (run_dir / "SHA256SUMS").read_text().splitlines():
        digest, name = line.split("  ", 1)
        sums[name] = digest
    assert sums["manifest.json"] == hashlib.sha256((run_dir / "manifest.json").read_bytes()).hexdigest()
    assert set(sums) == listed | {"manifest.json"}

    calls = manifest["api_calls"]
    assert {"operation_id", "method", "url", "status", "requested_at", "duration_ms"} <= set(calls[0])
    training = next(call for call in calls if call["operation_id"] == "companyTrainingReport")
    assert training["url"] == (
        "https://api.empowsec.test/api/v1/company/reports/training?start_date=2026-11-01&end_date=2026-11-30"
    )
    assert training["status"] == 200
    assert "csk_" not in (run_dir / "manifest.json").read_text()


def test_reports_are_kept_as_returned_and_tabulated(api: FakeApi, make_collector: MakeCollector) -> None:
    run_dir = make_collector().run().run_dir
    training = _json(run_dir / "reports/training.json")
    assert training["summary"]["completion_rate"] == 75.0
    summary = _csv(run_dir / "reports/training-summary.csv")
    assert summary[0]["summary.completion_rate"] == "75.0"
    assert summary[0]["date_range.start"] == "2026-09-01"
    departments = _csv(run_dir / "reports/training-by_department.csv")
    assert departments == [{"department": "Finance", "total": "30", "completed": "24", "completion_rate": "80.0"}]
    controls = _csv(run_dir / "governance/governance-report-control_evidence.csv")
    assert controls[0]["frameworks"] == "ISO 27001 A.8.20; SOC 2 CC6.6"


def test_sends_explicit_end_of_period_moments(api: FakeApi, make_collector: MakeCollector) -> None:
    make_collector().run()

    evidence = api.evidence.calls.last.request.url.params
    assert evidence["from"] == "2026-11-01"
    assert evidence["to"] == "2026-11-30T23:59:59+00:00"
    assert evidence["limit"] == "250"
    assert api.sent_json(api.export_create) == {"from": "2026-11-01", "to": "2026-11-30T23:59:59+00:00"}
    report = api.governance_report.calls.last.request.url.params
    assert (report["from"], report["to"], report["mode"]) == ("2026-11-01", "2026-11-30", "all")
    training = api.training.calls.last.request.url.params
    assert (training["start_date"], training["end_date"]) == ("2026-11-01", "2026-11-30")


def test_a_period_that_is_not_over_ends_at_collection_time(api: FakeApi, make_collector: MakeCollector) -> None:
    run_dir = make_collector("2026-Q4").run().run_dir

    assert api.evidence.calls.last.request.url.params["to"] == "2026-12-18T10:00:00+00:00"
    assert api.governance_report.calls.last.request.url.params["to"] == "2026-12-18"
    assert api.training.calls.last.request.url.params["end_date"] == "2026-12-18"
    manifest = _json(run_dir / "manifest.json")
    assert manifest["collected"]["period_complete"] is False
    assert manifest["period"]["end_at"] == "2026-12-31T23:59:59+00:00"
    assert "not over at collection time" in (run_dir / "summary.md").read_text()


def test_waits_for_the_export_with_backoff(api: FakeApi, make_collector: MakeCollector, fake_time: FakeTime) -> None:
    api.export_statuses = ["pending", "pending", "pending", "ready"]
    result = make_collector().run()

    assert fake_time.sleeps == [2.0, 4.0, 8.0]
    export = _json(result.run_dir / "governance/evidence-export.json")
    assert export["export"]["status"] == "ready"
    assert export["export"]["checksum_sha256"] == api.body_sha256
    assert export["request"] == {"from": "2026-11-01", "to": "2026-11-30T23:59:59+00:00"}
    manifest = _json(result.run_dir / "manifest.json")
    assert manifest["evidence_export"]["status"] == "ready"
    assert api.download.call_count == 1
    assert api.download.calls.last.request.url.path == "/api/v1/company/governance/evidence-exports/16/download"


BUNDLE = "governance/empowsec-evidence-export-16-2026-12-18.json"


def test_ready_export_is_downloaded_and_its_checksum_verified(api: FakeApi, make_collector: MakeCollector) -> None:
    result = make_collector().run()

    bundle = result.run_dir / BUNDLE
    assert bundle.read_bytes() == api.download_body
    assert hashlib.sha256(bundle.read_bytes()).hexdigest() == api.body_sha256
    request = api.download.calls.last.request
    assert request.headers["Authorization"].startswith("Bearer csk_")
    export = _json(result.run_dir / "governance/evidence-export.json")
    assert export["download"] == {
        "status": "verified",
        "file": BUNDLE,
        "sha256": api.body_sha256,
        "size": len(api.download_body),
        "header_checksum": api.body_sha256,
        "listed_checksum": api.body_sha256,
    }
    manifest = _json(result.run_dir / "manifest.json")
    [entry] = [item for item in manifest["files"] if item["path"] == BUNDLE]
    assert entry["sha256"] == api.body_sha256
    assert entry["source"] == "companyDownloadEvidenceExport"
    assert manifest["evidence_export"]["download"]["status"] == "verified"
    [section] = [section for section in result.sections if section.name == "evidence-export"]
    assert section.status == "ok"
    assert section.message == "export 16: ready, downloaded and checksum verified"
    assert BUNDLE in section.files
    summary = (result.run_dir / "summary.md").read_text(encoding="utf-8")
    assert "empowsec-evidence-export-16-2026-12-18.json" in summary
    assert "matches the X-EmpowSec-Checksum-SHA256 header" in summary
    assert verify_run(result.run_dir).ok


def test_checksum_is_taken_over_the_decoded_body(api: FakeApi, make_collector: MakeCollector) -> None:
    import gzip

    def gzipped(request: httpx.Request, export: str) -> httpx.Response:
        return httpx.Response(
            200,
            content=gzip.compress(api.download_body),
            headers={"Content-Encoding": "gzip", "X-EmpowSec-Checksum-SHA256": api.body_sha256},
        )

    api.download.mock(side_effect=gzipped)
    result = make_collector().run()
    assert not result.failed_sections
    assert (result.run_dir / "governance/empowsec-evidence-export-16.json").read_bytes() == api.download_body


@pytest.mark.parametrize(
    ("header", "listed", "says"),
    [
        ("ab" * 32, None, "header says " + "ab" * 32),
        (None, "ab" * 32, "export list says " + "ab" * 32),
    ],
)
def test_checksum_mismatch_fails_loudly_and_keeps_no_file(
    api: FakeApi,
    make_collector: MakeCollector,
    caplog: pytest.LogCaptureFixture,
    header: str | None,
    listed: str | None,
    says: str,
) -> None:
    api.download_checksum = header
    api.listed_checksum = listed
    result = make_collector().run()

    [failed] = result.failed_sections
    assert failed.name == "evidence-export"
    assert failed.message.startswith("CHECKSUM MISMATCH for evidence export 16")
    assert f"has SHA-256 {api.body_sha256}" in failed.message
    assert says in failed.message
    assert "CHECKSUM MISMATCH" in caplog.text
    assert not (result.run_dir / BUNDLE).exists()
    export = _json(result.run_dir / "governance/evidence-export.json")
    assert export["download"]["status"] == "checksum_mismatch"
    assert "Not downloaded: CHECKSUM MISMATCH" in (result.run_dir / "summary.md").read_text(encoding="utf-8")
    assert verify_run(result.run_dir).ok


def test_download_without_any_checksum_is_not_kept(api: FakeApi, make_collector: MakeCollector) -> None:
    api.download_checksum = ""
    api.listed_checksum = ""
    result = make_collector().run()
    [failed] = result.failed_sections
    assert "neither the X-EmpowSec-Checksum-SHA256 header nor the export list" in failed.message
    assert not (result.run_dir / BUNDLE).exists()


@pytest.mark.parametrize(
    ("status", "code", "says"),
    [
        (404, "NOT_FOUND", "Evidence export 16 was not found when downloading it"),
        (409, "EXPORT_NOT_READY", "Evidence export 16 is not ready for download"),
        (410, "EXPORT_EXPIRED", "Evidence export 16 has expired, so its file can no longer be downloaded"),
        (410, "EXPORT_FILE_UNAVAILABLE", "The file of evidence export 16 is no longer available"),
    ],
)
def test_download_errors_are_explained(
    api: FakeApi, make_collector: MakeCollector, status: int, code: str, says: str
) -> None:
    api.download.mock(
        return_value=httpx.Response(status, json={"message": "x", "error": {"code": code, "message": "x"}})
    )
    result = make_collector().run()

    [failed] = result.failed_sections
    assert failed.name == "evidence-export"
    assert failed.message.startswith(says)
    assert f"(HTTP {status} {code}: x)" in failed.message
    export = _json(result.run_dir / "governance/evidence-export.json")
    assert export["download"] == {"status": "failed", "error": failed.message}
    assert not (result.run_dir / BUNDLE).exists()
    assert verify_run(result.run_dir).ok


def test_spec_examples_of_the_download_errors_are_the_explained_codes() -> None:
    from empowsec_evidence.collector import EXPORT_DOWNLOAD_ERRORS
    from spec_helpers import operations, resolve

    responses = operations()["companyDownloadEvidenceExport"].raw["responses"]
    codes = {
        example["value"]["error"]["code"]
        for status in ("404", "409", "410")
        for example in resolve(responses[status])["content"]["application/json"]["examples"].values()
    }
    assert codes == set(EXPORT_DOWNLOAD_ERRORS)


def test_download_uses_the_client_credential_and_retries(api: FakeApi, recorder: RequestRecorder) -> None:
    """OAuth client credentials work as for every other call, and a 503 is retried."""
    token = api.router.post(f"{C}/oauth/token").mock(
        return_value=httpx.Response(
            200, json={"access_token": "tok_EXAMPLE", "token_type": "Bearer", "expires_in": 3600}
        )
    )
    answers = [httpx.Response(503, headers={"Retry-After": "0"})]

    def flaky(request: httpx.Request, export: str) -> httpx.Response:
        return answers.pop() if answers else api._download(request, export)

    api.download.mock(side_effect=flaky)
    with CompanyClient(
        client_id="client_EXAMPLE",
        client_secret="secret_EXAMPLE",
        base_url=BASE_URL,
        http_client=recorder.http_client(),
        max_retries=1,
    ) as client:
        downloaded = download_export(client, 16)

    assert token.called
    assert api.download.call_count == 2
    assert api.download.calls.last.request.headers["Authorization"] == "Bearer tok_EXAMPLE"
    assert downloaded.content == api.download_body
    assert downloaded.sha256 == downloaded.checksum_sha256 == api.body_sha256
    assert check_export(downloaded, api.body_sha256.upper()).status == "verified"
    assert downloaded.filename == "empowsec-evidence-export-16-2026-12-18.json"
    assert [call.status for call in recorder.calls if call.url.endswith("/download")] == [503, 200]


def test_unexpected_download_error_uses_the_general_message(api: FakeApi, make_collector: MakeCollector) -> None:
    api.download.mock(return_value=forbidden("The credential lacks a scope.", code="INSUFFICIENT_SCOPE"))
    [failed] = make_collector().run().failed_sections
    assert failed.message.startswith("HTTP 403 INSUFFICIENT_SCOPE")


def test_export_still_pending_after_the_timeout(
    api: FakeApi, make_collector: MakeCollector, fake_time: FakeTime
) -> None:
    api.export_statuses = ["pending"]
    result = make_collector(export_timeout=20).run()

    assert sum(fake_time.sleeps) == pytest.approx(20)
    assert max(fake_time.sleeps) <= 30
    [failed] = result.failed_sections
    assert failed.name == "evidence-export"
    assert "still 'pending' after 20 s" in failed.message
    assert verify_run(result.run_dir).ok


@pytest.mark.parametrize("status", ["failed", "expired"])
def test_export_that_fails(api: FakeApi, make_collector: MakeCollector, status: str) -> None:
    api.export_statuses = [status]
    [failed] = make_collector().run().failed_sections
    assert failed.message == f"Evidence export 16 ended with status {status!r}."


def test_no_export_needs_no_write_scope(api: FakeApi, make_collector: MakeCollector) -> None:
    result = make_collector(create_export=False).run()
    assert not api.export_create.called
    assert "evidence-export" not in {section.name for section in result.sections}


def test_governance_without_email_security_is_explained(
    api: FakeApi, make_collector: MakeCollector, caplog: pytest.LogCaptureFixture
) -> None:
    api.packs.mock(return_value=forbidden(CAPABILITY_403))
    result = make_collector().run()

    assert not api.governance_report.called
    assert not api.evidence.called
    assert not api.export_create.called
    statuses = {section.name: section.status for section in result.sections}
    assert statuses["report:training"] == "ok"
    assert statuses["governance"] == "unavailable"
    assert statuses["controls"] == "unavailable"
    assert not result.failed_sections
    assert "Email Security (mail_security) capability" in caplog.text
    assert "403 FORBIDDEN" in caplog.text
    summary = (result.run_dir / "summary.md").read_text()
    assert "Email Security (mail\\_security) capability" in summary
    assert verify_run(result.run_dir).ok


def test_governance_required_stops_without_leaving_a_folder(
    api: FakeApi, make_collector: MakeCollector, tmp_path: Path
) -> None:
    api.packs.mock(return_value=forbidden(CAPABILITY_403))
    with pytest.raises(CollectionError, match="mail_security"):
        make_collector(governance="require").run()
    assert list((tmp_path / "evidence" / "2026-11").iterdir()) == []


def test_skip_governance(api: FakeApi, make_collector: MakeCollector) -> None:
    result = make_collector(governance="skip").run()
    assert not api.packs.called
    assert {section.status for section in result.sections if section.name.startswith("governance")} == {"skipped"}


def test_missing_scope_fails_only_that_section(api: FakeApi, make_collector: MakeCollector) -> None:
    api.training.mock(return_value=forbidden("Missing required scope: reports:read"))
    result = make_collector().run()

    [failed] = result.failed_sections
    assert failed.name == "report:training"
    assert "Missing required scope: reports:read" in failed.message
    assert "needs one of these scopes: reports:read, training:read" in failed.message
    assert (result.run_dir / "reports/phishing.json").is_file()


def test_missing_governance_read_scope(api: FakeApi, make_collector: MakeCollector) -> None:
    api.packs.mock(return_value=forbidden("Missing required scope: governance:read"))
    result = make_collector().run()
    failed = {section.name: section.message for section in result.failed_sections}
    assert "governance:read" in failed["governance"]
    assert failed["controls"] == "The compliance packs could not be read (see the governance section)."


@pytest.mark.parametrize(
    ("response", "message"),
    [
        (httpx.Response(401, json={"error": {"code": "UNAUTHORIZED", "message": "Invalid"}}), "401 UNAUTHORIZED"),
        (forbidden("API access is not included in your plan.", "API_NOT_INCLUDED"), "API_NOT_INCLUDED"),
    ],
)
def test_fatal_errors_stop_the_run(
    api: FakeApi, make_collector: MakeCollector, tmp_path: Path, response: httpx.Response, message: str
) -> None:
    api.training.mock(return_value=response)
    with pytest.raises(CollectionError, match=message):
        make_collector().run()
    assert list((tmp_path / "evidence" / "2026-11").iterdir()) == []


def test_connection_errors_stop_the_run(api: FakeApi, make_collector: MakeCollector) -> None:
    api.training.mock(side_effect=httpx.ConnectError("refused"))
    with pytest.raises(CollectionError, match="Could not reach the EmpowSec API"):
        make_collector().run()


def test_rate_limit_after_retries(api: FakeApi, make_collector: MakeCollector) -> None:
    api.sms.mock(
        return_value=httpx.Response(
            429,
            headers={"Retry-After": "600"},
            json={"error": {"code": "TOO_MANY_REQUESTS", "message": "Too many requests."}},
        )
    )
    [failed] = make_collector().run().failed_sections
    assert failed.name == "report:phishing-sms"
    assert "60 requests a minute" in failed.message


def _event(number: int, moment: dt.datetime) -> dict[str, Any]:
    return {
        "id": f"01EVENT{number:019d}",
        "event_type": "training.assignment_completed",
        "occurred_at": moment.isoformat().replace("+00:00", ".000000Z"),
        "payload": {},
    }


def test_walks_back_through_more_than_250_events(api: FakeApi, make_collector: MakeCollector) -> None:
    start = dt.datetime(2026, 11, 30, 12, 0, tzinfo=dt.timezone.utc)
    newest = [_event(n, start - dt.timedelta(minutes=n)) for n in range(250)]
    oldest_first_page = start - dt.timedelta(minutes=249)
    older = [newest[-1], *(_event(n, start - dt.timedelta(minutes=n)) for n in range(250, 260))]
    api.evidence_pages = [newest, older]

    run_dir = make_collector().run().run_dir

    assert api.evidence.call_count == 2
    assert api.evidence.calls[1].request.url.params["to"] == oldest_first_page.isoformat()
    document = _json(run_dir / "governance/evidence-events.json")
    assert document["count"] == 260
    assert document["complete"] is True
    assert len({event["id"] for event in document["events"]}) == 260
    assert len(_csv(run_dir / "governance/evidence-events.csv")) == 260


def test_stops_when_events_cannot_be_paged(
    api: FakeApi, make_collector: MakeCollector, caplog: pytest.LogCaptureFixture
) -> None:
    moment = dt.datetime(2026, 11, 30, 12, 0, tzinfo=dt.timezone.utc)
    page = [_event(n, moment) for n in range(250)]
    api.evidence_pages = [page]
    run_dir = make_collector().run().run_dir
    assert api.evidence.call_count == 2
    assert _json(run_dir / "governance/evidence-events.json")["complete"] is False
    assert "may be incomplete" in caplog.text


def test_control_evidence_is_limited_to_the_period(api: FakeApi, make_collector: MakeCollector) -> None:
    link = {"link_type": "automatic", "linked_at": "2026-11-20T09:31:00.000000Z"}
    example_link = link
    api.control_links = [
        {**example_link, "event": _event(1, dt.datetime(2026, 11, 20, 9, 30, tzinfo=dt.timezone.utc))},
        {**example_link, "event": _event(2, dt.datetime(2026, 12, 1, 0, 0, tzinfo=dt.timezone.utc))},
        {**example_link, "event": _event(3, dt.datetime(2026, 10, 31, 23, 59, 59, tzinfo=dt.timezone.utc))},
        {**link, "event": None},
    ]
    run_dir = make_collector().run().run_dir

    document = _json(run_dir / "controls/iso-27001/A.8.20/evidence.json")
    assert document["linked_events_returned"] == 4
    assert document["events_in_period"] == 1
    assert document["possibly_truncated"] is False
    assert document["evidence"][0]["event"]["id"] == "01EVENT0000000000000000001"
    assert document["control"]["mappings"][0]["event_type"] == "mail.quarantine.released"
    assert document["pack"]["slug"] == "iso-27001"
    rows = _csv(run_dir / "controls/iso-27001/A.8.20/evidence.csv")
    assert [row["event.id"] for row in rows] == ["01EVENT0000000000000000001"]


def test_control_evidence_flags_a_full_list(api: FakeApi, make_collector: MakeCollector) -> None:
    start = dt.datetime(2026, 11, 30, 12, 0, tzinfo=dt.timezone.utc)
    api.control_links = [
        {"link_type": "automatic", "linked_at": None, "event": _event(n, start - dt.timedelta(hours=n))}
        for n in range(250)
    ]
    run_dir = make_collector().run().run_dir
    assert _json(run_dir / "controls/iso-27001/A.8.20/evidence.json")["possibly_truncated"] is True
    assert "list may be incomplete" in (run_dir / "summary.md").read_text()


def test_disabled_packs_are_listed_but_not_collected(api: FakeApi, make_collector: MakeCollector) -> None:
    packs = example("companyListCompliancePacks")
    for pack in packs["data"]:
        pack["enabled"] = False
    api.packs.mock(return_value=httpx.Response(200, json=packs))

    run_dir = make_collector().run().run_dir
    assert not api.control.called
    assert not (run_dir / "controls").exists()
    assert "No compliance pack is enabled" in (run_dir / "summary.md").read_text()

    all_packs = make_collector(all_packs=True).run().run_dir
    assert (all_packs / "controls/iso-27001/A.8.20/evidence.json").is_file()


def test_control_errors_do_not_stop_other_controls(api: FakeApi, make_collector: MakeCollector) -> None:
    packs = example("companyListCompliancePacks")
    control = packs["data"][0]["controls"][0]
    packs["data"][0]["controls"].append({**control, "id": 32, "control_key": "A.6.3"})
    api.packs.mock(return_value=httpx.Response(200, json=packs))
    missing = httpx.Response(404, json={"error": {"code": "NOT_FOUND", "message": "Not found."}})
    found = example("companyGetControlEvidence")
    api.control.mock(
        side_effect=lambda request, control: missing if control == "31" else httpx.Response(200, json=found)
    )
    result = make_collector().run()
    [failed] = result.failed_sections
    assert failed.name == "controls"
    assert "iso-27001 A.8.20: HTTP 404 NOT_FOUND" in failed.message
    assert (result.run_dir / "controls/iso-27001/A.6.3/evidence.json").is_file()


def test_spreadsheet_formulas_are_neutralised(api: FakeApi, make_collector: MakeCollector) -> None:
    report = example("companyPhishingReport")
    report["data"]["by_campaign"][0]["campaign_name"] = '=HYPERLINK("https://example.com","x")'
    api.phishing.mock(return_value=httpx.Response(200, json=report))
    run_dir = make_collector().run().run_dir
    rows = _csv(run_dir / "reports/phishing-by_campaign.csv")
    assert rows[0]["campaign_name"] == '\'=HYPERLINK("https://example.com","x")'
    assert _json(run_dir / "reports/phishing.json")["by_campaign"][0]["campaign_name"].startswith("=HYPERLINK")


def test_summary_escapes_api_text(api: FakeApi, make_collector: MakeCollector) -> None:
    packs = example("companyListCompliancePacks")
    packs["data"][0]["controls"][0]["title"] = "<script>alert(1)</script> | [x](y)"
    api.packs.mock(return_value=httpx.Response(200, json=packs))
    run_dir = make_collector().run().run_dir
    page = (run_dir / "index.html").read_text()
    assert "<script>" not in page
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in page
    assert '<a href="controls/iso-27001/A.8.20/evidence.json">evidence.json</a>' in page
    markdown = (run_dir / "summary.md").read_text()
    assert "\\<script\\>alert(1)\\</script\\> \\| \\[x\\](y)" in markdown
    assert "[evidence.json](controls/iso-27001/A.8.20/evidence.json)" in markdown


def test_risk_scores_only_when_asked(api: FakeApi, make_collector: MakeCollector) -> None:
    make_collector().run()
    assert api.risk.call_count == 0
    run_dir = make_collector(reports=("training", "risk-scores")).run().run_dir
    assert api.risk.call_count == 1
    assert (run_dir / "reports/risk-scores-top_risk_users.csv").is_file()


def test_unknown_report_is_refused(api: FakeApi, make_collector: MakeCollector) -> None:
    with pytest.raises(ValueError, match="Unknown report"):
        make_collector(reports=("training", "payroll"))


def test_second_run_gets_its_own_folder(api: FakeApi, make_collector: MakeCollector) -> None:
    first = make_collector().run().run_dir
    second = make_collector().run().run_dir
    assert first != second
    assert second.name == "20261218T100000Z-2"
    assert verify_run(first).ok
    assert verify_run(second).ok
