"""The tool uses only operations of the OpenAPI description, exactly as described there."""

from __future__ import annotations

from conftest import FakeApi, MakeCollector
from empowsec_evidence.collector import EXPORT_TERMINAL_STATUSES, REPORTS
from empowsec_evidence.operations import USED_OPERATIONS
from empowsec_evidence.recorder import RequestRecorder
from spec_helpers import operations, schema_enum


def test_every_used_operation_is_in_the_spec() -> None:
    spec = operations()
    for operation_id, used in USED_OPERATIONS.items():
        assert operation_id in spec, operation_id
        assert (spec[operation_id].method, spec[operation_id].path) == (used.method, used.path), operation_id
        assert set(used.scopes) == set(spec[operation_id].scopes), operation_id


def test_only_company_api_operations() -> None:
    assert all(used.path.startswith("/api/v1/company/") for used in USED_OPERATIONS.values())
    assert [op for op, used in USED_OPERATIONS.items() if used.method != "GET"] == ["companyCreateEvidenceExport"]


def test_reports_use_listed_operations() -> None:
    assert {spec.operation_id for spec in REPORTS.values()} <= set(USED_OPERATIONS)


def test_a_full_collection_calls_every_used_operation(
    api: FakeApi, make_collector: MakeCollector, recorder: RequestRecorder
) -> None:
    make_collector(reports=tuple(REPORTS)).run()
    assert recorder.operations_called() == set(USED_OPERATIONS)
    urls = {call.url.split("?")[0] for call in recorder.calls}
    assert all(url.startswith("https://api.empowsec.test/api/v1/company/") for url in urls)


def test_export_status_names_match_the_spec() -> None:
    statuses = set(schema_enum("EvidenceExport", "status"))
    assert set(EXPORT_TERMINAL_STATUSES) | {"pending"} == statuses


def test_spec_copy_is_the_public_description() -> None:
    from spec_helpers import load_spec

    spec = load_spec()
    assert spec["openapi"].startswith("3.1")
    assert spec["info"]["license"]["identifier"] == "MIT"
    assert spec["servers"][0]["url"] == "https://app.empowsec.com"
