"""The empowsec API operations this tool calls, by ``operationId`` of the OpenAPI description.

``tests/test_parity.py`` checks every entry against ``spec/empowsec-api.yaml`` (method, path and scopes)
and checks that a full collection calls each of them. Only ``companyCreateEvidenceExport`` writes
anything (an export record); every other operation reads.
"""

from __future__ import annotations

from dataclasses import dataclass

__all__ = ["USED_OPERATIONS", "UsedOperation"]


@dataclass(frozen=True)
class UsedOperation:
    method: str
    path: str
    scopes: tuple[str, ...]
    """The scopes of which the credential needs one."""
    purpose: str


_C = "/api/v1/company"
_REPORTS = ("reports:read",)
_GOV_READ = ("governance:read", "mail_security.governance:read")
_GOV_WRITE = ("governance:write", "mail_security.governance:write")

USED_OPERATIONS: dict[str, UsedOperation] = {
    "companyTrainingReport": UsedOperation(
        "GET", f"{_C}/reports/training", (*_REPORTS, "training:read"), "Awareness training report for the period"
    ),
    "companyPhishingReport": UsedOperation(
        "GET", f"{_C}/reports/phishing", (*_REPORTS, "phishing:read"), "E-mail phishing simulation report"
    ),
    "companySmsReport": UsedOperation(
        "GET", f"{_C}/reports/phishing-sms", (*_REPORTS, "phishing:read"), "SMS phishing simulation report"
    ),
    "companyVoiceReport": UsedOperation(
        "GET", f"{_C}/reports/phishing-voice", (*_REPORTS, "phishing:read"), "Voice phishing simulation report"
    ),
    "companyRiskScores": UsedOperation(
        "GET", f"{_C}/reports/risk-scores", (*_REPORTS, "phishing:read"), "Risk score snapshot (opt-in)"
    ),
    "companyGovernanceReport": UsedOperation(
        "GET",
        f"{_C}/reports/governance",
        (*_REPORTS, "mail_security.governance:read"),
        "Governance report: controls, evidence matrix, audit trail",
    ),
    "companyListCompliancePacks": UsedOperation(
        "GET", f"{_C}/governance/compliance-packs", _GOV_READ, "Compliance packs and control status"
    ),
    "companyGetControlEvidence": UsedOperation(
        "GET", f"{_C}/governance/compliance-controls/{{control}}/evidence", _GOV_READ, "Evidence of each control"
    ),
    "companyListGovernanceEvidence": UsedOperation(
        "GET", f"{_C}/governance/evidence", _GOV_READ, "Governance evidence events of the period"
    ),
    "companySiemHealth": UsedOperation(
        "GET", f"{_C}/governance/siem-connectors/health", _GOV_READ, "SIEM connector delivery health"
    ),
    "companyCreateEvidenceExport": UsedOperation(
        "POST", f"{_C}/governance/evidence-exports", _GOV_WRITE, "Create an evidence export of the period"
    ),
    "companyListEvidenceExports": UsedOperation(
        "GET", f"{_C}/governance/evidence-exports", _GOV_READ, "Wait for the export to be ready"
    ),
    "companyDownloadEvidenceExport": UsedOperation(
        "GET",
        f"{_C}/governance/evidence-exports/{{export}}/download",
        _GOV_READ,
        "Download the export file and check its SHA-256 checksum",
    ),
}
