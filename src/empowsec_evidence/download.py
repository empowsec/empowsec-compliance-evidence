"""Download the file of an evidence export (``companyDownloadEvidenceExport``) and check its checksum.

The request goes through ``client.governance.exports.download()`` of the ``empowsec`` client: the same
credential (API key or OAuth token), timeouts, retries on 429/5xx honouring ``Retry-After`` and error
classes as every other call. It returns the exact bytes received with the ``X-EmpowSec-Checksum-SHA256``
header; :func:`check_export` compares their SHA-256 with that header and with the export list.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal

from empowsec import ChecksumMismatchError, CompanyClient, EvidenceExportFile
from empowsec.downloads import CHECKSUM_HEADER

__all__ = ["CHECKSUM_HEADER", "DOWNLOAD_OPERATION_ID", "ExportCheck", "check_export", "download_export"]

DOWNLOAD_OPERATION_ID = "companyDownloadEvidenceExport"


@dataclass(frozen=True)
class ExportCheck:
    """The result of comparing a downloaded export with its checksums."""

    status: Literal["verified", "unverified", "checksum_mismatch"]
    sha256: str
    """SHA-256 (hex) of the downloaded bytes."""
    header_checksum: str | None
    """The ``X-EmpowSec-Checksum-SHA256`` header, lower-cased."""
    listed_checksum: str | None
    """``checksum_sha256`` of the export in the export list, lower-cased."""


def download_export(client: CompanyClient, export_id: int) -> EvidenceExportFile:
    """GET the export file. Raises the client's :class:`empowsec.APIError` subclasses on error answers."""
    return client.governance.exports.download(export_id)


def check_export(file: EvidenceExportFile, listed_checksum: object) -> ExportCheck:
    """Compare the file's SHA-256 with the response header and with the checksum of the export list.

    ``verified`` needs at least one of them and every one present to match; ``unverified`` means neither
    was available.
    """
    listed = listed_checksum.strip().lower() if isinstance(listed_checksum, str) and listed_checksum.strip() else None
    try:
        file.verify(listed)
    except ChecksumMismatchError as exc:
        status: Literal["unverified", "checksum_mismatch"] = (
            "unverified" if exc.expected is None else "checksum_mismatch"
        )
        return ExportCheck(status, exc.actual, file.checksum_sha256, listed)
    return ExportCheck("verified", file.sha256, file.checksum_sha256, listed)
