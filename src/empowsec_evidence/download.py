"""Download the file of an evidence export (``companyDownloadEvidenceExport``) and check its checksum.

The ``empowsec`` client 0.1 has no method for this operation yet, so the request goes through the client's
own transport: the same credential (API key or OAuth token), timeouts, retries on 429/5xx honouring
``Retry-After`` and error classes as every other call. The transport decodes the JSON answer; the exact
bytes for the checksum come from the response itself, which the :class:`RequestRecorder` captures.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from typing import Any

from empowsec import APIError, CompanyClient
from empowsec._operations import Operation

from .operations import USED_OPERATIONS
from .recorder import RequestRecorder

__all__ = ["CHECKSUM_HEADER", "DOWNLOAD_OPERATION_ID", "DownloadedExport", "download_export"]

DOWNLOAD_OPERATION_ID = "companyDownloadEvidenceExport"
CHECKSUM_HEADER = "X-EmpowSec-Checksum-SHA256"

_used = USED_OPERATIONS[DOWNLOAD_OPERATION_ID]
_OPERATION = Operation(DOWNLOAD_OPERATION_ID, "GET", _used.path, _used.scopes)
_FILENAME = re.compile(r'filename="?(empowsec-evidence-export-\d+-\d{4}-\d{2}-\d{2}\.json)"?(?:;|$)')


@dataclass(frozen=True)
class DownloadedExport:
    content: bytes
    """The body as received (after any content decoding), byte for byte."""
    sha256: str
    """SHA-256 (hex) of :attr:`content`."""
    header_checksum: str | None
    """The ``X-EmpowSec-Checksum-SHA256`` header, lower-cased."""
    filename: str | None
    """The file name of ``Content-Disposition``, when it has the documented form."""


def download_export(client: CompanyClient, recorder: RequestRecorder, export_id: Any) -> DownloadedExport:
    """GET the export file. Raises the client's :class:`empowsec.APIError` subclasses on error answers."""
    transport = client._transport  # the client's own transport, until it has a method for this
    with recorder.capture() as responses:
        transport.request(_OPERATION, path_params={"export": export_id})
    response = next((item for item in reversed(responses) if item.is_success), None)
    if response is None:  # pragma: no cover - the transport returns only after a success
        raise APIError("The export download returned no successful response.", status_code=0)
    content = response.content
    header = response.headers.get(CHECKSUM_HEADER)
    match = _FILENAME.search(response.headers.get("Content-Disposition", ""))
    return DownloadedExport(
        content=content,
        sha256=hashlib.sha256(content).hexdigest(),
        header_checksum=header.strip().lower() if header else None,
        filename=match.group(1) if match else None,
    )
