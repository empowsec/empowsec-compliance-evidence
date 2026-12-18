"""Record which API requests produced the evidence: method, URL, status and time, for the manifest.

Credentials travel in headers, which are never recorded. Query parameters are dates and filters; any
parameter whose name looks like a secret is masked all the same.
"""

from __future__ import annotations

import datetime as dt
import time
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import asdict, dataclass
from typing import Any

import httpx

__all__ = ["ApiCall", "RequestRecorder"]

_SECRET_HINTS = ("key", "token", "secret", "password", "signature", "sig")
_STARTED = "empowsec_evidence_started"


@dataclass(frozen=True)
class ApiCall:
    operation_id: str | None
    method: str
    url: str
    status: int
    requested_at: str
    duration_ms: int

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def safe_url(url: httpx.URL) -> str:
    """The URL with any secret-looking query parameter masked."""
    params = [
        (name, "<redacted>" if any(hint in name.lower() for hint in _SECRET_HINTS) else value)
        for name, value in url.params.multi_items()
    ]
    return str(url.copy_with(params=params)) if params else str(url.copy_with(query=None))


class RequestRecorder:
    """Collects an :class:`ApiCall` for every response the EmpowSec client receives."""

    def __init__(self) -> None:
        self.calls: list[ApiCall] = []
        self._operation: str | None = None
        self._captures: list[list[httpx.Response]] = []

    @contextmanager
    def operation(self, operation_id: str) -> Iterator[None]:
        """Label the requests sent inside the block with the API operation they belong to."""
        previous, self._operation = self._operation, operation_id
        try:
            yield
        finally:
            self._operation = previous

    @contextmanager
    def capture(self) -> Iterator[list[httpx.Response]]:
        """Collect the responses received inside the block (their bodies are read once the call returns)."""
        responses: list[httpx.Response] = []
        self._captures.append(responses)
        try:
            yield responses
        finally:
            self._captures.remove(responses)

    def _on_request(self, request: httpx.Request) -> None:
        request.extensions[_STARTED] = (time.monotonic(), dt.datetime.now(dt.timezone.utc))

    def _on_response(self, response: httpx.Response) -> None:
        request = response.request
        started = request.extensions.get(_STARTED)
        if started is None:  # pragma: no cover - the request hook always runs first
            started = (time.monotonic(), dt.datetime.now(dt.timezone.utc))
        monotonic_start, wall_start = started
        operation = self._operation
        if request.url.path.endswith("/oauth/token"):
            operation = "companyIssueToken"
        self.calls.append(
            ApiCall(
                operation_id=operation,
                method=request.method,
                url=safe_url(request.url),
                status=response.status_code,
                requested_at=wall_start.replace(microsecond=0).isoformat(),
                duration_ms=int((time.monotonic() - monotonic_start) * 1000),
            )
        )
        for responses in self._captures:
            responses.append(response)

    def http_client(self, timeout: float = 60.0) -> httpx.Client:
        """An ``httpx`` client for :class:`empowsec.CompanyClient`: TLS verification on, no redirects."""
        return httpx.Client(
            follow_redirects=False,
            timeout=httpx.Timeout(timeout, connect=10.0),
            event_hooks={"request": [self._on_request], "response": [self._on_response]},
        )

    def operations_called(self) -> set[str]:
        return {call.operation_id for call in self.calls if call.operation_id}
