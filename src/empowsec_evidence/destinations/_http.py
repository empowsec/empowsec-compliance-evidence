"""HTTP for the cloud destinations: retries on 429 and 5xx that honour ``Retry-After``."""

from __future__ import annotations

import email.utils
import logging
import random
import time
from collections.abc import Callable
from typing import Any

import httpx

from .base import DestinationError

__all__ = ["DEFAULT_TIMEOUT", "new_http_client", "send"]

logger = logging.getLogger("empowsec_evidence")

DEFAULT_TIMEOUT = httpx.Timeout(120.0, connect=15.0)
_RETRY_STATUSES = frozenset({429, 500, 502, 503, 504})
_MAX_WAIT = 120.0


def new_http_client() -> httpx.Client:
    """TLS verification on, no redirects followed, timeouts set."""
    return httpx.Client(follow_redirects=False, timeout=DEFAULT_TIMEOUT)


def _retry_after(response: httpx.Response) -> float | None:
    value = response.headers.get("retry-after")
    if not value:
        return None
    try:
        return max(0.0, float(value))
    except ValueError:
        parsed = email.utils.parsedate_to_datetime(value)
        return max(0.0, parsed.timestamp() - time.time()) if parsed else None


def send(
    http: httpx.Client,
    method: str,
    url: str,
    *,
    what: str,
    sleep: Callable[[float], None] = time.sleep,
    max_retries: int = 5,
    expected: tuple[int, ...] = (200, 201),
    allow: tuple[int, ...] = (),
    **kwargs: Any,
) -> httpx.Response:
    """Send a request; retry 429/5xx and connection errors with backoff. Statuses in ``expected`` and
    ``allow`` are returned, anything else raises :class:`DestinationError` (without secrets)."""
    attempt = 0
    while True:
        try:
            response = http.request(method, url, **kwargs)
        except httpx.TransportError as exc:
            if attempt >= max_retries:
                raise DestinationError(f"{what}: could not connect ({type(exc).__name__})") from exc
            delay = min(_MAX_WAIT, 2.0**attempt) * (1 - 0.25 * random.random())  # noqa: S311 - jitter only
        else:
            if response.status_code in expected or response.status_code in allow:
                return response
            if response.status_code not in _RETRY_STATUSES or attempt >= max_retries:
                detail = response.text[:300].replace("\n", " ")
                raise DestinationError(f"{what}: HTTP {response.status_code} {detail}")
            delay = _retry_after(response) or min(_MAX_WAIT, 2.0**attempt) * (1 - 0.25 * random.random())  # noqa: S311
            delay = min(delay, _MAX_WAIT)
            logger.info("%s: HTTP %d, retrying in %.0f s", what, response.status_code, delay)
        attempt += 1
        sleep(delay)
