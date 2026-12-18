"""Retries of the destination HTTP helper and the request recorder's URL masking."""

from __future__ import annotations

import os
from pathlib import Path

import httpx
import pytest
import respx

from empowsec_evidence.destinations import LocalDestination
from empowsec_evidence.destinations._http import send
from empowsec_evidence.destinations.base import DestinationError
from empowsec_evidence.files import sha256_file
from empowsec_evidence.recorder import safe_url

URL = "https://storage.example.com/item"


def test_connection_errors_are_retried_then_reported() -> None:
    sleeps: list[float] = []
    with respx.mock() as router:
        route = router.get(URL).mock(side_effect=httpx.ConnectError("refused"))
        with pytest.raises(DestinationError, match=r"could not connect \(ConnectError\)"):
            send(httpx.Client(), "GET", URL, what="Item", sleep=sleeps.append, max_retries=2)
    assert route.call_count == 3
    assert len(sleeps) == 2


def test_http_date_retry_after_and_5xx() -> None:
    sleeps: list[float] = []
    with respx.mock() as router:
        router.get(URL).mock(
            side_effect=[
                httpx.Response(503, headers={"Retry-After": "Wed, 01 Jan 2020 00:00:00 GMT"}),
                httpx.Response(500),
                httpx.Response(200, json={}),
            ]
        )
        response = send(httpx.Client(), "GET", URL, what="Item", sleep=sleeps.append)
    assert response.status_code == 200
    assert len(sleeps) == 2
    assert all(0 < wait <= 120 for wait in sleeps)


def test_errors_after_the_retries() -> None:
    with respx.mock() as router:
        router.get(URL).mock(return_value=httpx.Response(500, text="boom"))
        with pytest.raises(DestinationError, match="Item: HTTP 500 boom"):
            send(httpx.Client(), "GET", URL, what="Item", sleep=lambda _: None, max_retries=1)


def test_safe_url_masks_secret_parameters() -> None:
    url = httpx.URL("https://api.example.com/x?from=2026-11-01&api_key=abc&token=def&sig=1")
    assert (
        safe_url(url)
        == "https://api.example.com/x?from=2026-11-01&api_key=%3Credacted%3E&token=%3Credacted%3E&sig=%3Credacted%3E"
    )
    assert safe_url(httpx.URL("https://api.example.com/x")) == "https://api.example.com/x"


def test_local_copy_without_hard_links(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    source = tmp_path / "a.txt"
    source.write_text("evidence")
    digest = sha256_file(source)

    def no_links(src: object, dst: object) -> None:
        raise OSError("hard links not supported")

    monkeypatch.setattr(os, "link", no_links)
    destination = LocalDestination(tmp_path / "share")
    assert destination.upload("2026-11/run/a.txt", source, digest, 8) == "uploaded"
    assert (tmp_path / "share/2026-11/run/a.txt").read_text() == "evidence"
    assert destination.upload("2026-11/run/a.txt", source, digest, 8) == "skipped"
    assert not list((tmp_path / "share").rglob("*.partial"))
