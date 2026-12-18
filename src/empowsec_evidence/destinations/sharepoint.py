"""SharePoint Online and OneDrive for Business through Microsoft Graph, app-only.

Destination URI: ``sharepoint://<host>/<sites|teams|personal>/<name>[/<folder>/...]``, for example
``sharepoint://example.sharepoint.com/sites/Compliance/EmpowSec`` (the folder is created in the site's
default document library) or ``sharepoint://example-my.sharepoint.com/personal/jane_example_com/Evidence``
(a OneDrive for Business, which is a SharePoint site too).

Least privilege: give the app registration (or the managed identity) the Graph application permission
``Sites.Selected`` and grant it ``write`` on the one site; see the README. Files are created with
``conflictBehavior=fail``: an existing file is never replaced.
"""

from __future__ import annotations

import datetime as dt
import logging
import os
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any, Protocol
from urllib.parse import quote

import httpx

from ._http import new_http_client, send
from .base import DestinationError, Outcome
from .quickxor import quickxor_file

__all__ = [
    "ClientSecretToken",
    "GraphDestination",
    "ManagedIdentityToken",
    "TokenProvider",
    "graph_token_from_environment",
    "parse_sharepoint_uri",
]

logger = logging.getLogger("empowsec_evidence")

GRAPH = "https://graph.microsoft.com/v1.0"
GRAPH_SCOPE = "https://graph.microsoft.com/.default"
LOGIN = "https://login.microsoftonline.com"
SIMPLE_UPLOAD_LIMIT = 4 * 1024 * 1024
"""Graph accepts a single PUT up to 4 MiB; larger files use an upload session."""
CHUNK_SIZE = 10 * 320 * 1024
"""Upload session chunks must be multiples of 320 KiB."""
_SITE_KINDS = ("sites", "teams", "personal")


class TokenProvider(Protocol):
    def __call__(self) -> str: ...


class _CachedToken:
    def __init__(self, clock: Callable[[], float]) -> None:
        self._clock = clock
        self._token: str | None = None
        self._expires = 0.0

    def _fetch(self) -> tuple[str, float]:
        raise NotImplementedError

    def __call__(self) -> str:
        if self._token is None or self._clock() >= self._expires - 300:
            self._token, lifetime = self._fetch()
            self._expires = self._clock() + lifetime
        return self._token


class ClientSecretToken(_CachedToken):
    """App-only token of an Entra ID app registration (client credentials with a client secret)."""

    def __init__(
        self,
        tenant_id: str,
        client_id: str,
        client_secret: str,
        http: httpx.Client,
        *,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        super().__init__(clock)
        self._tenant_id = tenant_id
        self._client_id = client_id
        self._client_secret = client_secret
        self._http = http
        self._sleep = sleep

    def __repr__(self) -> str:
        return (
            f"ClientSecretToken(tenant_id={self._tenant_id!r}, client_id={self._client_id!r}, client_secret=<redacted>)"
        )

    def _fetch(self) -> tuple[str, float]:
        response = send(
            self._http,
            "POST",
            f"{LOGIN}/{quote(self._tenant_id, safe='')}/oauth2/v2.0/token",
            what="Microsoft Entra ID token",
            sleep=self._sleep,
            data={
                "grant_type": "client_credentials",
                "client_id": self._client_id,
                "client_secret": self._client_secret,
                "scope": GRAPH_SCOPE,
            },
        )
        body = response.json()
        return str(body["access_token"]), float(body.get("expires_in", 3600))


class ManagedIdentityToken(_CachedToken):
    """Token of the managed identity of an Azure Function or App Service (no secret to store)."""

    def __init__(
        self,
        endpoint: str,
        identity_header: str,
        http: httpx.Client,
        *,
        client_id: str | None = None,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        super().__init__(clock)
        self._endpoint = endpoint
        self._identity_header = identity_header
        self._client_id = client_id
        self._http = http
        self._sleep = sleep

    def __repr__(self) -> str:
        return f"ManagedIdentityToken(endpoint={self._endpoint!r}, client_id={self._client_id!r})"

    def _fetch(self) -> tuple[str, float]:
        params = {"resource": "https://graph.microsoft.com", "api-version": "2019-08-01"}
        if self._client_id:
            params["client_id"] = self._client_id
        response = send(
            self._http,
            "GET",
            self._endpoint,
            what="Managed identity token",
            sleep=self._sleep,
            params=params,
            headers={"X-IDENTITY-HEADER": self._identity_header},
        )
        body = response.json()
        expires_on = float(body.get("expires_on", 0) or 0)
        lifetime = expires_on - dt.datetime.now(dt.timezone.utc).timestamp() if expires_on else 3600.0
        return str(body["access_token"]), max(lifetime, 60.0)


def graph_token_from_environment(http: httpx.Client, *, sleep: Callable[[float], None] = time.sleep) -> TokenProvider:
    """``EMPOWSEC_EVIDENCE_GRAPH_TENANT_ID`` + ``..._CLIENT_ID`` + ``..._CLIENT_SECRET``, or else the managed
    identity of an Azure Function / App Service (``IDENTITY_ENDPOINT`` + ``IDENTITY_HEADER``; set
    ``EMPOWSEC_EVIDENCE_GRAPH_CLIENT_ID`` to pick a user-assigned identity)."""
    tenant = os.environ.get("EMPOWSEC_EVIDENCE_GRAPH_TENANT_ID", "").strip()
    client_id = os.environ.get("EMPOWSEC_EVIDENCE_GRAPH_CLIENT_ID", "").strip()
    secret = os.environ.get("EMPOWSEC_EVIDENCE_GRAPH_CLIENT_SECRET", "").strip()
    if tenant and client_id and secret:
        return ClientSecretToken(tenant, client_id, secret, http, sleep=sleep)
    endpoint = os.environ.get("IDENTITY_ENDPOINT", "").strip()
    header = os.environ.get("IDENTITY_HEADER", "").strip()
    if endpoint and header:
        return ManagedIdentityToken(endpoint, header, http, client_id=client_id or None, sleep=sleep)
    raise DestinationError(
        "SharePoint/OneDrive needs EMPOWSEC_EVIDENCE_GRAPH_TENANT_ID, EMPOWSEC_EVIDENCE_GRAPH_CLIENT_ID and "
        "EMPOWSEC_EVIDENCE_GRAPH_CLIENT_SECRET, or a managed identity (Azure Functions / App Service)."
    )


def parse_sharepoint_uri(uri: str) -> tuple[str, str, str]:
    """``sharepoint://host/sites/Name/a/b`` -> (host, ``sites/Name``, ``a/b``)."""
    rest = uri.split("://", 1)[1].strip("/")
    parts = [part for part in rest.split("/") if part]
    if len(parts) < 3 or parts[1].lower() not in _SITE_KINDS:
        raise DestinationError(
            f"{uri!r}: use sharepoint://<host>/sites/<site>[/<folder>] (or /teams/... or /personal/...)."
        )
    return parts[0], f"{parts[1]}/{parts[2]}", "/".join(parts[3:])


def _encode_path(path: str) -> str:
    return "/".join(quote(part, safe="") for part in path.split("/") if part)


class GraphDestination:
    def __init__(
        self,
        host: str,
        site_path: str,
        folder: str,
        token: TokenProvider,
        *,
        library: str | None = None,
        http: httpx.Client | None = None,
        owns_http: bool | None = None,
        sleep: Callable[[float], None] = time.sleep,
        simple_upload_limit: int = SIMPLE_UPLOAD_LIMIT,
        chunk_size: int = CHUNK_SIZE,
    ) -> None:
        self.host = host
        self.site_path = site_path
        self.folder = folder.strip("/")
        self.library = library
        self._token = token
        self._owns_http = http is None if owns_http is None else owns_http
        self._http = http or new_http_client()
        self._sleep = sleep
        self._simple_upload_limit = simple_upload_limit
        self._chunk_size = chunk_size
        self._drive_id: str | None = None

    def describe(self) -> str:
        library = f" (library {self.library})" if self.library else ""
        return f"sharepoint://{self.host}/{self.site_path}/{self.folder}{library}".rstrip("/")

    def _send(self, method: str, url: str, *, what: str, **kwargs: Any) -> httpx.Response:
        headers = {"Authorization": f"Bearer {self._token()}", **kwargs.pop("headers", {})}
        return send(self._http, method, url, what=what, sleep=self._sleep, headers=headers, **kwargs)

    def _drive(self) -> str:
        if self._drive_id is None:
            site = self._send(
                "GET",
                f"{GRAPH}/sites/{quote(self.host, safe='')}:/{_encode_path(self.site_path)}",
                what=f"SharePoint site {self.site_path}",
                params={"$select": "id"},
            ).json()
            site_id = quote(str(site["id"]), safe="")
            if self.library:
                drives = self._send(
                    "GET", f"{GRAPH}/sites/{site_id}/drives", what="SharePoint document libraries"
                ).json()
                match = next((d for d in drives.get("value", []) if d.get("name") == self.library), None)
                if match is None:
                    raise DestinationError(f"The site {self.site_path} has no document library named {self.library!r}.")
                self._drive_id = str(match["id"])
            else:
                drive = self._send("GET", f"{GRAPH}/sites/{site_id}/drive", what="SharePoint document library").json()
                self._drive_id = str(drive["id"])
        return self._drive_id

    def _item_url(self, remote_path: str) -> str:
        full = f"{self.folder}/{remote_path}" if self.folder else remote_path
        return f"{GRAPH}/drives/{quote(self._drive(), safe='')}/root:/{_encode_path(full)}"

    def _existing(self, remote_path: str) -> dict[str, Any] | None:
        response = self._send(
            "GET",
            self._item_url(remote_path),
            what=f"Look up {remote_path}",
            params={"$select": "id,size,file,folder"},
            allow=(404,),
        )
        return None if response.status_code == 404 else dict(response.json())

    @staticmethod
    def _same(item: dict[str, Any], local_path: Path, sha256: str, size: int) -> bool:
        if "file" not in item or int(item.get("size", -1)) != size:
            return False
        hashes = (item.get("file") or {}).get("hashes") or {}
        if hashes.get("sha256Hash"):
            return str(hashes["sha256Hash"]).lower() == sha256
        if hashes.get("quickXorHash"):
            return str(hashes["quickXorHash"]) == quickxor_file(local_path)
        return False

    def upload(self, remote_path: str, local_path: Path, sha256: str, size: int) -> Outcome:
        existing = self._existing(remote_path)
        if existing is not None:
            return "skipped" if self._same(existing, local_path, sha256, size) else "conflict"
        if size <= self._simple_upload_limit:
            response = self._send(
                "PUT",
                f"{self._item_url(remote_path)}:/content",
                what=f"Upload {remote_path}",
                params={"@microsoft.graph.conflictBehavior": "fail"},
                content=local_path.read_bytes(),
                headers={"Content-Type": "application/octet-stream"},
                allow=(409,),
            )
        else:
            response = self._upload_session(remote_path, local_path, size)
        if response.status_code == 409:  # created meanwhile (for example by a retried request)
            again = self._existing(remote_path)
            return "skipped" if again is not None and self._same(again, local_path, sha256, size) else "conflict"
        return "uploaded"

    def _upload_session(self, remote_path: str, local_path: Path, size: int) -> httpx.Response:
        session = self._send(
            "POST",
            f"{self._item_url(remote_path)}:/createUploadSession",
            what=f"Upload session for {remote_path}",
            json={"item": {"@microsoft.graph.conflictBehavior": "fail"}},
            allow=(409,),
        )
        if session.status_code == 409:
            return session
        upload_url = str(session.json()["uploadUrl"])
        response = session
        with local_path.open("rb") as handle:
            start = 0
            while start < size:
                chunk = handle.read(self._chunk_size)
                end = start + len(chunk) - 1
                # The pre-authenticated upload URL must not receive the Authorization header.
                response = send(
                    self._http,
                    "PUT",
                    upload_url,
                    what=f"Upload {remote_path} bytes {start}-{end}",
                    sleep=self._sleep,
                    content=chunk,
                    headers={"Content-Range": f"bytes {start}-{end}/{size}", "Content-Length": str(len(chunk))},
                    expected=(200, 201, 202),
                    allow=(409,),
                )
                if response.status_code == 409:
                    return response
                start = end + 1
        return response

    def close(self) -> None:
        if self._owns_http:
            self._http.close()
