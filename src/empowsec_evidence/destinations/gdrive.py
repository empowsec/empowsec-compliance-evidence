"""Google Drive through a service account (Drive API v3).

Destination URI: ``gdrive://<folder id>[/<sub>/<folders>]``. The folder ID is the last part of the folder's
web address. Service accounts have no storage of their own, so use a folder in a **shared drive** and add
the service account to that shared drive as *Content manager* (it then sees nothing else). Folders are
created as needed; existing files are never replaced or deleted.

Credentials: ``EMPOWSEC_EVIDENCE_GDRIVE_CREDENTIALS`` (path of the service account JSON key file) or
``EMPOWSEC_EVIDENCE_GDRIVE_CREDENTIALS_JSON`` (the key itself, for CI secrets), or
``GOOGLE_APPLICATION_CREDENTIALS``. Needs the ``gdrive`` extra (``google-auth``).
"""

from __future__ import annotations

import json
import os
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

import httpx

from ._http import new_http_client, send
from .base import DestinationError, Outcome
from .sharepoint import TokenProvider

__all__ = ["DriveDestination", "drive_token_from_environment", "parse_gdrive_uri"]

DRIVE = "https://www.googleapis.com/drive/v3"
UPLOAD = "https://www.googleapis.com/upload/drive/v3"
DRIVE_SCOPE = "https://www.googleapis.com/auth/drive"
FOLDER_MIME = "application/vnd.google-apps.folder"
SHA_PROPERTY = "empowsecSha256"
_COMMON = {"supportsAllDrives": "true"}


def parse_gdrive_uri(uri: str) -> tuple[str, str]:
    """``gdrive://FOLDER_ID/a/b`` -> (``FOLDER_ID``, ``a/b``)."""
    folder_id, _, path = uri.split("://", 1)[1].partition("/")
    if not folder_id:
        raise DestinationError(f"{uri!r}: use gdrive://<folder id>[/<sub folder>].")
    return folder_id, path.strip("/")


def drive_token_from_environment() -> TokenProvider:  # pragma: no cover - needs google-auth and a key
    """A token provider from a service account key, using ``google-auth``."""
    try:
        from google.auth.transport.requests import Request
        from google.oauth2 import service_account
    except ImportError as exc:
        raise DestinationError(
            "Google Drive needs the gdrive extra: pip install 'empowsec-compliance-evidence[gdrive]'"
        ) from exc
    inline = os.environ.get("EMPOWSEC_EVIDENCE_GDRIVE_CREDENTIALS_JSON", "").strip()
    path = (
        os.environ.get("EMPOWSEC_EVIDENCE_GDRIVE_CREDENTIALS", "").strip()
        or os.environ.get("GOOGLE_APPLICATION_CREDENTIALS", "").strip()
    )
    if inline:
        credentials = service_account.Credentials.from_service_account_info(json.loads(inline), scopes=[DRIVE_SCOPE])
    elif path:
        credentials = service_account.Credentials.from_service_account_file(path, scopes=[DRIVE_SCOPE])
    else:
        raise DestinationError(
            "Google Drive needs EMPOWSEC_EVIDENCE_GDRIVE_CREDENTIALS (key file path), "
            "EMPOWSEC_EVIDENCE_GDRIVE_CREDENTIALS_JSON or GOOGLE_APPLICATION_CREDENTIALS."
        )

    def token() -> str:
        if not credentials.valid:
            credentials.refresh(Request())
        return str(credentials.token)

    return token


def _quote_query(value: str) -> str:
    return value.replace("\\", "\\\\").replace("'", "\\'")


class DriveDestination:
    def __init__(
        self,
        folder_id: str,
        path: str,
        token: TokenProvider,
        *,
        http: httpx.Client | None = None,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        self.folder_id = folder_id
        self.path = path.strip("/")
        self._token = token
        self._owns_http = http is None
        self._http = http or new_http_client()
        self._sleep = sleep
        self._folders: dict[str, str] = {"": folder_id}

    def describe(self) -> str:
        return f"gdrive://{self.folder_id}/{self.path}".rstrip("/")

    def _send(self, method: str, url: str, *, what: str, **kwargs: Any) -> httpx.Response:
        headers = {"Authorization": f"Bearer {self._token()}", **kwargs.pop("headers", {})}
        return send(self._http, method, url, what=what, sleep=self._sleep, headers=headers, **kwargs)

    def _children(self, parent: str, name: str, *, folder: bool) -> list[dict[str, Any]]:
        query = f"'{_quote_query(parent)}' in parents and name = '{_quote_query(name)}' and trashed = false"
        query += f" and mimeType {'=' if folder else '!='} '{FOLDER_MIME}'"
        response = self._send(
            "GET",
            f"{DRIVE}/files",
            what=f"Look up {name}",
            params={
                **_COMMON,
                "includeItemsFromAllDrives": "true",
                "q": query,
                "fields": "files(id,name,size,sha256Checksum,appProperties)",
                "pageSize": "10",
            },
        )
        return list(response.json().get("files", []))

    def _folder(self, path: str) -> str:
        if path in self._folders:
            return self._folders[path]
        parent_path, _, name = path.rpartition("/")
        parent = self._folder(parent_path)
        found = self._children(parent, name, folder=True)
        if found:
            folder_id = str(found[0]["id"])
        else:
            created = self._send(
                "POST",
                f"{DRIVE}/files",
                what=f"Create folder {path}",
                params={**_COMMON, "fields": "id"},
                json={"name": name, "mimeType": FOLDER_MIME, "parents": [parent]},
            ).json()
            folder_id = str(created["id"])
        self._folders[path] = folder_id
        return folder_id

    def upload(self, remote_path: str, local_path: Path, sha256: str, size: int) -> Outcome:
        full = f"{self.path}/{remote_path}" if self.path else remote_path
        folder_path, _, name = full.rpartition("/")
        parent = self._folder(folder_path)
        existing = self._children(parent, name, folder=False)
        if existing:
            item = existing[0]
            remote_hash = item.get("sha256Checksum") or (item.get("appProperties") or {}).get(SHA_PROPERTY)
            return "skipped" if str(remote_hash or "").lower() == sha256 else "conflict"
        session = self._send(
            "POST",
            f"{UPLOAD}/files",
            what=f"Start upload of {remote_path}",
            params={**_COMMON, "uploadType": "resumable", "fields": "id"},
            json={"name": name, "parents": [parent], "appProperties": {SHA_PROPERTY: sha256}},
            headers={"X-Upload-Content-Length": str(size), "X-Upload-Content-Type": "application/octet-stream"},
        )
        location = session.headers.get("location")
        if not location:
            raise DestinationError(f"Start upload of {remote_path}: no upload URL in the answer")
        send(
            self._http,
            "PUT",
            location,
            what=f"Upload {remote_path}",
            sleep=self._sleep,
            content=local_path.read_bytes(),
            headers={"Authorization": f"Bearer {self._token()}", "Content-Type": "application/octet-stream"},
        )
        return "uploaded"

    def close(self) -> None:
        if self._owns_http:
            self._http.close()
