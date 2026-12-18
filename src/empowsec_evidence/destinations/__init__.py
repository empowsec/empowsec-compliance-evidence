"""Destinations for evidence folders: ``open_destination("s3://bucket/prefix")`` and friends.

To add a destination, implement :class:`Destination` (``describe``, ``upload``, ``close``) and add its
URI scheme to :func:`open_destination`.
"""

from __future__ import annotations

from pathlib import Path

from ._http import new_http_client
from .base import Destination, DestinationError, Outcome, UploadReport, upload_run
from .gdrive import DriveDestination, drive_token_from_environment, parse_gdrive_uri
from .local import LocalDestination
from .s3 import S3Destination, parse_s3_uri, s3_client_from_environment
from .sharepoint import GraphDestination, graph_token_from_environment, parse_sharepoint_uri

__all__ = [
    "Destination",
    "DestinationError",
    "DriveDestination",
    "GraphDestination",
    "LocalDestination",
    "Outcome",
    "S3Destination",
    "UploadReport",
    "open_destination",
    "upload_run",
]

SCHEMES = ("sharepoint://", "onedrive://", "gdrive://", "s3://", "file://")


def open_destination(uri: str, *, sharepoint_library: str | None = None) -> Destination:
    """A destination from its URI:

    - a path or ``file:///path``: a local folder or network share
    - ``sharepoint://<host>/sites/<site>[/<folder>]`` (``onedrive://`` is the same)
    - ``gdrive://<folder id>[/<sub folder>]``
    - ``s3://<bucket>[/<prefix>]``
    """
    lower = uri.lower()
    if lower.startswith(("sharepoint://", "onedrive://")):
        host, site_path, folder = parse_sharepoint_uri(uri)
        http = new_http_client()
        return GraphDestination(
            host,
            site_path,
            folder,
            graph_token_from_environment(http),
            library=sharepoint_library,
            http=http,
            owns_http=True,
        )
    if lower.startswith("gdrive://"):
        folder_id, path = parse_gdrive_uri(uri)
        return DriveDestination(folder_id, path, drive_token_from_environment())
    if lower.startswith("s3://"):
        bucket, prefix = parse_s3_uri(uri)
        return S3Destination(bucket, prefix, s3_client_from_environment())
    if lower.startswith("file://"):
        path = uri[len("file://") :]
        if len(path) > 2 and path[0] == "/" and path[2] == ":":  # file:///C:/Evidence
            path = path[1:]
        return LocalDestination(Path(path))
    if "://" in uri:
        raise DestinationError(f"Unknown destination {uri!r}. Supported: a folder path, {', '.join(SCHEMES)}")
    return LocalDestination(Path(uri))
