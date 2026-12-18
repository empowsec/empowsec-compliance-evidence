"""Amazon S3 and S3-compatible storage (MinIO, Wasabi, Cloudflare R2, ...), with ``boto3``.

Destination URI: ``s3://<bucket>[/<prefix>]``. Credentials and region come from the usual AWS sources
(``AWS_ACCESS_KEY_ID``/``AWS_SECRET_ACCESS_KEY``, ``AWS_PROFILE``, an instance or task role ...); for
S3-compatible services set ``AWS_ENDPOINT_URL`` (or ``EMPOWSEC_EVIDENCE_S3_ENDPOINT_URL``). The SHA-256 of
each file is stored as object metadata (``x-amz-meta-sha256``) and compared on the next run. Needs
``s3:GetObject`` and ``s3:PutObject`` on the prefix, and ``s3:ListBucket`` limited to the prefix (without it,
S3 answers 403 instead of 404 for a file that is not there yet). Nothing is overwritten or deleted. Combine
with S3 Object Lock (compliance mode) for write-once evidence.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any, Protocol

from .base import DestinationError, Outcome

__all__ = ["S3Client", "S3Destination", "parse_s3_uri", "s3_client_from_environment"]

_NOT_FOUND = {"404", "NoSuchKey", "NotFound"}
_DENIED = {"403", "AccessDenied", "Forbidden"}


class S3Client(Protocol):
    """The two ``boto3`` S3 client methods this destination uses."""

    def head_object(self, *, Bucket: str, Key: str) -> dict[str, Any]: ...  # noqa: N803 - boto3 names

    def put_object(self, **kwargs: Any) -> dict[str, Any]: ...


def parse_s3_uri(uri: str) -> tuple[str, str]:
    rest = uri.split("://", 1)[1]
    bucket, _, prefix = rest.partition("/")
    if not bucket:
        raise DestinationError(f"{uri!r}: use s3://<bucket>[/<prefix>].")
    return bucket, prefix.strip("/")


def s3_client_from_environment() -> S3Client:  # pragma: no cover - needs boto3
    try:
        import boto3
    except ImportError as exc:
        raise DestinationError("S3 needs the s3 extra: pip install 'empowsec-compliance-evidence[s3]'") from exc
    endpoint = os.environ.get("EMPOWSEC_EVIDENCE_S3_ENDPOINT_URL", "").strip() or None
    client: S3Client = boto3.client("s3", endpoint_url=endpoint)
    return client


def _error_code(exc: Exception) -> str:
    response = getattr(exc, "response", None)
    if isinstance(response, dict):
        return str((response.get("Error") or {}).get("Code", ""))
    return ""


class S3Destination:
    def __init__(self, bucket: str, prefix: str, client: S3Client) -> None:
        self.bucket = bucket
        self.prefix = prefix.strip("/")
        self._client = client

    def describe(self) -> str:
        return f"s3://{self.bucket}/{self.prefix}".rstrip("/")

    def upload(self, remote_path: str, local_path: Path, sha256: str, size: int) -> Outcome:
        key = f"{self.prefix}/{remote_path}" if self.prefix else remote_path
        try:
            head = self._client.head_object(Bucket=self.bucket, Key=key)
        except Exception as exc:
            code = _error_code(exc)
            if code in _DENIED:
                raise DestinationError(
                    f"s3://{self.bucket}/{key}: access denied ({code}). Grant s3:GetObject and s3:PutObject on the "
                    "prefix and s3:ListBucket limited to it (S3 answers 403 for missing files without ListBucket)."
                ) from exc
            if code not in _NOT_FOUND:
                raise DestinationError(f"s3://{self.bucket}/{key}: {code or type(exc).__name__}") from exc
        else:
            metadata = {name.lower(): value for name, value in (head.get("Metadata") or {}).items()}
            same = metadata.get("sha256") == sha256 and int(head.get("ContentLength", size)) == size
            return "skipped" if same else "conflict"
        try:
            self._client.put_object(
                Bucket=self.bucket,
                Key=key,
                Body=local_path.read_bytes(),
                ContentType=_content_type(local_path.name),
                Metadata={"sha256": sha256},
            )
        except Exception as exc:
            raise DestinationError(f"s3://{self.bucket}/{key}: {_error_code(exc) or type(exc).__name__}") from exc
        return "uploaded"

    def close(self) -> None:
        return None


def _content_type(name: str) -> str:
    suffix = name.rsplit(".", 1)[-1].lower() if "." in name else ""
    return {
        "json": "application/json",
        "csv": "text/csv; charset=utf-8",
        "md": "text/markdown; charset=utf-8",
        "html": "text/html; charset=utf-8",
    }.get(suffix, "text/plain; charset=utf-8")
