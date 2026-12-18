"""The destination interface and the upload of a run folder."""

from __future__ import annotations

import logging
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal, Protocol

from ..manifest import run_files, verify_run

__all__ = ["Destination", "DestinationError", "Outcome", "UploadReport", "upload_run"]

logger = logging.getLogger("empowsec_evidence")

Outcome = Literal["uploaded", "skipped", "conflict"]
"""``uploaded``: the file was stored. ``skipped``: the same content (same hash) is already there.
``conflict``: a different file already has that name; it was left as it is (nothing is overwritten)."""


class DestinationError(Exception):
    """A destination could not be reached or refused a request."""


class Destination(Protocol):
    """Where a run folder is copied to. Implementations never delete and never overwrite."""

    def describe(self) -> str:
        """A human-readable location without secrets, for logs."""
        ...

    def upload(self, remote_path: str, local_path: Path, sha256: str, size: int) -> Outcome:
        """Store ``local_path`` at ``remote_path`` (relative, forward slashes) unless it is there already."""
        ...

    def close(self) -> None: ...


@dataclass
class UploadReport:
    destination: str
    uploaded: list[str] = field(default_factory=list)
    skipped: list[str] = field(default_factory=list)
    conflicts: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return not self.conflicts


def upload_run(
    run_dir: Path,
    destination: Destination,
    *,
    progress: Callable[[str, Outcome], None] | None = None,
) -> UploadReport:
    """Copy a run folder to a destination as ``<period>/<run id>/...``.

    The folder is verified first (a changed or missing file stops the upload). Content files go first,
    ``manifest.json`` next and ``SHA256SUMS`` last, so a destination holding ``SHA256SUMS`` holds the whole
    run. Running it again uploads only what is missing.
    """
    verification = verify_run(run_dir)
    if not verification.ok:
        raise DestinationError(
            f"{run_dir} does not match its manifest, nothing uploaded: " + "; ".join(verification.problems)
        )
    prefix = f"{run_dir.parent.name}/{run_dir.name}"
    report = UploadReport(destination.describe())
    for item in run_files(run_dir):
        remote = f"{prefix}/{item.path}"
        outcome = destination.upload(remote, run_dir / item.path, item.sha256, item.bytes)
        {"uploaded": report.uploaded, "skipped": report.skipped, "conflict": report.conflicts}[outcome].append(remote)
        if outcome == "conflict":
            logger.error("%s: a different file already exists at %s; left unchanged", destination.describe(), remote)
        if progress:
            progress(remote, outcome)
    return report
