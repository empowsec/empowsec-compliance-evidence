"""``manifest.json`` and ``SHA256SUMS``: what a run collected and how to prove nothing changed since.

``manifest.json`` lists every file of the run folder (except itself and ``SHA256SUMS``) with its SHA-256.
``SHA256SUMS`` lists every file including ``manifest.json``, in the format of ``sha256sum -c``.
"""

from __future__ import annotations

import json
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .files import FileEntry, sha256_file

__all__ = [
    "MANIFEST_NAME",
    "MANIFEST_SCHEMA",
    "SUMS_NAME",
    "RunFile",
    "VerifyResult",
    "run_files",
    "verify_run",
    "write_manifest",
]

MANIFEST_NAME = "manifest.json"
SUMS_NAME = "SHA256SUMS"
MANIFEST_SCHEMA = "https://github.com/empowsec/empowsec-compliance-evidence/manifest/v1"


@dataclass(frozen=True)
class RunFile:
    path: str
    sha256: str
    bytes: int


def write_manifest(root: Path, manifest: dict[str, Any], files: Sequence[FileEntry]) -> None:
    """Write ``manifest.json`` (with ``files``) and then ``SHA256SUMS``."""
    manifest = {**manifest, "files": [entry.to_dict() for entry in sorted(files, key=lambda item: item.path)]}
    manifest_path = root / MANIFEST_NAME
    manifest_path.write_bytes((json.dumps(manifest, indent=2, ensure_ascii=False) + "\n").encode("utf-8"))
    lines = [f"{entry.sha256}  {entry.path}" for entry in sorted(files, key=lambda item: item.path)]
    lines.append(f"{sha256_file(manifest_path)}  {MANIFEST_NAME}")
    (root / SUMS_NAME).write_bytes(("\n".join(lines) + "\n").encode("utf-8"))


def _read_manifest(root: Path) -> dict[str, Any]:
    path = root / MANIFEST_NAME
    if not path.is_file():
        raise FileNotFoundError(f"{path} does not exist: not an evidence run folder")
    data: dict[str, Any] = json.loads(path.read_text(encoding="utf-8"))
    if data.get("schema") != MANIFEST_SCHEMA:
        raise ValueError(f"{path} is not a manifest of this tool")
    return data


def run_files(root: Path) -> list[RunFile]:
    """Every file of a run in upload order: the content first, then ``manifest.json``, ``SHA256SUMS`` last
    (a destination that holds ``SHA256SUMS`` holds the complete run)."""
    manifest = _read_manifest(root)
    files = [RunFile(item["path"], item["sha256"], int(item["bytes"])) for item in manifest["files"]]
    for name in (MANIFEST_NAME, SUMS_NAME):
        path = root / name
        files.append(RunFile(name, sha256_file(path), path.stat().st_size))
    return files


@dataclass
class VerifyResult:
    checked: int = 0
    problems: list[str] = field(default_factory=list)
    unlisted: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return not self.problems


def verify_run(root: Path) -> VerifyResult:
    """Check every file of a run folder against ``manifest.json`` and ``SHA256SUMS``."""
    result = VerifyResult()
    manifest = _read_manifest(root)
    listed: set[str] = {MANIFEST_NAME, SUMS_NAME}
    for item in manifest["files"]:
        listed.add(item["path"])
        path = root / item["path"]
        result.checked += 1
        if not path.is_file():
            result.problems.append(f"missing: {item['path']}")
        elif sha256_file(path) != item["sha256"]:
            result.problems.append(f"changed: {item['path']} (SHA-256 differs from manifest.json)")

    sums_path = root / SUMS_NAME
    if not sums_path.is_file():
        result.problems.append(f"missing: {SUMS_NAME}")
    else:
        for line in sums_path.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            digest, _, name = line.partition("  ")
            if name == MANIFEST_NAME:
                result.checked += 1
                if sha256_file(root / MANIFEST_NAME) != digest:
                    result.problems.append(f"changed: {MANIFEST_NAME} (SHA-256 differs from {SUMS_NAME})")
            elif name not in listed:
                result.problems.append(f"{SUMS_NAME} lists {name}, which manifest.json does not")

    for path in sorted(root.rglob("*")):
        relative = path.relative_to(root).as_posix()
        if path.is_file() and relative not in listed:
            result.unlisted.append(relative)
    return result
