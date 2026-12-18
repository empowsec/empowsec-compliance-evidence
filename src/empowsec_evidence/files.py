"""Writing the evidence folder: JSON, CSV, safe file names and SHA-256 of every file."""

from __future__ import annotations

import csv
import hashlib
import io
import json
import re
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

__all__ = ["FileEntry", "RunWriter", "flatten", "safe_name", "sha256_file", "table_rows"]

_UNSAFE = re.compile(r"[^A-Za-z0-9._-]+")
_WINDOWS_RESERVED = {"con", "prn", "aux", "nul", *(f"com{n}" for n in range(1, 10)), *(f"lpt{n}" for n in range(1, 10))}
_FORMULA_START = ("=", "+", "-", "@", "\t", "\r")


def safe_name(text: str, fallback: str = "item") -> str:
    """A file or folder name that is valid on Windows, Linux, SharePoint, Google Drive and S3."""
    name = _UNSAFE.sub("-", text.strip()).strip(".-") or fallback
    if name.lower().split(".")[0] in _WINDOWS_RESERVED:
        name = f"_{name}"
    return name[:100]


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _cell(value: Any) -> str | int | float:
    """A CSV cell. Lists are joined with "; ", objects become JSON, and text that a spreadsheet would run
    as a formula (it starts with =, +, -, @) is prefixed with an apostrophe."""
    if value is None:
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return value
    if isinstance(value, (list, tuple)):
        if all(not isinstance(item, (dict, list)) for item in value):
            return _cell("; ".join("" if item is None else str(item) for item in value))
        return _cell(json.dumps(value, ensure_ascii=False, sort_keys=True))
    if isinstance(value, dict):
        return _cell(json.dumps(value, ensure_ascii=False, sort_keys=True))
    text = str(value)
    if text.startswith(_FORMULA_START):
        return "'" + text
    return text


def flatten(data: Mapping[str, Any], prefix: str = "") -> dict[str, Any]:
    """Nested objects as dotted keys: ``{"summary": {"total": 1}}`` -> ``{"summary.total": 1}``."""
    flat: dict[str, Any] = {}
    for key, value in data.items():
        name = f"{prefix}{key}"
        if isinstance(value, Mapping) and value:
            flat.update(flatten(value, f"{name}."))
        else:
            flat[name] = value
    return flat


def table_rows(items: Iterable[Any]) -> list[dict[str, Any]]:
    """Rows of a list: objects are flattened, plain values become ``{"value": ...}``."""
    return [flatten(item) if isinstance(item, Mapping) else {"value": item} for item in items]


@dataclass(frozen=True)
class FileEntry:
    path: str
    """Relative to the run folder, with forward slashes."""
    sha256: str
    bytes: int
    source: str
    """The API operation (operationId) the content came from, or ``generated``."""
    description: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class RunWriter:
    """Writes files into one run folder and remembers their hashes for the manifest."""

    def __init__(self, root: Path) -> None:
        self.root = root
        self.files: list[FileEntry] = []

    def _store(self, relative: str, content: bytes, source: str, description: str) -> FileEntry:
        target = self.root / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(content)
        entry = FileEntry(relative, hashlib.sha256(content).hexdigest(), len(content), source, description)
        self.files = [existing for existing in self.files if existing.path != relative] + [entry]
        return entry

    def write_json(self, relative: str, data: Any, *, source: str, description: str) -> FileEntry:
        content = (json.dumps(data, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
        return self._store(relative, content, source, description)

    def write_bytes(self, relative: str, content: bytes, *, source: str, description: str) -> FileEntry:
        return self._store(relative, content, source, description)

    def write_text(self, relative: str, text: str, *, source: str, description: str) -> FileEntry:
        return self._store(relative, text.encode("utf-8"), source, description)

    def write_csv(
        self,
        relative: str,
        rows: Sequence[Mapping[str, Any]],
        *,
        source: str,
        description: str,
        columns: Sequence[str] | None = None,
    ) -> FileEntry:
        """A UTF-8 CSV (with BOM, so spreadsheet programs detect the encoding). Columns default to the
        keys of every row, in order of first appearance."""
        if columns is None:
            seen: dict[str, None] = {}
            for row in rows:
                seen.update(dict.fromkeys(row))
            columns = list(seen)
        buffer = io.StringIO()
        writer = csv.writer(buffer)
        writer.writerow(columns)
        for row in rows:
            writer.writerow([_cell(row.get(column)) for column in columns])
        return self._store(relative, ("\ufeff" + buffer.getvalue()).encode("utf-8"), source, description)

    def entry(self, relative: str) -> FileEntry | None:
        return next((entry for entry in self.files if entry.path == relative), None)
