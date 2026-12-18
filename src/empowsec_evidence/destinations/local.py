"""A local folder or network share (``\\\\server\\share\\Evidence`` or ``/mnt/evidence``)."""

from __future__ import annotations

import os
import shutil
from pathlib import Path

from ..files import sha256_file
from .base import DestinationError, Outcome

__all__ = ["LocalDestination"]


class LocalDestination:
    def __init__(self, root: Path) -> None:
        self.root = root

    def describe(self) -> str:
        return str(self.root)

    def upload(self, remote_path: str, local_path: Path, sha256: str, size: int) -> Outcome:
        target = self.root.joinpath(*remote_path.split("/"))
        if target.exists():
            return "skipped" if target.is_file() and sha256_file(target) == sha256 else "conflict"
        target.parent.mkdir(parents=True, exist_ok=True)
        partial = target.with_name(f".{target.name}.partial")
        shutil.copyfile(local_path, partial)
        if sha256_file(partial) != sha256:
            partial.unlink()
            raise DestinationError(f"{target}: the copy does not match the source; nothing stored")
        try:
            # os.link fails when the target appeared meanwhile, so an existing file is never replaced.
            os.link(partial, target)
        except FileExistsError:
            return "skipped" if sha256_file(target) == sha256 else "conflict"
        except OSError:
            if target.exists():
                partial.unlink()
                return "skipped" if sha256_file(target) == sha256 else "conflict"
            os.rename(partial, target)
            return "uploaded"
        partial.unlink()
        return "uploaded"

    def close(self) -> None:
        return None
