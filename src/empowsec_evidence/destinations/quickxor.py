"""QuickXorHash, the content hash SharePoint and OneDrive for Business report for every file
(``file.hashes.quickXorHash`` in Microsoft Graph).

A 160-bit value: byte ``n`` of the file is XORed in at bit ``(n * 11) mod 160`` (wrapping around), then
the file length (64-bit little-endian) is XORed into the last 8 bytes. The result is Base64-encoded.
"""

from __future__ import annotations

import base64
from pathlib import Path

__all__ = ["QuickXorHash", "quickxor_file"]

_WIDTH = 160
_SHIFT = 11
_MASK = (1 << _WIDTH) - 1


class QuickXorHash:
    def __init__(self) -> None:
        self._cells = [0] * _WIDTH  # XOR of every byte at each position modulo 160
        self._length = 0

    def update(self, data: bytes) -> None:
        offset = self._length % _WIDTH
        # Bytes 160 apart land on the same bit position (160 * 11 is a multiple of 160): fold the data into
        # one 160-byte block first (XOR of every block), then place each byte.
        folded = 0
        for start in range(0, len(data), _WIDTH):
            folded ^= int.from_bytes(data[start : start + _WIDTH], "little")
        for index, byte in enumerate(folded.to_bytes(_WIDTH, "little")):
            if byte:
                self._cells[(offset + index) % _WIDTH] ^= byte
        self._length += len(data)

    def digest(self) -> bytes:
        state = 0
        for position, value in enumerate(self._cells):
            if value:
                shift = (position * _SHIFT) % _WIDTH
                rotated = (value << shift) | (value >> (_WIDTH - shift)) if shift else value
                state ^= rotated & _MASK
        raw = bytearray(state.to_bytes(_WIDTH // 8, "little"))
        for index, byte in enumerate(self._length.to_bytes(8, "little")):
            raw[_WIDTH // 8 - 8 + index] ^= byte
        return bytes(raw)

    def b64digest(self) -> str:
        return base64.b64encode(self.digest()).decode("ascii")


def quickxor_file(path: Path) -> str:
    hasher = QuickXorHash()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(4 * 1024 * 1024), b""):
            hasher.update(chunk)
    return hasher.b64digest()
