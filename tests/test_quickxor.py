"""QuickXorHash against a straight port of the published reference algorithm."""

from __future__ import annotations

import base64
import random
from pathlib import Path

import pytest

from empowsec_evidence.destinations.quickxor import QuickXorHash, quickxor_file


def reference(chunks: list[bytes]) -> str:
    """Cell-by-cell port of the reference implementation (three 64-bit cells, the last one 32 bits wide)."""
    width, shift, last_cell_bits = 160, 11, 32
    data = [0, 0, 0]
    length = 0
    shift_so_far = 0
    for array in chunks:
        size = len(array)
        current = shift_so_far
        index, offset = current // 64, current % 64
        for i in range(min(size, width)):
            is_last = index == len(data) - 1
            bits = last_cell_bits if is_last else 64
            if offset <= bits - 8:
                for j in range(i, size, width):
                    data[index] ^= array[j] << offset
            else:
                index2 = 0 if is_last else index + 1
                low = bits - offset
                xored = 0
                for j in range(i, size, width):
                    xored ^= array[j]
                data[index] ^= xored << offset
                data[index2] ^= xored >> low
            offset += shift
            while offset >= bits:
                index = 0 if is_last else index + 1
                offset -= bits
                is_last = index == len(data) - 1
                bits = last_cell_bits if is_last else 64
        shift_so_far = (shift_so_far + shift * (size % width)) % width
        length += size
    raw = bytearray(20)
    for cell in range(2):
        raw[cell * 8 : cell * 8 + 8] = (data[cell] & (2**64 - 1)).to_bytes(8, "little")
    raw[16:20] = (data[2] & (2**64 - 1)).to_bytes(8, "little")[:4]
    for i, byte in enumerate(length.to_bytes(8, "little")):
        raw[12 + i] ^= byte
    return base64.b64encode(bytes(raw)).decode()


def test_empty() -> None:
    assert QuickXorHash().b64digest() == "AAAAAAAAAAAAAAAAAAAAAAAAAAA="


@pytest.mark.parametrize("size", [1, 7, 159, 160, 161, 1000, 5000])
def test_matches_reference(size: int) -> None:
    content = random.Random(size).randbytes(size)
    hasher = QuickXorHash()
    hasher.update(content)
    assert hasher.b64digest() == reference([content])


def test_chunked_updates_match_one_update() -> None:
    content = random.Random(1).randbytes(3000)
    pieces = [content[:13], content[13:500], content[500:501], content[501:]]
    hasher = QuickXorHash()
    for piece in pieces:
        hasher.update(piece)
    assert hasher.b64digest() == reference([content]) == reference(pieces)


def test_file(tmp_path: Path) -> None:
    path = tmp_path / "file.bin"
    content = random.Random(2).randbytes(10_000)
    path.write_bytes(content)
    assert quickxor_file(path) == reference([content])
