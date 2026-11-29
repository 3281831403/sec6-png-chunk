"""Public contract tests for PNG chunk processing."""

from __future__ import annotations

import binascii
import struct

import pytest

from pngchunk import SIGNATURE, check_signature, parse_chunks, validate_png


def chunk(name: bytes, payload: bytes, crc: int | None = None) -> bytes:
    value = binascii.crc32(name + payload) & 0xFFFFFFFF if crc is None else crc
    return struct.pack(">I", len(payload)) + name + payload + struct.pack(">I", value)


def png(*chunks: bytes) -> bytes:
    return SIGNATURE + b"".join(chunks)


IHDR = struct.pack(">IIBBBBB", 3, 5, 8, 2, 0, 0, 0)


def test_signature_is_checked_in_full() -> None:
    assert check_signature(png()) is True
    with pytest.raises(ValueError):
        check_signature(b"\x89PNG\r\n\x1a\x00")


def test_truncated_chunk_is_rejected() -> None:
    broken = SIGNATURE + struct.pack(">I", 5) + b"tEXt" + b"hello"
    with pytest.raises(ValueError):
        parse_chunks(broken)


def test_ancillary_chunk_crc_is_verified() -> None:
    image = png(
        chunk(b"IHDR", IHDR),
        chunk(b"tEXt", b"k\x00v", crc=0),
        chunk(b"IDAT", b""),
        chunk(b"IEND", b""),
    )
    with pytest.raises(ValueError):
        validate_png(image)


def test_ihdr_must_be_the_first_chunk() -> None:
    image = png(
        chunk(b"tEXt", b"0123456789abc"),
        chunk(b"IHDR", IHDR),
        chunk(b"IDAT", b""),
        chunk(b"IEND", b""),
    )
    with pytest.raises(ValueError):
        validate_png(image)


def test_missing_iend_is_rejected() -> None:
    image = png(chunk(b"IHDR", IHDR), chunk(b"IDAT", b""))
    with pytest.raises(ValueError):
        validate_png(image)