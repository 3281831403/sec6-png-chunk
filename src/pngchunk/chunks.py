"""PNG chunk framing, CRC verification and critical chunk ordering.

Images come from untrusted uploads.  Every chunk is length checked before its
body is sliced, each CRC covers the type bytes as well as the payload, and the
critical chunk order required by the specification is enforced.
"""

from __future__ import annotations

import binascii
import struct

SIGNATURE = b"\x89PNG\r\n\x1a\n"
MAX_LENGTH = 0x7FFFFFFF
KNOWN_CRITICAL = {"IHDR", "PLTE", "IDAT", "IEND"}


def check_signature(data):
    """Return True when ``data`` starts with the eight byte PNG signature."""
    if not isinstance(data, (bytes, bytearray)) or bytes(data[:8]) != SIGNATURE:
        raise ValueError("bad PNG signature")
    return True


def is_critical(chunk_type):
    """Return True for a chunk type whose first letter is upper case."""
    if not isinstance(chunk_type, str) or len(chunk_type) != 4:
        raise ValueError("chunk type must be four characters")
    for char in chunk_type:
        if not ("A" <= char <= "Z" or "a" <= char <= "z"):
            raise ValueError("chunk type must be letters")
    return "A" <= chunk_type[0] <= "Z"


def parse_chunks(data):
    """Return the chunk records of a PNG stream."""
    check_signature(data)
    raw = bytes(data)
    chunks = []
    offset = 8
    while offset < len(raw):
        # The length field and the type bytes must be present before the
        # claimed body length is trusted.
        if len(raw) - offset < 12:
            raise ValueError("truncated chunk header")
        (length,) = struct.unpack(">I", raw[offset:offset + 4])
        if length > MAX_LENGTH:
            raise ValueError("chunk length out of range")
        chunk_type = raw[offset + 4:offset + 8]
        try:
            name = chunk_type.decode("ascii")
        except UnicodeDecodeError:
            raise ValueError("chunk type is not ASCII")
        if not all("A" <= char <= "Z" or "a" <= char <= "z" for char in name):
            raise ValueError("chunk type must be letters")
        # The whole chunk, including its four CRC bytes, must fit in the buffer.
        end = offset + 8 + length
        if end + 4 > len(raw):
            raise ValueError("truncated chunk body")
        payload = raw[offset + 8:end]
        (stored,) = struct.unpack(">I", raw[end:end + 4])
        actual = binascii.crc32(chunk_type + payload) & 0xFFFFFFFF
        chunks.append(
            {"type": name, "length": length, "data": payload, "crc_ok": stored == actual}
        )
        offset = end + 4
    return chunks


def is_critical_letters(name):
    if not isinstance(name, str) or len(name) != 4:
        return False
    return all("A" <= char <= "Z" or "a" <= char <= "z" for char in name)


def chunk_types(data):
    """Return the chunk type names in stream order."""
    return [chunk["type"] for chunk in parse_chunks(data)]


def idat_payload(data):
    """Return the concatenated image data of all IDAT chunks."""
    chunks = parse_chunks(data)
    payload = b""
    started = False
    finished = False
    for chunk in chunks:
        if chunk["type"] == "IDAT":
            if finished:
                raise ValueError("IDAT chunks are not contiguous")
            # IDAT streams concatenate in stream order.
            payload = payload + chunk["data"]
            started = True
        elif started:
            finished = True
    if not started:
        raise ValueError("missing IDAT")
    return payload


def validate_png(data):
    """Validate chunk order and CRCs, returning the image geometry."""
    chunks = parse_chunks(data)
    if not chunks:
        raise ValueError("no chunks")
    if chunks[0]["type"] != "IHDR":
        raise ValueError("IHDR must be the first chunk")
    if len(chunks[0]["data"]) != 13:
        raise ValueError("bad IHDR length")
    seen_ihdr = 0
    seen_plte = False
    seen_idat = False
    idat_closed = False
    seen_iend = False
    for index, chunk in enumerate(chunks):
        name = chunk["type"]
        if name != "IDAT" and seen_idat:
            # Any chunk after the first IDAT closes the image data run.
            idat_closed = True
        if name == "IHDR":
            seen_ihdr += 1
            if seen_ihdr > 1:
                raise ValueError("duplicate IHDR")
        elif name == "PLTE":
            if seen_idat:
                raise ValueError("PLTE must precede IDAT")
            if seen_plte:
                raise ValueError("duplicate PLTE")
            seen_plte = True
        elif name == "IDAT":
            if idat_closed:
                raise ValueError("IDAT chunks are not contiguous")
            seen_idat = True
        elif name == "IEND":
            if seen_iend:
                raise ValueError("duplicate IEND")
            if index != len(chunks) - 1:
                raise ValueError("data after IEND")
            if chunk["length"] != 0:
                raise ValueError("bad IEND")
            seen_iend = True
        elif is_critical(name) and name not in KNOWN_CRITICAL:
            raise ValueError("unknown critical chunk")
        # CRCs are enforced for critical and ancillary chunks alike.
        if not chunk["crc_ok"]:
            raise ValueError("bad chunk CRC")
    if not seen_idat:
        raise ValueError("missing IDAT")
    if not seen_iend:
        raise ValueError("missing IEND")
    width, height = struct.unpack(">II", chunks[0]["data"][:8])
    if width == 0 or height == 0:
        raise ValueError("zero image dimension")
    return {"width": width, "height": height, "chunks": [chunk["type"] for chunk in chunks]}
