"""Encoding layers. Each one turns bytes into bytes and can be undone.

Only deflate makes things shorter. The rest are for obfuscation and make the
hidden payload bigger, so they are not security.
"""
from __future__ import annotations

import base64
import binascii
import zlib
from enum import IntEnum


class Layer(IntEnum):
    TEXT = 0
    BASE64 = 1
    BASE32 = 2
    HEX = 3
    BINARY = 4
    ROT13 = 5
    REVERSE = 6
    DEFLATE = 7


def _rot13(data: bytes) -> bytes:
    out = bytearray()
    for c in data:
        if 65 <= c <= 90:
            c = (c - 65 + 13) % 26 + 65
        elif 97 <= c <= 122:
            c = (c - 97 + 13) % 26 + 97
        out.append(c)
    return bytes(out)


def _b32_decode(data: bytes) -> bytes:
    s = data.decode("ascii").upper()
    s += "=" * (-len(s) % 8)
    full = base64.b32decode(s)
    return full


def _binary_decode(data: bytes) -> bytes:
    s = data.decode("ascii")
    return bytes(int(s[i:i + 8], 2) for i in range(0, len(s) - len(s) % 8, 8))


def _deflate(data: bytes) -> bytes:
    c = zlib.compressobj(9, zlib.DEFLATED, -15)
    return c.compress(data) + c.flush()


_FORWARD = {
    Layer.TEXT: lambda b: b,
    Layer.BASE64: base64.b64encode,
    Layer.BASE32: lambda b: base64.b32encode(b).rstrip(b"="),
    Layer.HEX: binascii.hexlify,
    Layer.BINARY: lambda b: "".join(f"{c:08b}" for c in b).encode(),
    Layer.ROT13: _rot13,
    Layer.REVERSE: lambda b: b[::-1],
    Layer.DEFLATE: _deflate,
}
_INVERSE = {
    Layer.TEXT: lambda b: b,
    Layer.BASE64: base64.b64decode,
    Layer.BASE32: _b32_decode,
    Layer.HEX: binascii.unhexlify,
    Layer.BINARY: _binary_decode,
    Layer.ROT13: _rot13,
    Layer.REVERSE: lambda b: b[::-1],
    Layer.DEFLATE: lambda b: zlib.decompress(b, -15),
}


def apply(layer: Layer, data: bytes) -> tuple[Layer, bytes]:
    """Run a layer forward. Returns the layer actually used.

    Deflate falls back to plain text when it would not make the data smaller.
    """
    out = _FORWARD[layer](data)
    if layer == Layer.DEFLATE and len(out) >= len(data):
        return Layer.TEXT, data
    return layer, out


def undo(layer: Layer, data: bytes) -> bytes:
    try:
        return _INVERSE[layer](data)
    except Exception as exc:
        raise ValueError(f"Could not undo the {layer.name.lower()} layer. The data may be corrupt.") from exc
