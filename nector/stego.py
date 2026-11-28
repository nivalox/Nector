"""Hiding bytes in text with Unicode variation selectors.

Every byte becomes one invisible character (U+FE00-FE0F and U+E0100-E01EF).
The first hidden byte is a header: high nibble is the encoding layer, low
nibble is the cipher. Old messages that start with 0x04 (Base64 + GCM) still
decode.
"""
from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass
from typing import Optional

from . import ciphers, layers
from .ciphers import Cipher
from .layers import Layer

_LEGACY = {0x04: (Layer.BASE64, Cipher.GCM)}


def byte_to_vs(b: int) -> str:
    if 0 <= b <= 15:
        return chr(0xFE00 + b)
    if 16 <= b <= 255:
        return chr(0xE0100 + b - 16)
    raise ValueError(f"Byte must be 0-255, got {b!r}")


def vs_to_byte(cp: int) -> Optional[int]:
    if 0xFE00 <= cp <= 0xFE0F:
        return cp - 0xFE00
    if 0xE0100 <= cp <= 0xE01EF:
        return cp - 0xE0100 + 16
    return None


def strip_vs(text: str) -> str:
    return "".join(c for c in text if vs_to_byte(ord(c)) is None)


def extract_bytes(text: str) -> bytes:
    return bytes(b for c in text if (b := vs_to_byte(ord(c))) is not None)


def hidden_count(text: str) -> int:
    return sum(1 for c in text if vs_to_byte(ord(c)) is not None)


def visible_length(text: str) -> int:
    return len(text) - hidden_count(text)


def has_hidden_data(text: str) -> bool:
    return hidden_count(text) > 0


def split_clusters(text: str) -> list[str]:
    """Rough grapheme split so spread never cuts an emoji in half."""
    out: list[str] = []
    join_next = False
    for ch in text:
        cp = ord(ch)
        joins = unicodedata.category(ch).startswith("M") or cp == 0x200D or 0x1F3FB <= cp <= 0x1F3FF
        if out and (join_next or joins):
            out[-1] += ch
        else:
            out.append(ch)
        join_next = cp == 0x200D
    return out


def hide(clean: str, payload: bytes, spread: bool = False) -> str:
    hidden = [byte_to_vs(b) for b in payload]
    chars = split_clusters(clean)
    if not spread or len(chars) < 2:
        return clean + "".join(hidden)
    base, extra = divmod(len(hidden), len(chars))
    out, pos = [], 0
    for i, ch in enumerate(chars):
        take = base + (1 if i < extra else 0)
        out.append(ch + "".join(hidden[pos:pos + take]))
        pos += take
    return "".join(out)


@dataclass
class Decoded:
    text: str
    cipher: Cipher
    layer: Layer


def split_header(b: int) -> tuple[int, int]:
    if b in _LEGACY:
        return int(_LEGACY[b][0]), int(_LEGACY[b][1])
    return b >> 4, b & 15


def peek(text: str) -> Optional[tuple[int, int]]:
    """Return (layer id, cipher id) from the hidden header, or None."""
    raw = extract_bytes(text)
    return split_header(raw[0]) if raw else None


_LONE_SURROGATE = re.compile("[\ud800-\udfff]")


@dataclass
class Encoded:
    text: str
    fixes: list[str]


def _build(carrier: str, text: str, key, cipher, layer, spread) -> str:
    clean = strip_vs(carrier)
    if not clean:
        raise ValueError("Carrier is empty. Give it at least one visible character.")
    used, body = layers.apply(Layer(layer), text.encode("utf-8"))
    if key:
        body = ciphers.encrypt(body, key, cipher)
        header = (int(used) << 4) | int(cipher)
    else:
        header = int(used) << 4
    return hide(clean, bytes([header]) + body, spread)


def encode_checked(carrier: str, text: str, key: Optional[str] = None, cipher: Cipher = Cipher.GCM,
                   layer: Layer = Layer.TEXT, spread: bool = False) -> Encoded:
    """Encode, then decode the result and compare it with the input.

    If they differ, repair the input (broken surrogates become U+FFFD) and try
    once more. If it still does not match, raise instead of returning bad output.
    """
    fixes: list[str] = []
    for attempt in range(2):
        try:
            out = _build(carrier, text, key, cipher, layer, spread)
            back = decode(out, key)
            if back is not None and back.text == text:
                return Encoded(out, fixes)
        except UnicodeEncodeError:
            pass
        repaired = _LONE_SURROGATE.sub("\ufffd", text)
        if attempt == 1 or repaired == text:
            break
        text, fixes = repaired, ["broken characters replaced with U+FFFD"]
    raise ValueError("Check failed: the encoded text does not decode back to your message, so no output was made.")


def encode(carrier: str, text: str, key: Optional[str] = None, cipher: Cipher = Cipher.GCM,
           layer: Layer = Layer.TEXT, spread: bool = False) -> str:
    return encode_checked(carrier, text, key, cipher, layer, spread).text


def decode(text: str, key: Optional[str] = None, force_cipher: Optional[Cipher] = None) -> Optional[Decoded]:
    """Returns None when the text has no hidden data."""
    raw = extract_bytes(text)
    if not raw:
        return None
    x, c = split_header(raw[0])
    try:
        layer = Layer(x)
    except ValueError:
        raise ValueError("Unknown encoding layer in header. The data may be corrupt.") from None
    try:
        cipher = Cipher(force_cipher if force_cipher is not None else c)
    except ValueError:
        raise ValueError("Unknown or retired cipher in header (CBC and CTR were removed).") from None
    body = raw[1:]
    if cipher != Cipher.PLAIN:
        if not key:
            raise ValueError("This message is encrypted. Give the key to read it.")
        body = ciphers.decrypt(body, key, cipher)
    data = layers.undo(layer, body)
    try:
        return Decoded(data.decode("utf-8"), cipher, layer)
    except UnicodeDecodeError as exc:
        raise ValueError("Decoded bytes are not valid UTF-8. Wrong key?") from exc
