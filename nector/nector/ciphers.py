"""AES-256-GCM and AES-256-GCM-SIV. Both are authenticated.

Payload layout: 12 byte nonce, then ciphertext, then the 16 byte tag.
The key is SHA-256 of the password, so use a long or generated key.
"""
from __future__ import annotations

import hashlib
import os
from enum import IntEnum

try:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM, AESGCMSIV
    HAS_CRYPTO = True
except ImportError:  # pragma: no cover
    HAS_CRYPTO = False


class Cipher(IntEnum):
    PLAIN = 0
    GCM = 1
    GCM_SIV = 5


LABELS = {
    Cipher.PLAIN: "Plain (no encryption)",
    Cipher.GCM: "AES-256-GCM",
    Cipher.GCM_SIV: "AES-256-GCM-SIV",
}


def derive_key(password: str) -> bytes:
    return hashlib.sha256(password.encode("utf-8")).digest()


def _aead(cipher: Cipher, key: bytes):
    if not HAS_CRYPTO:
        raise RuntimeError("Install the cryptography package: pip install cryptography")
    return (AESGCMSIV if cipher == Cipher.GCM_SIV else AESGCM)(key)


def encrypt(data: bytes, password: str, cipher: Cipher) -> bytes:
    nonce = os.urandom(12)
    return nonce + _aead(cipher, derive_key(password)).encrypt(nonce, data, None)


def decrypt(payload: bytes, password: str, cipher: Cipher) -> bytes:
    if len(payload) < 28:
        raise ValueError("Data too short to decrypt.")
    try:
        return _aead(cipher, derive_key(password)).decrypt(payload[:12], payload[12:], None)
    except Exception as exc:
        raise ValueError("Decryption failed. Wrong key or corrupted data.") from exc
