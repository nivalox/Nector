"""Key generator and a rough strength score."""
from __future__ import annotations

import re
import secrets
import string

_KEYSET = string.ascii_letters + string.digits + "!@#$%^&*-_=+"


def generate_key(length: int = 32) -> str:
    return "".join(secrets.choice(_KEYSET) for _ in range(length))


def key_strength(key: str) -> tuple[int, str]:
    if not key:
        return 0, "No key"
    s = 0
    s += 15 * (len(key) >= 8) + 15 * (len(key) >= 12) + 10 * (len(key) >= 16) + 10 * (len(key) >= 24)
    s += 5 * bool(re.search(r"[a-z]", key)) + 10 * bool(re.search(r"[A-Z]", key))
    s += 10 * bool(re.search(r"[0-9]", key)) + 15 * bool(re.search(r"[^a-zA-Z0-9]", key))
    s += min(10, len(set(key)) // 3)
    if re.match(r"^(password|123|abc|qwerty|letmein|admin|welcome)", key, re.I):
        s = max(0, s - 40)
    if re.match(r"^(.)\1+$", key):
        s = 2
    s = min(100, s)
    for limit, label in [(10, "Trivial"), (25, "Very weak"), (45, "Weak"), (60, "Fair"), (80, "Strong")]:
        if s <= limit:
            return s, label
    return s, "Excellent"
