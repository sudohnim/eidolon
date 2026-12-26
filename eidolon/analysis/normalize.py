"""Clean leaked usernames and addresses."""

from __future__ import annotations

import re

_HANDLE_NOISE = {
    "me",
    "user",
    "admin",
    "test",
    "demo",
    "info",
    "support",
    "contact",
    "help",
    "sales",
    "noreply",
    "no-reply",
    "root",
    "postmaster",
    "webmaster",
    "hostmaster",
    "abuse",
    "security",
    "privacy",
    "legal",
    "compliance",
    "marketing",
    "newsletter",
    "blog",
    "www",
    "mail",
    "email",
    "api",
    "app",
    "dev",
    "staging",
    "prod",
    "production",
}

_HASH_LIKE = re.compile(r"^[0-9a-f]{16,}$", re.IGNORECASE)


def _clean_handles(handles: list) -> list[str]:
    """Drop junk usernames and dedupe.

    DeHashed's v2 normalizer packs multiple values into one comma-joined string
    (e.g. ``"rmilo12648, 1"``), so each entry is first split on commas before
    filtering. Rejects: too-short, all-digits, hash/DB-id-like hex blobs, and
    placeholder noise words.
    """
    out: list[str] = []
    seen = set()
    for h in handles:
        if not isinstance(h, str):
            continue
        # Split comma-packed values (DeHashed v2)
        for part in h.split(","):
            u = part.strip().lower()
            if not u:
                continue
            if u in _HANDLE_NOISE:
                continue
            if _HASH_LIKE.match(u):
                continue
            if len(u) < 3:
                continue
            if u.isdigit():
                continue
            if u not in seen:
                seen.add(u)
                out.append(part.strip())
    return out


def _looks_like_street_address(s: str) -> bool:
    """True only for real street addresses — rejects raw GEOINFO fragments like
    'US, san diego ca us 92115' that have no street number."""
    s = (s or "").strip()
    if not s:
        return False
    # a street number, then a word or a numbered street such as 33RD
    if re.search(r"\b\d{1,6}\s+(\d+(st|nd|rd|th)\b|[a-z])", s.lower()):
        return True
    return "po box" in s.lower()


def _clean_addresses(addresses: list) -> list[str]:
    """Extract unique street-like addresses from a list of strings."""
    out: list[str] = []
    seen = set()
    for addr in addresses:
        if isinstance(addr, str) and _looks_like_street_address(addr):
            key = addr.lower().strip()
            if key not in seen:
                seen.add(key)
                out.append(addr.strip())
    return out
