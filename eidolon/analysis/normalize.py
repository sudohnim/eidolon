"""Clean leaked usernames and addresses."""

from __future__ import annotations

import re

from eidolon.core.streets import is_street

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


def clean_handles(handles: list) -> list[str]:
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


def clean_addresses(addresses: list) -> list[str]:
    """The street addresses, each one time."""
    found: dict[str, str] = {}
    for address in addresses:
        if isinstance(address, str) and is_street(address):
            found.setdefault(address.lower().strip(), address.strip())
    return list(found.values())
