"""The domain name in a URL."""

from __future__ import annotations

import re

DOMAIN_RE = re.compile(r"(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z][a-z0-9-]+")


def domain_of(url: str) -> str:
    """The domain of a URL or a bare domain, else ""."""
    host = re.sub(r"^https?://", "", url.strip().lower())
    host = re.split(r"[/:?#]", host)[0].removeprefix("www.")
    return host if DOMAIN_RE.fullmatch(host) else ""
