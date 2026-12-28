"""Domain names: the part that someone can register, and the one in a URL."""

from __future__ import annotations

import re
from functools import cache
from typing import Any

DOMAIN_RE = re.compile(r"(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z][a-z0-9-]+")


@cache
def _extract() -> Any:
    import tldextract  # it loads slowly

    # the list inside the package, so this sends no request
    return tldextract.TLDExtract(
        suffix_list_urls=(), cache_dir=None, include_psl_private_domains=True
    )


@cache
def registrable(host: str) -> str:
    """ "a.b.example.co.uk" gives "example.co.uk", and an IP address gives ""."""
    return _extract()(host.strip().lower().rstrip(".")).top_domain_under_public_suffix


def domain_of(url: str) -> str:
    """The domain of a URL or a bare domain, else ""."""
    host = re.sub(r"^https?://", "", url.strip().lower())
    host = re.split(r"[/:?#]", host)[0].removeprefix("www.")
    return host if DOMAIN_RE.fullmatch(host) else ""
