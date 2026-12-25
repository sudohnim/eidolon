"""The part of a host name that someone can register."""

from __future__ import annotations

from functools import cache

import tldextract

#: the list inside the package, so this sends no request
_extract = tldextract.TLDExtract(
    suffix_list_urls=(), cache_dir=None, include_psl_private_domains=True
)


@cache
def registrable(host: str) -> str:
    """ "a.b.example.co.uk" gives "example.co.uk", and an IP address gives ""."""
    return _extract(host.strip().lower().rstrip(".")).top_domain_under_public_suffix
