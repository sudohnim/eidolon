"""The page of a site where a user deletes the account."""

from __future__ import annotations

import re
from functools import lru_cache
from typing import cast

from eidolon.utils import load_data


def _norm(name: str) -> str:
    return re.sub(r"\W+", " ", name.lower()).strip()


@lru_cache
def _pages() -> dict[str, str]:
    entries = cast(list, load_data("privacy_urls.json"))
    named = [(name, e) for e in entries for name in e["names"]]
    # a name such as "betterment" also comes from betterment.com
    hosts = [(e["domain"].split(".")[0], e) for e in entries if e["domain"]]
    return {_norm(name): e["deletion_url"] or "" for name, e in hosts + named}


def deletion_url(name: str) -> str:
    """The deletion page of the platform with exactly this name, or ""."""
    return _pages().get(_norm(name), "")
