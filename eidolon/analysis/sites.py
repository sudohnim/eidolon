"""What a user can do on a site or in a register: the reviewed data files."""

from __future__ import annotations

import re
from functools import lru_cache

from eidolon.utils import load_data


def _norm(name: str) -> str:
    return re.sub(r"\W+", " ", name.lower()).strip()


@lru_cache
def _sites() -> dict[str, dict]:
    entries = load_data("privacy_urls.json")
    named = [(name, e) for e in entries for name in e["names"]]
    # a name such as "betterment" also comes from betterment.com
    hosts = [(e["domain"].split(".")[0], e) for e in entries if e["domain"]]
    return {_norm(name): e for name, e in hosts + named}


def deletion_url(name: str) -> str:
    """The deletion page of the platform with exactly this name, or ""."""
    return _sites().get(_norm(name), {}).get("deletion_url") or ""


def ai_setting(name: str) -> str:
    """The setting that stops AI training on the posts, and its page, or ""."""
    site = _sites().get(_norm(name), {})
    return f"{site['ai_setting']}: {site['ai_url']}" if "ai_setting" in site else ""


@lru_cache
def _registers() -> dict[str, dict[str, str]]:
    data = load_data("registers.json")
    assert isinstance(data, dict)
    return {
        r["label"]: {k: r.get(k, "") for k in ("kind", "holder", "page")}
        | data["kinds"][r["kind"]]
        for r in data["registers"]
    }


def register(label: str, kind: str = "") -> dict[str, str]:
    """Who holds a register, and what stays, can change and prevents a new entry.
    ``kind`` is for a record that is in no register of the file."""
    data = load_data("registers.json")
    assert isinstance(data, dict)
    return _registers().get(label) or {"kind": kind, **data["kinds"].get(kind, {})}


def broker_steps(domain: str) -> str:
    """What the opt-out of this people-search site needs, or ""."""
    sites = load_data("bazzell_brokers.json")
    assert isinstance(sites, list)
    return next((s["notes"] for s in sites if s["domain"] == domain), "")
