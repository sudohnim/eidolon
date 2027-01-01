"""What the leaks of each type share."""

from __future__ import annotations

import hashlib
from collections.abc import Iterable
from typing import Any

from eidolon.core.findings import Finding
from eidolon.core.leaks import Leak, LeakFix, Proof
from eidolon.core.request import decision_key
from eidolon.pipeline.decisions import decision_value
from eidolon.sources.registry import LABELS


def leak_id(*parts: str) -> str:
    return hashlib.sha256("|".join(parts).encode()).hexdigest()[:6]


def page_id(key: str) -> str:
    return leak_id("page", key)


def listed(words: Iterable[str]) -> str:
    """a, b and c"""
    every = list(dict.fromkeys(w for w in words if w))
    return " and ".join(filter(None, [", ".join(every[:-1]), *every[-1:]]))


def some(words: Iterable[str], count: int = 5) -> str:
    every = list(dict.fromkeys(words))
    more = len(every) - count
    return listed([*every[:count], f"{more} more"] if more > 0 else every)


def seen(f: Finding, text: str = "", url: str = "") -> Proof:
    source = f.provenance.source
    return Proof(text=text or f"{LABELS.get(source, source)}: {f.title}", url=url)


def make(id_: str, leak: str, fix: LeakFix, found: Iterable[Any], **more: Any) -> Leak:
    """A leak with what the comparison of two scans needs from its results."""
    results = list(found)
    sources = {s for f in results for s in f.sources or [f.provenance.source]}
    return Leak(
        id=id_,
        leak=leak,
        fix=fix,
        pages=[f.dedup_key for f in results],
        sources=sorted(sources - {""}),
        searched=sorted({f.selector.lower() for f in results} - {""}),
        **more,
    )


def ask(key: str, found: list[Any], leak: str, *values: str, **more: Any) -> Leak:
    """The user must say first if the results are about the person."""
    values = tuple(filter(None, values)) or tuple(
        {decision_key(v): v for f in found if (v := decision_value(f))}.values()
    )
    return make(
        leak_id("undecided", key),
        leak,
        LeakFix(
            skill="confirm-identity",
            title=(
                "Say if this is the right person"
                if len(values) < 2
                else "Say which of these are the right person"
            ),
            inputs={"values": list(values)},
            effort=1,
        ),
        found,
        status="undecided",
        is_it_you=found[0].confidence,
        **more,
    )
