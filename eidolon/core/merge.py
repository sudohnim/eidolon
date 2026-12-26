"""How two findings of the same fact become one finding."""

from __future__ import annotations

import re
from functools import reduce

from eidolon.core.findings import (
    Account,
    Confidence,
    Finding,
    Severity,
    confidence_rank,
)

#: severity rank for merge precedence (lower = more severe)
_SEVERITY_RANK: dict[Severity, int] = {
    Severity.CRITICAL: 0,
    Severity.HIGH: 1,
    Severity.MEDIUM: 2,
    Severity.LOW: 3,
    Severity.INFO: 4,
}

#: source -> the source that lists the same data: together they are one proof
_ORIGIN = {
    "xposedornot": "hibp",  # both list the public breaches
    "username_apis": "maigret",  # both read the same public profiles
    "blackbird": "maigret",
}


def _corroborate(a: Finding, b: Finding, winner: Finding) -> Finding:
    """Record that two sources asserted the same fact, and rate the result.

    Corroboration is the analyst's lever: the same fact from two INDEPENDENT
    sources is stronger than either alone. The merged finding carries the union
    of asserting sources, and a POSSIBLE fact corroborated independently is
    upgraded to PROBABLE. Confirmation is never invented: the highest declared
    confidence of the two always carries (a CONFIRMED source stays CONFIRMED).
    """
    srcs: list[str] = []
    for f in (a, b):
        for s in [*f.sources, f.provenance.source]:
            if s and s not in srcs:
                srcs.append(s)
    best = (
        a.confidence
        if confidence_rank(a.confidence) >= confidence_rank(b.confidence)
        else b.confidence
    )
    # two sources that see one username do not show whose account it is
    same_guess = isinstance(a, Account) and a.selector == b.selector != ""
    if (
        len({_ORIGIN.get(s, s) for s in srcs}) > 1
        and not same_guess
        and confidence_rank(best) == confidence_rank(Confidence.POSSIBLE)
    ):
        best = Confidence.PROBABLE
    # one source can show details of an account that the other one lacks
    other = b if winner is a else a
    payload = {**other.payload, **winner.payload}
    if profile := {
        **(other.payload.get("profile") or {}),
        **(winner.payload.get("profile") or {}),
    }:
        payload["profile"] = profile
    update = {"sources": srcs, "confidence": best, "payload": payload}
    if payload.get("fabricated"):
        # the other source lists the false data as a real breach
        update["severity"] = Severity.LOW
    if isinstance(winner, Account) and isinstance(other, Account) and not winner.url:
        update["url"] = other.url
    return winner.model_copy(update=update)


def _prefer(a: Finding, b: Finding) -> Finding:
    """Pick the better representation of the same dedup_key.

    Deterministic regardless of arrival order: higher confidence wins first
    (identity beats impact: a confirmed fact outranks a louder unverified one),
    then higher severity, then the alphabetically-lower source; full ties keep
    ``a`` (first seen). The winner carries the corroboration of both.
    """
    ca, cb = confidence_rank(a.confidence), confidence_rank(b.confidence)
    if ca != cb:
        return _corroborate(a, b, a if ca > cb else b)
    ra, rb = _SEVERITY_RANK[a.severity], _SEVERITY_RANK[b.severity]
    if ra != rb:
        return _corroborate(a, b, a if ra < rb else b)
    aa, ab = getattr(a, "active", False), getattr(b, "active", False)
    if aa != ab:
        return _corroborate(a, b, a if aa else b)
    sa, sb = a.provenance.source, b.provenance.source
    if sa != sb:
        return _corroborate(a, b, a if sa <= sb else b)
    return _corroborate(a, b, a)


def _same_url(a: str, b: str) -> bool:
    x, y = (
        re.sub(r"^https?://(www\.)?", "", url.lower()).rstrip("/") for url in (a, b)
    )
    return bool(x) and x == y


def _same_account(a: Finding, b: Finding) -> bool:
    """False if one site was found through two identifiers with different links.

    An email that is registered on a site does not own the profile that has the
    same name as the email.
    """
    if not (isinstance(a, Account) and isinstance(b, Account)):
        return True
    if not (a.selector and b.selector) or _same_url(a.url, b.url):
        return True
    return a.selector.lower() == b.selector.lower()


def _site_key(f: Finding) -> str:
    """The key without the identifier that merge_findings adds to it."""
    if isinstance(f, Account) and f.selector:
        base = f"account:{f.platform}".lower()
        if f.dedup_key == f"{base}:{f.selector}".lower():
            return base
    return f.dedup_key


def merge_findings(existing: list[Finding], incoming: list[Finding]) -> list[Finding]:
    """One finding for each fact, in the order in which the scan saw them."""
    if not incoming:
        return existing
    #: key -> the groups of findings that are one fact
    by_key: dict[str, list[list[Finding]]] = {}
    for f in [*existing, *incoming]:
        groups = by_key.setdefault(_site_key(f), [])
        same = [g for g in groups if any(_same_account(x, f) for x in g)]
        by_key[_site_key(f)] = [g for g in groups if g not in same] + [
            [*(x for g in same for x in g), f]
        ]
    merged: list[Finding] = []
    for key, groups in by_key.items():
        facts = sorted(
            (reduce(_prefer, g) for g in groups),
            key=lambda f: (-confidence_rank(f.confidence), f.selector),
        )
        merged.append(_with_key(facts[0], key))
        merged += [_with_key(f, f"{key}:{f.selector}".lower()) for f in facts[1:]]
    return merged


def _with_key(f: Finding, key: str) -> Finding:
    return f if f.dedup_key == key else f.model_copy(update={"dedup_key": key})
