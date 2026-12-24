"""Decide how well a result matches the target, and say why.

The same name is not enough, because many people can share it. A result counts
only when one more thing matches: the place, the username, or a link from a
profile that is the target's.
"""

from __future__ import annotations

import re

from eidolon.core.findings import (
    Account,
    Confidence,
    Finding,
    confidence_rank,
)
from eidolon.core.registry import resolve_name
from eidolon.core.state import ScanState
from eidolon.pipeline.decisions import _key
from eidolon.sources.broker_scan import _STATE_ABBREVS, state_to_abbrev
from eidolon.sources.name_search import NameSearchInput, _places
from eidolon.sources.ny_corporations import _words, same_person
from eidolon.sources.places import places_in

#: the parts of a profile that can hold a place, the clearest first
_PLACE_FIELDS = ("location", "city", "bio", "description", "tagline", "page")
_LINK = re.compile(r"https?://[^\s\"'<>|,)]+|\b[\w-]+(?:\.[\w-]+)+/[^\s\"'<>|,)]+")


def _rank(finding: Finding) -> int:
    return confidence_rank(finding.confidence)


def _profile(account: Account) -> dict:
    return account.payload.get("profile") or {}


def _shows_name(account: Account, name: str) -> bool:
    """The profile shows the name, or its username is the name."""
    if account.title == "Website":
        return True  # this source keeps only pages that start with the name
    shown = str(_profile(account).get("fullname") or "")
    if len(_words(shown)) > 1:
        # some countries write the last name first
        return same_person(name, shown) or sorted(_words(shown)) == sorted(_words(name))
    handle = "".join(_words(shown or account.selector))
    return bool(name) and handle == "".join(_words(name))


def _place(state: ScanState, account: Account, name: str) -> tuple[str, str]:
    """(the target's place, another place) that the profile shows first."""
    home = NameSearchInput(
        name=name, city=state.location_city or "", state=state.location_state or ""
    )
    if not (home.city or home.state):
        return "", ""
    code = state_to_abbrev(home.state) if home.state else ""
    last = (_words(name) or [""])[-1]
    names = "|".join(map(re.escape, _places(home)))
    for field in _PLACE_FIELDS:
        text = str(_profile(account).get(field) or "")
        found = [
            (at, shown, there == code)
            for at, shown, there in places_in(
                text, _STATE_ABBREVS, field in ("location", "city"), last
            )
        ] + [
            (m.start(), m[0], True) for m in re.finditer(rf"\b({names})\b", text, re.I)
        ]
        if not found:
            continue
        _, shown, near = min(found)
        if near:
            return shown, ""
        # a person who moved can show both, and a city alone has no state
        both = any(near for _, _, near in found)
        return "", "" if both or not code else shown
    return "", ""


def _links(account: Account) -> set[str]:
    texts = [*map(str, _profile(account).values()), *account.payload.get("links", [])]
    return {_key(link.rstrip(".")) for text in texts for link in _LINK.findall(text)}


def _linked(state: ScanState, account: Account) -> list[str]:
    """The sites of the target's proven profiles that link to this one."""
    own = _key(account.url)
    return [
        a.platform
        for a in state.findings_of(Account)
        if a is not account
        and _rank(a) >= confidence_rank(Confidence.PROBABLE)
        and own
        and own in _links(a)
    ]


def _account(state: ScanState, a: Account, name: str) -> Account:
    given = {c.value.lower() for c in state.classifications if c.type == "username"}
    proof, against = [], []
    if a.selector.lower() in given:
        proof.append("the username that you gave")
    near, far = _place(state, a, name)
    if near:
        proof.append(f"your area ({near})")
    if far:
        against.append(f"place ({far})")
    linked = _linked(state, a)
    proof += [f"a link on your {site} profile" for site in linked]
    named = _shows_name(a, name)
    # a place without the name fits millions of people
    weight = len(proof) if named or linked or a.selector.lower() in given else 0
    update = _level(a, weight + bool(linked), len(against))
    payload = {**a.payload, "matches": ["name"] * named + proof, "conflicts": against}
    if update == Confidence.UNVERIFIED and far and named:
        payload.setdefault("other_person", f"place {far}")
    return a.model_copy(update={"confidence": update, "payload": payload})


def _level(finding: Finding, matches: int, conflicts: int) -> Confidence:
    """An own email or phone on a profile is proof, so that level stays."""
    if _rank(finding) >= confidence_rank(Confidence.PROBABLE):
        return finding.confidence
    if matches - conflicts > 1:
        return Confidence.PROBABLE
    # a source or a shared picture can already show one match
    known = max(matches, _rank(finding))
    return Confidence.POSSIBLE if known >= max(conflicts, 1) else Confidence.UNVERIFIED


def match_node(state: ScanState) -> ScanState:
    name = resolve_name(state) or ""
    # a proven profile can link to one that links to the next
    for _ in range(3):
        findings = [
            (
                _account(state, f, name)
                if isinstance(f, Account) and not f.payload.get("other_person")
                else f
            )
            for f in state.findings
        ]
        if findings == state.findings:
            break
        state = state.model_copy(update={"findings": findings})
    return state
