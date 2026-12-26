"""How a stranger gets from one public fact to a private one, and what stops them.

The stranger knows only the start fact. Each page that they can find, and tie to
what they know, gives more facts for the next page.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass, field, replace
from typing import NamedTuple, cast

from eidolon.core.findings import (
    Account,
    Breach,
    BrokerExposure,
    CorporateRecord,
    Credential,
    Finding,
    GoogleFootprint,
    PersonRecord,
)
from eidolon.core.state import HideKind, InputClassification, ScanState
from eidolon.pipeline.decisions import _handle
from eidolon.pipeline.people import (
    WEIGHTS,
    Person,
    Proof,
    _at,
    _home,
    _people,
    _plain,
    _same_name,
    shared,
    strength,
)
from eidolon.sources.broker_scan import state_to_abbrev
from eidolon.utils import load_data

#: with at most 10 other people who fit, a stranger can look at each one
CROWD = -1.0
_CONTACT = "email or phone number"
#: facts that a stranger can search for
_SEARCHABLE = {_CONTACT, "username", "name", "link", "picture", "street address"}
#: shared fact -> the part of a page that shows it
_FACETS = {
    _CONTACT: "contact",
    "street address": "address",
    "city": "place",
    "state": "place",
    "large employer": "employer",
    "relative": "relatives",
}
_LEAKED = {
    "address": "physical address",
    "phone": "phone number",
    "name": "^names?$",
    "employer": "employer",
}


@dataclass(eq=False)
class Page:
    """One result, as a stranger sees it."""

    key: str
    person: Person
    usernames: set[str] = field(default_factory=set)
    #: private fact -> how the page shows it
    shows: dict[str, str] = field(default_factory=dict)

    @property
    def finding(self) -> Finding:
        return self.person.finding


class Tie(NamedTuple):
    kind: str
    source: Page
    #: the stranger searched for the fact, and the page does not show it
    hidden: bool = False


class Fix(NamedTuple):
    #: edit, delete, optout, google, whois or ask
    method: str
    #: the page, or the link of an opt-out that covers several pages
    target: str
    facet: str = ""


_COSTS = {"google": 2, "edit": 2, "whois": 2, "optout": 3, "delete": 5, "ask": 6}


def _digits(phone: str) -> str:
    return re.sub(r"\D", "", phone)[-10:]


def start_page(state: ScanState, given: InputClassification) -> Page:
    """What a stranger knows before the first search."""
    label = f"your {given.type}"
    person = Person(Finding(kind="start"), label)
    page = Page("start", person)
    if given.type == "username":
        page.usernames = {given.value.lower()}
    elif given.type == "phone":
        person.contacts = {_digits(given.value)}
    elif given.type == "email":
        person.contacts = {given.value.lower()}
    else:
        person.name = given.value
        code = state_to_abbrev(state.location_state or "")
        if code or state.location_city:
            person.places = {(_plain(state.location_city or ""), code)}
            person.label = "your name and area"
    return page


def _shown(person: Person, address: str = "") -> dict[str, str]:
    mails = sorted(c for c in person.contacts if "@" in c)
    phones = sorted(c for c in person.contacts if "@" not in c)
    facts = {
        "address": address if _home(address) else "",
        "email": ", ".join(mails),
        "phone": ", ".join(phones),
        "name": person.name if " " in person.name else "",
        "employer": ", ".join(sorted(person.jobs)),
        "relatives": ", ".join(sorted(person.relatives)),
    }
    return {kind: value for kind, value in facts.items() if value}


def _raw_address(person: Person) -> str:
    f = person.finding
    if isinstance(f, BrokerExposure):
        found = [
            a
            for r in f.records
            if r.name == person.name
            for a in r.addresses
            if _home(a) in person.homes
        ]
        return "; ".join(found)
    return getattr(f, "address", "")


def _others(f: Finding) -> Person | None:
    """The results that the matching of people does not use."""
    if isinstance(f, CorporateRecord):
        person = Person(f, f.company_name, **_at(f.address))
        person.jobs = {_plain(f.company_name)} - {""}
        return person
    if isinstance(f, GoogleFootprint) and f.account_name:
        return Person(f, "Google", f.account_name)
    if isinstance(f, Breach):
        return Person(f, f"the {f.title} leak")
    if f.kind == "registered_domain":
        address = str(f.payload.get("address") or "")
        return Person(f, f"the domain {f.title}", **_at(address))
    return None


def pages(state: ScanState, name: str) -> list[Page]:
    """The results that can be about the target, as pages."""
    every: list[Finding] = list(cast(list, state.findings))
    known = [f for f in every if f.confidence != "unverified"]
    code = state_to_abbrev(state.location_state or "")
    out: dict[str, Page] = {}
    people = _people(state, name, known)
    for person in people + [p for f in known if (p := _others(f))]:
        f = person.finding
        key = f.dedup_key
        address = _raw_address(person)
        if isinstance(f, BrokerExposure):
            key += f"#{_plain(person.name)}{person.homes[:1]}"
        page = Page(key, person)
        if isinstance(f, PersonRecord) and f.payload.get("in_area"):
            # "Astoria" is in the area "New York", and the text does not show it
            person.places.add((_plain(state.location_city or ""), code))
        if isinstance(f, Account) and f.title != "Website":
            profile = f.payload.get("profile") or {}
            page.usernames = {str(profile.get("username") or _handle(f.url)).lower()}
            page.usernames -= {""}
        if isinstance(f, Credential):
            page.usernames = {f.username.lower()} - {""}
            person.name = ""
        if f.kind == "registered_domain":
            address = str(f.payload.get("address") or "")
        page.shows = _shown(person, address)
        if ";" in address:
            page.shows["address"] = address
        if isinstance(f, BrokerExposure) and "phone" in str(f.data_points).lower():
            page.shows.setdefault("phone", "a phone number")
        if isinstance(f, Breach):
            page.shows = {
                kind: f"your {kind}"
                for kind, words in _LEAKED.items()
                if any(re.search(words, data, re.I) for data in f.data_classes)
            }
        out.setdefault(key, page)
    return list(out.values())


def _ties(a: Page, b: Page) -> list[Tie]:
    """How somebody who sees page ``a`` can get to page ``b``."""
    who = b.person.name if " " in b.person.name else a.person.name
    found = [Tie(p.kind, a) for p in shared(who, a.person, b.person)]
    if a.usernames & b.usernames:
        found.append(Tie("username", a))
    searched = b.finding.selector.lower()
    contact = searched if "@" in searched else _digits(searched)
    if searched in a.usernames:
        found.append(Tie("username", a))
    elif contact and contact in a.person.contacts:
        found.append(Tie(_CONTACT, a, hidden=not b.person.contacts & {contact}))
    if all(" " in p.person.name for p in (a, b)) and _same_name(
        a.person.name, b.person.name
    ):
        found.append(Tie("name", a))
    return found


def _enough(page: Page, ties: Iterable[Tie]) -> bool:
    kinds = {t.kind for t in ties}
    if not kinds & _SEARCHABLE:
        return False
    # without the name, the page can be about anybody
    who = page.person.name if "name" in kinds else ""
    return strength(who, [Proof(k, "") for k in kinds & WEIGHTS.keys()]) >= CROWD


def _needed(page: Page, ties: list[Tie]) -> list[Tie]:
    """The fewest ties that still lead to the page."""
    # the first page that showed a fact gives the shortest path
    best = list({t.kind: t for t in reversed(ties)}.values())
    for tie in sorted(best, key=lambda t: WEIGHTS.get(t.kind, 0)):
        rest = [t for t in best if t is not tie]
        if _enough(page, rest):
            best = rest
    return best


def reach(start: Page, found: list[Page]) -> dict[str, list[Tie]]:
    """Each page that the stranger gets to, and the ties that lead there."""
    ties: dict[str, list[Tie]] = {p.key: [] for p in found}
    left, seen = list(found), [start]
    out: dict[str, list[Tie]] = {}
    while seen:
        for page in left:
            for known in seen:
                ties[page.key] += _ties(known, page)
        seen = [p for p in left if _enough(p, ties[p.key])]
        out |= {p.key: _needed(p, ties[p.key]) for p in seen}
        left = [p for p in left if p.key not in out]
    return out


def route(key: str, reached: dict[str, list[Tie]]) -> list[str]:
    """The pages that a stranger needs to get to this one, in order."""
    needed, queue = {key}, [key]
    while queue:
        for tie in reached[queue.pop()]:
            if tie.source.key != "start" and tie.source.key not in needed:
                needed.add(tie.source.key)
                queue.append(tie.source.key)
    return [k for k in reached if k in needed]


def _whole(page: Page) -> Fix | None:
    """The change that removes the full page."""
    f = page.finding
    if isinstance(f, BrokerExposure):
        return Fix("optout", f.opt_out_url or page.key)
    if isinstance(f, Account):
        return Fix("ask" if f.title == "Website" else "delete", page.key)
    return Fix("whois", page.key) if f.kind == "registered_domain" else None


def _edit(page: Page, facet: str) -> Fix | None:
    if isinstance(page.finding, GoogleFootprint):
        return Fix("google", page.key, facet) if facet == "name" else None
    if isinstance(page.finding, Account) and page.finding.title != "Website":
        return Fix("edit", page.key, facet)
    return None


def fixes(
    key: str, hide: str, reached: dict[str, list[Tie]], found: dict[str, Page]
) -> set[Fix]:
    """Each change that breaks this path. An empty set: nothing does."""
    last = found[key]
    facet = {"phone": "contact", "email": "contact"}.get(hide, hide)
    out = {_edit(last, facet)}
    for step in route(key, reached):
        page = found[step]
        out.add(_whole(page))
        for tie in reached[step]:
            facet = _FACETS.get(tie.kind, tie.kind)
            if tie.kind == "link":
                holds = page.person.url in tie.source.person.links
                out.add(_edit(tie.source if holds else page, facet))
                continue
            out.add(_edit(tie.source, facet))
            if not tie.hidden:
                out.add(_edit(page, facet))
    return {f for f in out if f}


def without(page: Page, done: set[Fix]) -> Page | None:
    """The page after the changes, or None if it is gone."""
    if _whole(page) in done:
        return None
    facets = {f.facet for f in done if f.target == page.key}
    if not facets:
        return page
    person = replace(page.person)
    shows = dict(page.shows)
    empty: dict[str, dict] = {
        "contact": {"contacts": set()},
        "address": {"homes": []},
        "place": {"places": set()},
        "employer": {"jobs": set(), "text": ""},
        "school": {"school": ""},
        "relatives": {"relatives": set()},
        "age": {"born": None},
        "picture": {"picture": None},
        "link": {"links": set()},
        "name": {"name": ""},
        "username": {},
    }
    for facet in facets:
        for attribute, value in empty[facet].items():
            setattr(person, attribute, value)
        for kind in ("phone", "email") if facet == "contact" else (facet,):
            shows.pop(kind, None)
    usernames = set() if "username" in facets else page.usernames
    return Page(page.key, person, usernames, shows)


def _cost(fix: Fix, done: set[Fix]) -> float:
    if fix in done:
        return 0
    return 4 if fix.facet == "username" else _COSTS[fix.method]


def cheapest(paths: list[set[Fix]], done: set[Fix], limit: int = 20_000) -> set[Fix]:
    """The easiest set of changes that breaks every path."""
    best: tuple[float, set[Fix]] = (float("inf"), set())
    tries = 0

    def low(left: list[set[Fix]]) -> float:
        """No answer can cost less: these paths have no change in common."""
        total = 0.0
        used: set[Fix] = set()
        for path in left:
            if not path & used:
                total += min(_cost(f, done) for f in path)
                used |= path
        return total

    def search(chosen: set[Fix], cost: float) -> None:
        nonlocal best, tries
        tries += 1
        left = [p for p in paths if not p & chosen]
        if not left:
            best = min(best, (cost, chosen), key=lambda x: x[0])
            return
        if cost + low(left) >= best[0] or (tries > limit and best[1]):
            return
        path = min(left, key=len)

        def rank(fix: Fix) -> tuple:
            return _cost(fix, done) / sum(fix in p for p in left), fix

        for fix in sorted(path, key=rank):
            search(chosen | {fix}, cost + _cost(fix, done))

    search(set(), 0)
    return best[1]


class Plan(NamedTuple):
    fixes: set[Fix]
    #: (start, private fact, page) of the paths that no change can break
    stuck: set[tuple[str, str, str]]
    #: change -> the paths that it helps to break
    breaks: dict[Fix, set[tuple[str, str, str]]]


def ends(
    hide: Iterable[HideKind], reached: dict[str, list[Tie]], found: dict[str, Page]
) -> list[tuple[HideKind, str]]:
    return [(kind, key) for key in reached for kind in hide if kind in found[key].shows]


def plan(
    starts: list[tuple[Page, list[HideKind]]],
    found: list[Page],
    done: set[Fix],
    refused: set[Fix],
) -> Plan:
    """The easiest changes after which no start leads to a private fact.

    A change can leave a longer way open, so each answer is tried again.
    """
    stuck: set[tuple[str, str, str]] = set()
    broken: dict[tuple[str, str, str], list[set[Fix]]] = {}
    chosen: set[Fix] = set()
    while True:
        left = [p for page in found if (p := without(page, chosen))]
        by_key = {p.key: p for p in left}
        new = False
        for start, hide in starts:
            reached = reach(start, left)
            for kind, key in ends(hide, reached, by_key):
                goal = (start.person.label, kind, key)
                if goal in stuck:
                    continue
                new = True
                if ways := fixes(key, kind, reached, by_key) - refused - chosen:
                    broken.setdefault(goal, []).append(ways)
                else:
                    stuck.add(goal)
                    broken.pop(goal, None)
        if not new:
            breaks = {
                fix: {g for g, ways in broken.items() if any(fix in w for w in ways)}
                for fix in chosen
            }
            return Plan(chosen, stuck, breaks)
        chosen = cheapest([w for ways in broken.values() for w in ways], done)


def optout_days(domain: str) -> int:
    sites = load_data("bazzell_brokers.json")
    assert isinstance(sites, list)
    return next(
        (s["estimated_days_to_remove"] for s in sites if s["domain"] == domain), 45
    )
