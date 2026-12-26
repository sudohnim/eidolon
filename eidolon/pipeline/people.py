"""Group the results that describe one person, whoever that is.

Each fact that two results share has a weight: about how many times it makes the
group of possible people smaller, as a power of 10. A common name needs more
facts than a rare one. A group does not prove that the person is the target, but
the proof for one result counts for the others, up to "probable".
"""

from __future__ import annotations

import math
import re
from dataclasses import dataclass, field
from datetime import date
from functools import cache
from itertools import combinations
from typing import NamedTuple, cast

from eidolon.core.findings import (
    Account,
    BrokerExposure,
    Confidence,
    Credential,
    Finding,
    PersonRecord,
    confidence_rank,
)
from eidolon.core.names import name_words, other_middle, same_person
from eidolon.core.phones import e164, numbers_in
from eidolon.core.places import STATES, places_in
from eidolon.core.request import decision_key
from eidolon.core.state import ScanState
from eidolon.pipeline.correlate import _mailbox
from eidolon.utils import load_data

WEIGHTS = {
    "state": 1.3,
    "age": 1.3,
    "middle name": 1.3,
    "city": 2.3,
    "large employer": 2.3,
    "school": 2.5,
    "employer": 3,
    "username": 3,
    "relative": 3.5,
    "link": 5,
    "street address": 6,
    "picture": 6,
    "email or phone number": 7,
}
#: less than one other person in 10 has this name and these facts
SURE = 1.0
#: two results are about one person
JOINED = 0.5
#: two different pictures differ in 12 bits or more, a copy in 0 to 4
SAME_PICTURE = 6

_LINK = re.compile(r"https?://[^\s\"'<>|,)]+|\b[\w-]+(?:\.[\w-]+)+/[^\s\"'<>|,)]+")
_LEGAL = frozenset("inc llc llp ltd corp corporation co company plc the of".split())
#: these say nothing about who the person is
_COMMON = re.compile(
    r"(self|not|un)( ?employed)?|none|n a|na|retired|start ?up|student|homemaker|"
    r"freelancer?|consultant|consulting|contractor|owner|business|various|"
    r"information requested.*|requested|refused|private|state new york|"
    r"(city|state|university)( new york)?|us government|government"
)
#: more than 200,000 people work there
_LARGE = re.compile(
    r"(walmart|amazon|fedex|ups|united parcel service|home depot|target|kroger|"
    r"starbucks|marriott|mcdonalds|walgreens|cvs|cvs health|lowes|costco|usps|"
    r"united states postal service|us postal service|us army|us navy|us air force|"
    r"jpmorgan|jpmorgan chase|bank america|wells fargo|unitedhealth group|ibm|"
    r"accenture|deloitte|department education|department veterans affairs)( .*)?"
)


class Proof(NamedTuple):
    kind: str
    text: str


@dataclass(eq=False)
class Person:
    """One result, as the facts that it shows about somebody."""

    finding: Finding
    label: str
    name: str = ""
    homes: list[tuple[str, str, str]] = field(default_factory=list)
    places: set[tuple[str, str]] = field(default_factory=set)
    contacts: set[str] = field(default_factory=set)
    jobs: set[str] = field(default_factory=set)
    text: str = ""
    school: str = ""
    relatives: set[str] = field(default_factory=set)
    born: int | None = None
    picture: int | None = None
    url: str = ""
    links: set[str] = field(default_factory=set)
    rejected: bool = False
    #: what ties this result to the target
    proofs: list[Proof] = field(default_factory=list)


def _plain(text: str) -> str:
    return " ".join(w for w in name_words(text) if w not in _LEGAL)


def _in_order(name: str) -> str:
    """DOE, JANE B -> JANE B DOE"""
    last, _, first = name.partition(",")
    return f"{first.strip()} {last}" if first.strip() else name


def _employer(text: str) -> str:
    """The words that identify the employer, or "" if many people share it."""
    name = _plain(text)
    return "" if len(name) < 4 or _COMMON.fullmatch(name) else name


def employer_kind(text: str) -> str:
    return "large employer" if _LARGE.fullmatch(_plain(text)) else "employer"


def _text(account: Account) -> str:
    """The words on the profile, without links and images."""
    profile = account.payload.get("profile") or {}
    shown = " | ".join(
        str(v) for v in profile.values() if not re.match(r"https?:", str(v))
    )
    return f" {_plain(shown)} "


def contacts(account: Account) -> set[str]:
    """The emails and phone numbers on the profile."""
    profile = account.payload.get("profile") or {}
    text = " ".join(map(str, profile.values())).lower()
    mails = re.findall(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+", text)
    phones = {e164(str(v)) for k, v in profile.items() if "phone" in k} - {""}
    return {m for m in mails if "noreply" not in m} | {*numbers_in(text)} | phones


def links(account: Account) -> set[str]:
    profile = account.payload.get("profile") or {}
    texts = [*map(str, profile.values()), *account.payload.get("links", [])]
    return {
        decision_key(link.rstrip(".")) for text in texts for link in _LINK.findall(text)
    }


def born(profile: dict) -> int | None:
    text = " ".join(str(v) for k, v in profile.items() if "birth" in k)
    year = re.search(r"\b(19|20)\d\d\b", text)
    return int(year[0]) if year else None


def born_from_age(age: str) -> int | None:
    years = re.search(r"\d+", age)
    return date.today().year - int(years[0]) if years else None


def _home(address: str) -> tuple[str, str, str] | None:
    """(house number, first word of the street, zip code or city)."""
    street, _, rest = address.partition(",")
    found = re.match(r"\s*(\d+(?:-\d+)?)\s+(.+)", street)
    words = name_words(found[2]) if found else []
    first = next(
        (w for w in words if not re.fullmatch("[nsew]|north|south|east|west", w)), ""
    )
    zips = re.findall(r"\b\d{5}\b", rest)
    where = zips[-1] if zips else _plain(rest.split(",")[0])
    if not (found and first and where):
        return None
    return found[1].replace("-", ""), first, where


def _town(address: str) -> tuple[str, str]:
    """(city, state code) of "1 Oak St, Astoria, NY 11102"."""
    found = re.search(r"([^,]+),\s*([A-Za-z]{2})\b(?:\s+[\d-]+)?\s*$", address)
    if not found or found[2].lower() not in STATES.values():
        return "", ""
    return _plain(found[1]), found[2].lower()


def _towns(text: str) -> set[tuple[str, str]]:
    return {
        ("" if shown.lower() in STATES else _plain(shown.split(",")[0]), code)
        for _, shown, code in places_in(text, alone=True)
    }


@cache
def namesakes(name: str) -> float:
    """About how many people in the US have this name, as a power of 10."""
    counts = cast(dict, load_data("surnames.json"))
    last = (name_words(name) or [""])[-1]
    # the file has no surname with less than 2,000 people
    people = counts.get(last, 1_000 if last else 10_000)
    # one person in 100 has the same common first name
    return math.log10(people / 100)


def strength(name: str, proofs: list[Proof]) -> float:
    """How much smaller than one the number of other people is who fit."""
    found = {p.kind: WEIGHTS[p.kind] for p in proofs}
    if "city" in found:
        found.pop("state", None)
    return sum(found.values()) - namesakes(name)


def _of_account(a: Account) -> Person:
    profile = a.payload.get("profile") or {}
    company = _employer(str(profile.get("company") or ""))
    return Person(
        finding=a,
        label=a.platform,
        name="" if a.title == "Website" else str(profile.get("fullname") or ""),
        places=_towns(str(profile.get("location") or profile.get("city") or "")),
        contacts=contacts(a),
        jobs={company} if company else set(),
        text=_text(a),
        school=_plain(str(profile.get("school") or "")),
        born=born(profile),
        picture=int(a.payload["picture"], 16) if a.payload.get("picture") else None,
        url=decision_key(a.url),
        links=links(a),
    )


def _at(address: str) -> dict:
    home, town = _home(address), _town(address)
    return {"homes": [home] if home else [], "places": {town} if town[1] else set()}


def _people(state: ScanState, name: str, findings: list[Finding]) -> list[Person]:
    mailboxes = {_mailbox(c.value) for c in state.classifications if c.type == "email"}
    people = []
    for f in findings:
        if isinstance(f, Account) and not f.payload.get("other_person"):
            people.append(_of_account(f))
        elif isinstance(f, PersonRecord):
            jobs = {_employer(j.rpartition(" at ")[2]) for j in f.jobs if " at " in j}
            person = Person(f, f.register_name, _in_order(f.person), **_at(f.address))
            person.jobs = jobs - {""}
            people.append(person)
        elif isinstance(f, BrokerExposure):
            for r in f.records:
                person = Person(f, f.broker, r.name, born=born_from_age(r.age))
                for address in r.addresses:
                    person.homes += _at(address)["homes"]
                    person.places |= _at(address)["places"]
                person.relatives = {_plain(x) for x in r.relatives}
                person.contacts = set(r.phones)
                people.append(person)
        elif isinstance(f, Credential) and _mailbox(f.email) in mailboxes:
            shown = _in_order(f.name).strip()
            if name and " " in shown and not same_person(name, shown):
                continue  # an old owner of the address, or a typing error
            phone = e164(f.phone)
            person = Person(f, "a leaked record of your email", name, **_at(f.address))
            person.contacts = {phone} - {""}
            people.append(person)
    return people


# the same few names are compared for each pair of results
_same_name = cache(same_person)
_other_middle = cache(other_middle)


def _sure(person: Person) -> bool:
    return not person.rejected and confidence_rank(
        person.finding.confidence
    ) >= confidence_rank(Confidence.PROBABLE)


def shared(name: str, a: Person, b: Person) -> list[Proof]:
    """The facts that both results show."""
    found = []

    def add(kind: str, same: object) -> None:
        if same:
            found.append(Proof(kind, ""))

    add("email or phone number", a.contacts & b.contacts)
    if a.picture is not None and b.picture is not None:
        add("picture", (a.picture ^ b.picture).bit_count() <= SAME_PICTURE)
    for x, y in ((a, b), (b, a)):
        # anyone can link to someone else
        add("link", (_sure(x) or a.rejected or b.rejected) and y.url in x.links)
    if any(" " in p.name and not _same_name(name, p.name) for p in (a, b)):
        return found
    add("street address", set(a.homes) & set(b.homes))
    add("city", {p for p in a.places if p[0]} & {p for p in b.places if p[0]})
    add("state", {p[1] for p in a.places} & {p[1] for p in b.places} - {""})
    for job in sorted(a.jobs | b.jobs):
        if all(job in p.jobs or f" {job} " in p.text for p in (a, b)):
            found.append(Proof(employer_kind(job), job))
    add("school", a.school and a.school == b.school)
    add("relative", a.relatives & b.relatives)
    add("age", a.born and b.born and abs(a.born - b.born) <= 2)
    return found


def _differ(a: Person, b: Person) -> bool:
    """A fact that one person cannot have twice."""
    if a.born and b.born and abs(a.born - b.born) > 2:
        return True
    if {a.rejected, b.rejected} == {True, False}:
        kept = b if a.rejected else a
        if kept.finding.confidence == Confidence.CONFIRMED:
            return True
    return _other_middle(a.name, b.name) or _other_middle(b.name, a.name)


def _candidates(name: str, people: list[Person]) -> list[tuple[Person, Person]]:
    """The pairs that can share enough. A scan can have 100,000 pairs."""
    jobs = {job for p in people for job in p.jobs}
    rare = bool(name) and WEIGHTS["city"] - namesakes(name) >= JOINED
    same: dict[object, list[int]] = {}
    for n, p in enumerate(people):
        facts: set[object] = {*p.contacts, *p.homes, *p.links, p.url, p.school}
        facts |= {("relative", x) for x in p.relatives}
        facts |= {("job", j) for j in jobs if j in p.jobs or f" {j} " in p.text}
        facts |= {("born", p.born + d) for d in (-1, 0, 1)} if p.born else set()
        facts |= p.places if rare else set()
        facts |= {"picture"} if p.picture is not None else set()
        for fact in facts - {""}:
            same.setdefault(fact, []).append(n)
    pairs = {pair for who in same.values() for pair in combinations(who, 2)}
    return [(people[a], people[b]) for a, b in sorted(pairs)]


def group(name: str, people: list[Person]) -> list[tuple[list[Person], dict]]:
    """The people, and for each pair in a group the facts that tie it together."""
    pairs = []
    for a, b in _candidates(name, people):
        # without a name from the user, two results can still show one name
        who = name or next((p.name for p in (a, b) if " " in p.name), "")
        if a.finding is b.finding or not (found := shared(who, a, b)):
            continue
        away = {p[1] for p in a.places} and {p[1] for p in b.places}
        moved = away and not {p.kind for p in found} & {"state", "city"}
        weight = strength(who, found) - bool(moved)
        if weight >= JOINED and not _differ(a, b):
            pairs.append((weight, a, b, found))
    groups = {id(p): [p] for p in people}
    ties: dict[tuple[int, int], list[Proof]] = {}
    # a rejected person takes the results first, except the confirmed ones
    pairs.sort(key=lambda x: (not (x[1].rejected or x[2].rejected), -x[0]))
    for _, a, b, found in pairs:
        ours, theirs = groups[id(a)], groups[id(b)]
        if ours is not theirs:
            if any(_differ(x, y) for x in ours for y in theirs):
                continue
            ours += theirs
            groups.update({id(p): ours for p in theirs})
        ties[id(a), id(b)] = ties[id(b), id(a)] = found
    unique = {id(g): g for g in groups.values()}
    return [
        (g, {k: v for k, v in ties.items() if k[0] in {id(p) for p in g}})
        for g in unique.values()
        if len(g) > 1
    ]


def _same_as(person: Person, members: list[Person], ties: dict) -> dict[str, list[str]]:
    """{"employer": ["GitHub"]}: the results with the same fact."""
    out: dict[str, set[str]] = {}
    for other in members:
        for proof in ties.get((id(person), id(other)), []):
            if proof.kind not in ("state", "city", "age") and not other.rejected:
                kind = proof.kind.removeprefix("large ")
                out.setdefault(kind, set()).add(other.label)
    return {kind: sorted(labels) for kind, labels in sorted(out.items())}


def group_results(
    state: ScanState, name: str, proofs: dict[int, list[Proof]]
) -> list[Finding]:
    """The findings, with the level that the other results of the person give."""
    people = _people(state, name, state.findings)
    others = _people(state, name, list(state.rejected))
    own = {c.value.lower() for c in state.classifications}
    for person in others:
        person.rejected = True
    for person in (*people, *others):
        person.contacts -= own
        person.proofs = proofs.get(id(person.finding), [])
    updates: dict[int, Finding] = {}
    kept: dict[int, list[int]] = {}
    for members, ties in group(name, [*people, *others]):
        wrong = any(p.rejected for p in members)
        every = [proof for p in members for proof in p.proofs]
        for person in members:
            f = updates.get(id(person.finding), person.finding)
            if person.rejected or isinstance(f, Credential):
                continue
            payload = {**f.payload, "same_as": _same_as(person, members, ties)}
            level = f.confidence
            if wrong:
                level = Confidence.UNVERIFIED
                payload["other_person"] = "same person as a result that you rejected"
            else:
                best = [_level(p) for p in members if p.finding is not person.finding]
                if every and strength(name, every) >= SURE:
                    best.append(Confidence.PROBABLE)
                lifted = min(
                    max(best, key=confidence_rank),
                    Confidence.PROBABLE,
                    key=confidence_rank,
                )
                level = max(level, lifted, key=confidence_rank)
                if isinstance(f, BrokerExposure) and lifted == Confidence.PROBABLE:
                    place = [p for p in people if p.finding is person.finding]
                    kept.setdefault(id(person.finding), []).append(place.index(person))
            updates[id(person.finding)] = f.model_copy(
                update={"confidence": level, "payload": payload}
            )
    for key, numbers in kept.items():
        page = cast(BrokerExposure, updates[key])
        records = [page.records[n] for n in sorted(numbers)]
        updates[key] = page.model_copy(update={"records": records})
    return [updates.get(id(f), f) for f in state.findings]


def _level(person: Person) -> Confidence:
    """A leaked record of the target's own mailbox is about the target."""
    if isinstance(person.finding, Credential):
        return Confidence.CONFIRMED
    return person.finding.confidence
