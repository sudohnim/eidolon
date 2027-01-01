"""Decide how well a result matches the target, and say why.

The same name is not enough, because many people can share it. A result counts
only when one more thing matches: the place, the username, a link from a profile
that is the target's, a fact that the user gave, or another result that counts.
"""

from __future__ import annotations

import re

from eidolon.core.findings import (
    Account,
    BrokerExposure,
    BrokerRecord,
    Confidence,
    Finding,
    PersonRecord,
    confidence_rank,
    is_hint,
)
from eidolon.core.names import middle_name, name_words, other_middle, same_person
from eidolon.core.places import (
    STATES,
    borough,
    in_area,
    place_names,
    places_in,
    state_code,
)
from eidolon.core.request import decision_key
from eidolon.core.state import ScanState
from eidolon.core.streets import home
from eidolon.pipeline.groups import (
    CLEAR,
    SURE,
    Proof,
    _employer,
    _plain,
    _text,
    _town,
    born,
    born_from_age,
    employer_kind,
    group_results,
    links,
    strength,
)
from eidolon.sources.registry import resolve_name

#: the parts of a profile that can hold a place, the clearest first
_PLACE_FIELDS = ("location", "city", "bio", "description", "tagline", "page")

_MONTHS = "jan feb mar apr may jun jul aug sep oct nov dec".split()
_SCHOOL = re.compile(
    r"(?:[A-Z][\w&'-]+ ){1,4}(?:University|College)\b|"
    r"\bUniversity of [A-Z][\w-]+(?: [A-Z][\w-]+)?"
)


def _rank(finding: Finding) -> int:
    return confidence_rank(finding.confidence)


def _profile(account: Account) -> dict:
    return account.payload.get("profile") or {}


def _name_match(account: Account, name: str) -> list[str]:
    """How the profile fits the name: it shows it, or only its username does."""
    if account.title == "Website":
        return ["name"]  # this source keeps only pages that start with the name
    shown = str(_profile(account).get("fullname") or "")
    if len(name_words(shown)) > 1:
        # some countries write the last name first
        same = sorted(name_words(shown)) == sorted(name_words(name))
        return ["name"] * (same or same_person(name, shown))
    handle = "".join(name_words(shown or account.selector))
    fits = bool(name) and handle == "".join(name_words(name))
    return ["a username like the name"] * fits


def _past(state: ScanState) -> list[str]:
    """Each earlier place, and its state: "Reno, NV" gives Reno and Nevada."""
    parts = [p.strip() for x in state.known.past_places for p in x.split(",")]
    states = {code: name for name, code in STATES.items()}
    return [states.get(p.lower(), p) for p in parts if p]


def _names(place: str, text: str) -> bool:
    code = STATES.get(place.lower(), "")
    return bool(
        re.search(rf"\b{re.escape(place)}\b", text, re.I)
        or (code and re.search(rf",\s*{code.upper()}\b", text))
    )


def _place(state: ScanState, account: Account, name: str) -> tuple[str, str]:
    """(the target's place, another place) that the profile shows first."""
    city, region = state.location_city or "", state.location_state or ""
    if not (city or region):
        return "", ""
    code = state_code(region)
    last = (name_words(name) or [""])[-1]
    past = _past(state)
    codes = {code, *(STATES.get(p.lower(), "") for p in past)} - {""}
    names = "|".join(map(re.escape, [*place_names(city, region), *past]))
    for field in _PLACE_FIELDS:
        text = str(_profile(account).get(field) or "")
        found = [
            (at, shown, there in codes)
            for at, shown, there in places_in(text, field in ("location", "city"), last)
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


def _linked(state: ScanState, account: Account) -> list[str]:
    """The sites of the target's proven profiles that link to this one."""
    own = decision_key(account.url)
    return [
        a.platform
        for a in state.findings_of(Account)
        if a is not account
        and not is_hint(a)
        and _rank(a) >= confidence_rank(Confidence.PROBABLE)
        and own
        and own in links(a)
    ]


def _same_words(facts: list[str], text: str) -> str:
    """The first of the facts that the text names."""
    return next((f for f in facts if (key := _plain(f)) and f" {key} " in text), "")


def _full_name(state: ScanState, name: str) -> str:
    first, *middle, last = name.split() if " " in name else ("", "")
    middle = [state.known.middle_name] if state.known.middle_name else middle
    return " ".join([first, *middle, last])


def _facts(
    state: ScanState, name: str, shown: str, text: str, employer: str, school: str
) -> tuple[list[Proof], list[str], int]:
    """(what matches, what differs, the weight of what differs) between the
    result and what the user knows about the target."""
    known = state.known
    proof: list[Proof] = []
    against: list[str] = []
    if job := _same_words(known.employers, text):
        proof.append(Proof(employer_kind(job), f"same employer ({job})"))
    elif known.employers and _employer(employer):
        against.append(f"employer ({employer})")
    if place := _same_words(known.schools, text):
        proof.append(Proof("school", f"same school ({place})"))
    elif known.schools and school:
        against.append(f"school ({school})")
    if job := _rejected_employer(state, text):
        against.append(f"employer ({job}, as on a page that you rejected)")
    weight = len(against)
    full = _full_name(state, name)
    if other_middle(full, shown):
        # people change jobs, but not their middle name
        against.append(f"middle name ({shown})")
        weight += 2
    elif known.middle_name and middle_name(name, shown) and same_person(name, shown):
        proof.append(Proof("middle name", "same middle name"))
    return proof, against, weight


def _school(profile: dict) -> str:
    if profile.get("school"):
        return str(profile["school"])
    texts = (str(profile.get(k) or "") for k in ("bio", "description", "page"))
    return next((m[0] for t in texts if (m := _SCHOOL.search(t))), "")


def _birth(state: ScanState, year: int | None) -> tuple[list[Proof], list[str]]:
    known = state.known.birth_year
    if not known or not year:
        return [], []
    # an age gives the year only roughly, and a site can be old
    if abs(known - year) <= 2:
        return [Proof("age", "same age")], []
    return [], [f"age (born about {year})"]


def _account(state: ScanState, a: Account, name: str) -> tuple[Account, list[Proof]]:
    given = {c.value.lower() for c in state.classifications if c.type == "username"}
    profile = _profile(a)
    company = str(profile.get("company") or "")
    website = a.title == "Website"
    shown = "" if website else str(profile.get("fullname") or "")
    proof, against, weight = _facts(
        state, name, shown, _text(a), company, _school(profile)
    )
    same, other = _birth(state, born(profile))
    proof, against, weight = proof + same, against + other, weight + 2 * len(other)
    if a.selector.lower() in given:
        proof.insert(0, Proof("username", "the username that you gave"))
    near, far = _place(state, a, name)
    if near:
        cities = state.location_city or state.known.past_places
        kind = "city" if cities and not _is_state(near) else "state"
        proof.insert(0, Proof(kind, f"same area ({near})"))
    if far:
        against.insert(0, f"place ({far})")
    linked = _linked(state, a)
    proof += [Proof("link", f"a link on the {site} profile") for site in linked]
    named = _name_match(a, name)
    # a place without the name fits millions of people
    if not (named or linked or a.selector.lower() in given):
        proof = []
        level = _level(a, name, [], weight + bool(far))
    else:
        level = _level(a, name, proof, weight + bool(far))
    payload = {
        **a.payload,
        "matches": named + [p.text for p in proof],
        "conflicts": against,
        "strangers": _strangers(name, proof),
    }
    if level == Confidence.UNVERIFIED and named and (far or weight > 1):
        payload["other_person"] = f"place {far}" if far else against[-1]
    return a.model_copy(update={"confidence": level, "payload": payload}), proof


def _other_month(state: ScanState, age: str) -> bool:
    """Whether "born in March 1985" has another month than the user."""
    shown, known = re.search(rf"\b({'|'.join(_MONTHS)})", age.lower()), state.known
    if not shown or len(known.birth_date) < 10:
        return False
    # a site writes January if it knows only the year
    return shown[1] not in ("jan", _MONTHS[int(known.birth_date[5:7]) - 1])


def _is_state(place: str) -> bool:
    return place.lower() in STATES and place.lower() != "new york"


def _strangers(name: str, proof: list[Proof]) -> int:
    """About how many other people have the name and fit as well."""
    return round(10 ** -strength(name, proof)) if name else 0


def _record(
    state: ScanState, r: PersonRecord, name: str
) -> tuple[PersonRecord, list[Proof]]:
    in_area = r.payload.get("in_area", _rank(r) > 0)
    text = f" {' '.join(_plain(job) for job in r.jobs)} "
    proof, against, weight = _facts(state, name, r.person, text, r.employer, "")
    if in_area:
        kind = "city" if state.location_city or state.location_zip else "state"
        proof.insert(0, Proof(kind, "same area"))
    elif past := next((p for p in _past(state) if _names(p, r.address)), ""):
        kind = "state" if _is_state(past) else "city"
        proof.insert(0, Proof(kind, f"an earlier place ({past})"))
    payload = {
        **r.payload,
        "in_area": in_area,
        "matches": ["name", *(p.text for p in proof)],
        "conflicts": against,
        "strangers": _strangers(name, proof),
    }
    level = _level(r, name, proof, weight)
    return r.model_copy(update={"confidence": level, "payload": payload}), proof


def _home(state: ScanState, address: str) -> str | None:
    """The city of the address, if the user lives or lived there."""
    city, code = _town(address)
    zip_code = (re.findall(r"\b(\d{5})(?:-\d{4})?\s*$", address) or [""])[0]
    places = [(state.location_city, state.location_state, state.location_zip)]
    past = (x.partition(",") for x in state.known.past_places)
    for near, region, near_zip in [*places, *((a, b.strip(), "") for a, _, b in past)]:
        near = near or ""
        there = state_code(region) == code if region else not _is_state(near)
        if code and there and in_area(city, zip_code, near, near_zip or ""):
            return near
    return None


def _on_page(state: ScanState, name: str, page: BrokerRecord) -> list[Proof]:
    """What the page shows that the user said, or that a page of theirs shows."""
    if not same_person(name, page.name):
        return []
    known, yes = state.known, Confidence.CONFIRMED
    pages = state.findings_of(BrokerExposure)
    mine = [r for b in pages if b.confidence == yes for r in b.records]
    clear = [r for b in pages if b.payload.get("clear") for r in b.records]
    year, said = born_from_age(page.age), known.birth_year
    years = [said] if said else [born_from_age(r.age) for r in mine]
    middle = middle_name(name, page.name)[:1]
    middles = [known.middle_name, *(middle_name(name, r.name) for r in mine)]
    # only the first address is the one of today
    homes = [_home(state, x) for x in page.addresses]
    now = homes[0] if homes else None
    family = [
        x for x in known.relatives if any(same_person(x, y) for y in page.relatives)
    ]
    # a family has many people with one last name and a common first name
    alone = [name_words(x)[-1] for x in family] == name_words(name)[-1:]
    phones = {c.value for c in state.classifications if c.type == "phone"}
    phones = phones.union(*(r.phones for r in mine + clear))
    streets = {home(x) for r in mine + clear for x in r.addresses} - {None}
    same = {
        "age": year and any(x and abs(x - year) <= 2 for x in years),
        "middle name": middle and middle in {x[:1].lower() for x in middles},
        "large city" if borough(now or "") == "new york" else "city": now is not None,
        "earlier city": now is not None and {*homes} - {None, now},
        "relative with this last name": alone,
        "relative": family and not alone,
        "street address": streets & {home(x) for x in page.addresses},
        "email or phone number": phones & {*page.phones},
    }
    return [Proof(kind, f"same {kind}") for kind, fits in same.items() if fits]


def _is_clear(name: str, page: BrokerRecord, proof: list[Proof]) -> bool:
    """If the name, the age and the city agree, and nobody else fits."""
    kinds = {p.kind for p in proof}
    if middle_name(name, page.name) and "middle name" not in kinds:
        return False
    here = "age" in kinds and kinds & {"city", "large city"}
    return bool(here) and strength(name, proof) >= CLEAR


def _broker(
    state: ScanState, b: BrokerExposure, name: str
) -> tuple[BrokerExposure, list[Proof]]:
    """Keep the people on the site who can be the target."""
    if b.confidence == Confidence.CONFIRMED:
        return b, []
    fits, signs, near = [], [], False
    for person in b.records:
        other = _birth(state, born_from_age(person.age))[1]
        if _other_month(state, person.age):
            other.append(f"birth month ({person.age})")
        if other_middle(_full_name(state, name), person.name):
            other.append(f"middle name ({person.name})")
        signs += other
        if not other:
            fits.append(person)
        # a site can have a wrong age, and then the rest of the page agrees
        agrees = strength(name, _on_page(state, name, person))
        near = near or agrees - 3 * len(other) >= SURE
    if signs and not fits:
        payload = {**b.payload, "conflicts": signs, "other_person": not near}
        update = {"confidence": Confidence.UNVERIFIED, "payload": payload}
        return b.model_copy(update=update), []
    if len(fits) != 1:
        return b.model_copy(update={"records": fits}), []
    proof = _on_page(state, name, fits[0])
    payload = {**b.payload, "clear": _is_clear(name, fits[0], proof)}
    b = b.model_copy(update={"records": fits, "payload": payload})
    return b.model_copy(update={"confidence": _level(b, name, proof, 0)}), proof


def _level(
    finding: Finding, name: str, proof: list[Proof], conflicts: int
) -> Confidence:
    """An own email or phone on a profile is proof, so that level stays."""
    if _rank(finding) >= confidence_rank(Confidence.PROBABLE):
        return finding.confidence
    if proof and strength(name, proof) - 3 * conflicts >= SURE:
        return Confidence.PROBABLE
    # a source or another result can already show one match
    known = max(len(proof), _rank(finding))
    return Confidence.POSSIBLE if known >= max(conflicts, 1) else Confidence.UNVERIFIED


def _rejected_employer(state: ScanState, text: str) -> str:
    """An employer of a rejected person, if it is not one of the target."""
    jobs = [
        (
            r.employer
            if isinstance(r, PersonRecord)
            else str((r.payload.get("profile") or {}).get("company") or "")
        )
        for r in state.rejected
    ]
    own = {_plain(e) for e in state.known.employers}
    return _same_words([j for j in jobs if _employer(j) and _plain(j) not in own], text)


def _match(
    state: ScanState, finding: Finding, name: str
) -> tuple[Finding, list[Proof]]:
    if isinstance(finding, Account) and not finding.payload.get("other_person"):
        return _account(state, finding, name)
    if isinstance(finding, PersonRecord):
        return _record(state, finding, name)
    if isinstance(finding, BrokerExposure):
        return _broker(state, finding, name)
    return finding, []


def match_node(state: ScanState) -> ScanState:
    """The one place that says how likely each result is about the target."""
    name = resolve_name(state) or ""
    # a proven profile can link to one that links to the next
    for _ in range(3):
        matched = [_match(state, f, name) for f in state.findings]
        alone = state.model_copy(update={"findings": [f for f, _ in matched]})
        findings = group_results(alone, name, {id(f): p for f, p in matched})
        if findings == state.findings:
            break
        state = state.model_copy(update={"findings": findings})
    return state
