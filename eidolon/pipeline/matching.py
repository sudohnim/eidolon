"""Decide how well a result matches the target, and say why.

The same name is not enough, because many people can share it. A result counts
only when one more thing matches: the place, the username, a link from a profile
that is the target's, or a fact that the user gave.
"""

from __future__ import annotations

import re
from datetime import date

from eidolon.core.findings import (
    Account,
    BrokerExposure,
    Confidence,
    Finding,
    PersonRecord,
    confidence_rank,
)
from eidolon.core.registry import resolve_name
from eidolon.core.state import ScanState
from eidolon.pipeline.decisions import _key
from eidolon.pipeline.employers import _employer, _plain, _text
from eidolon.sources.broker_scan import _STATE_ABBREVS, state_to_abbrev
from eidolon.sources.name_search import NameSearchInput, _places
from eidolon.sources.ny_corporations import _words, other_middle, same_person
from eidolon.sources.places import places_in

#: the parts of a profile that can hold a place, the clearest first
_PLACE_FIELDS = ("location", "city", "bio", "description", "tagline", "page")
_LINK = re.compile(r"https?://[^\s\"'<>|,)]+|\b[\w-]+(?:\.[\w-]+)+/[^\s\"'<>|,)]+")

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
    if len(_words(shown)) > 1:
        # some countries write the last name first
        same = sorted(_words(shown)) == sorted(_words(name))
        return ["name"] * (same or same_person(name, shown))
    handle = "".join(_words(shown or account.selector))
    fits = bool(name) and handle == "".join(_words(name))
    return ["a username like your name"] * fits


def _past(state: ScanState) -> list[str]:
    """Each earlier place, and its state: "Reno, NV" gives Reno and Nevada."""
    parts = [p.strip() for x in state.known.past_places for p in x.split(",")]
    states = {code: name for name, code in _STATE_ABBREVS.items()}
    return [states.get(p.lower(), p) for p in parts if p]


def _names(place: str, text: str) -> bool:
    code = _STATE_ABBREVS.get(place.lower(), "")
    return bool(
        re.search(rf"\b{re.escape(place)}\b", text, re.I)
        or (code and re.search(rf",\s*{code.upper()}\b", text))
    )


def _place(state: ScanState, account: Account, name: str) -> tuple[str, str]:
    """(the target's place, another place) that the profile shows first."""
    home = NameSearchInput(
        name=name, city=state.location_city or "", state=state.location_state or ""
    )
    if not (home.city or home.state):
        return "", ""
    code = state_to_abbrev(home.state) if home.state else ""
    last = (_words(name) or [""])[-1]
    past = _past(state)
    codes = {code, *(_STATE_ABBREVS.get(p.lower(), "") for p in past)} - {""}
    names = "|".join(map(re.escape, [*_places(home), *past]))
    for field in _PLACE_FIELDS:
        text = str(_profile(account).get(field) or "")
        found = [
            (at, shown, there in codes)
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


def _same_words(facts: list[str], text: str) -> str:
    """The first of the facts that the text names."""
    return next((f for f in facts if (key := _plain(f)) and f" {key} " in text), "")


def _full_name(state: ScanState, name: str) -> str:
    first, *middle, last = name.split() if " " in name else ("", "")
    middle = [state.known.middle_name] if state.known.middle_name else middle
    return " ".join([first, *middle, last])


def _facts(
    state: ScanState, name: str, shown: str, text: str, employer: str, school: str
) -> tuple[list[str], list[str], int]:
    """(what matches, what differs, the weight of what differs) between the
    result and what the user knows about the target."""
    known = state.known
    proof, against, weight = [], [], 0
    if job := _same_words(known.employers, text):
        proof.append(f"your employer ({job})")
    elif known.employers and _employer(employer):
        against.append(f"employer ({employer})")
    if place := _same_words(known.schools, text):
        proof.append(f"your school ({place})")
    elif known.schools and school:
        against.append(f"school ({school})")
    if job := _rejected_employer(state, text):
        against.append(f"employer ({job}, as a result that you rejected)")
    weight = len(against)
    full = _full_name(state, name)
    if other_middle(full, shown):
        # people change jobs, but not their middle name
        against.append(f"middle name ({shown})")
        weight += 2
    elif known.middle_name and len(_words(shown)) > 2 and same_person(name, shown):
        proof.append("your middle name")
    return proof, against, weight


def _school(profile: dict) -> str:
    if profile.get("school"):
        return str(profile["school"])
    texts = (str(profile.get(k) or "") for k in ("bio", "description", "page"))
    return next((m[0] for t in texts if (m := _SCHOOL.search(t))), "")


def _birth(state: ScanState, year: int | None) -> tuple[list[str], list[str]]:
    born = state.known.birth_year
    if not born or not year:
        return [], []
    # an age gives the year only roughly, and a site can be old
    if abs(born - year) <= 2:
        return ["your age"], []
    return [], [f"age (born about {year})"]


def _account(state: ScanState, a: Account, name: str) -> Account:
    sign = "" if a.confidence == Confidence.CONFIRMED else _same_as_rejected(state, a)
    if sign:
        payload = {**a.payload, "other_person": sign}
        update = {"confidence": Confidence.UNVERIFIED, "payload": payload}
        return a.model_copy(update=update)
    given = {c.value.lower() for c in state.classifications if c.type == "username"}
    profile = _profile(a)
    company = str(profile.get("company") or "")
    website = a.title == "Website"
    shown = "" if website else str(profile.get("fullname") or "")
    proof, against, weight = _facts(
        state, name, shown, _text(a), company, _school(profile)
    )
    year = re.search(r"\b(19|20)\d\d\b", _birthday(profile))
    same, other = _birth(state, int(year[0]) if year else None)
    proof, against, weight = proof + same, against + other, weight + 2 * len(other)
    if a.selector.lower() in given:
        proof.insert(0, "the username that you gave")
    near, far = _place(state, a, name)
    if near:
        proof.insert(0, f"your area ({near})")
    if far:
        against.insert(0, f"place ({far})")
    linked = _linked(state, a)
    proof += [f"a link on your {site} profile" for site in linked]
    named = _name_match(a, name)
    # a place without the name fits millions of people
    count = len(proof) if named or linked or a.selector.lower() in given else 0
    level = _level(a, count + bool(linked), weight + bool(far))
    payload = {**a.payload, "matches": named + proof, "conflicts": against}
    if level == Confidence.UNVERIFIED and named and (far or weight > 1):
        payload["other_person"] = f"place {far}" if far else against[-1]
    return a.model_copy(update={"confidence": level, "payload": payload})


def _birthday(profile: dict) -> str:
    return " ".join(str(v) for k, v in profile.items() if "birth" in k)


def _record(state: ScanState, r: PersonRecord, name: str) -> PersonRecord:
    in_area = r.payload.get("in_area", _rank(r) > 0)
    text = f" {' '.join(_plain(job) for job in r.jobs)} "
    proof, against, weight = _facts(state, name, r.person, text, r.employer, "")
    if in_area:
        proof.insert(0, "your area")
    elif past := next((p for p in _past(state) if _names(p, r.address)), ""):
        proof.insert(0, f"a place where you lived ({past})")
    level = _level(r, len(proof), weight)
    payload = {
        **r.payload,
        "in_area": in_area,
        "matches": ["name", *proof],
        "conflicts": against,
    }
    return r.model_copy(update={"confidence": level, "payload": payload})


def _broker(state: ScanState, b: BrokerExposure, name: str) -> BrokerExposure:
    """Keep the people on the site who can be the target."""
    fits, signs = [], []
    for person in b.records:
        age = re.search(r"\d+", person.age)
        year = date.today().year - int(age[0]) if age else None
        other = _birth(state, year)[1]
        if other_middle(_full_name(state, name), person.name):
            other.append(f"middle name ({person.name})")
        signs += other
        if not other:
            fits.append(person)
    if not signs:
        return b
    if fits:
        return b.model_copy(update={"records": fits})
    payload = {**b.payload, "conflicts": signs}
    return b.model_copy(
        update={"confidence": Confidence.UNVERIFIED, "payload": payload}
    )


def _level(finding: Finding, matches: int, conflicts: int) -> Confidence:
    """An own email or phone on a profile is proof, so that level stays."""
    if _rank(finding) >= confidence_rank(Confidence.PROBABLE):
        return finding.confidence
    if matches - conflicts > 1:
        return Confidence.PROBABLE
    # a source or a shared picture can already show one match
    known = max(matches, _rank(finding))
    return Confidence.POSSIBLE if known >= max(conflicts, 1) else Confidence.UNVERIFIED


def _contacts(account: Account) -> set[str]:
    """The emails and phone numbers on the profile."""
    text = " ".join(map(str, _profile(account).values())).lower()
    mails = re.findall(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+", text)
    phones = re.findall(r"(?<!\d)\(?\d{3}\)?[-. ]\d{3}[-. ]\d{4}(?!\d)", text)
    return {m for m in mails if "noreply" not in m} | {
        re.sub(r"\D", "", p) for p in phones
    }


def _same_as_rejected(state: ScanState, a: Account) -> str:
    """What ties the profile to a person that the user rejected, or ""."""
    own = {c.value.lower() for c in state.classifications}
    for other in state.rejected:
        if not isinstance(other, Account):
            continue
        if (_contacts(a) & _contacts(other)) - own:
            return "same email or phone as a result that you rejected"
        if _key(other.url) in _links(a) or _key(a.url) in _links(other):
            return "linked with a result that you rejected"
    return ""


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


def _match(state: ScanState, finding: Finding, name: str) -> Finding:
    if isinstance(finding, Account) and not finding.payload.get("other_person"):
        return _account(state, finding, name)
    if isinstance(finding, PersonRecord):
        return _record(state, finding, name)
    if isinstance(finding, BrokerExposure):
        return _broker(state, finding, name)
    return finding


def match_node(state: ScanState) -> ScanState:
    name = resolve_name(state) or ""
    # a proven profile can link to one that links to the next
    for _ in range(3):
        findings = [_match(state, f, name) for f in state.findings]
        if findings == state.findings:
            break
        state = state.model_copy(update={"findings": findings})
    return state
