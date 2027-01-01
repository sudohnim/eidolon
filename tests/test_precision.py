"""How often the matching is right, on invented people with known answers."""

import random
from collections.abc import Iterator
from datetime import date

from eidolon.core.findings import Account, BrokerExposure, BrokerRecord, PersonRecord
from eidolon.core.request import ScanRequest
from eidolon.core.state import ScanState
from eidolon.pipeline.intake import intake
from eidolon.pipeline.matching import match_node

COMMON = "Smith Johnson Nguyen Garcia Lee Brown"
RARE = "Doe Mercer Quackenbush Okafor Zzyzx Lindqvist"
#: with one of these, about 10 people in the US have the full name
RAREST = ("Okafor", "Zzyzx", "Lindqvist")
FIRST = "Jane Ada Robert Maria Kevin Priya"
CITIES = """Albany, NY; Reno, NV; Austin, TX; Dayton, OH; Fresno, CA; Boise, ID;
Tulsa, OK; Mobile, AL; Tampa, FL; Macon, GA; Peoria, IL; Gary, IN; Topeka, KS;
Salem, OR; Erie, PA; Provo, UT; Tacoma, WA; Fargo, ND; Omaha, NE; Duluth, MN"""
WORDS = "Birch Cedar Maple Harbor Summit Lantern Copper Granite Prairie Falcon Willow"


def invent(rng: random.Random, name: str, city: str = "") -> dict:
    city = city or rng.choice(CITIES.replace("\n", " ").split("; "))
    words = rng.sample(WORDS.split(), 3)
    zip_code = rng.randint(10000, 99999)
    street = f"{rng.randint(1, 999)} {rng.choice(['Oak', 'Fir', 'Elm'])} St"
    # with its own numbers, a new fact does not change the other ones
    family = random.Random(f"{name} {street} {zip_code}").sample(range(100), 5)
    return {
        "name": name,
        "city": city,
        "home": f"{street}, {city} {zip_code}",
        "job": rng.choice([f"{words[0]} {words[1]} Labs", "Walmart"]),
        "school": f"{words[2]} College",
        "age": rng.randint(20, 80),
        "relatives": [f"Ada{n} {name.split()[1]}" for n in family],
    }


def results(rng: random.Random, who: dict, key: str, near: str) -> list:
    """What the sources show about one person: each profile shows some facts."""
    # a register and a people-search site know if the entry is in the area
    level = "possible" if who["city"] == near else "unverified"
    facts = {"location": who["city"], "company": who["job"], "school": who["school"]}
    found: list = [
        Account(
            dedup_key=f"{key}{n}",
            platform=f"Site{key}{n}",
            url=f"https://site{key}{n}.com/x",
            confidence="unverified",
            payload={
                "profile": {"fullname": who["name"]}
                | {k: v for k, v in facts.items() if rng.random() < 0.6}
            },
        )
        for n in range(3)
    ]
    found.append(
        PersonRecord(
            dedup_key=f"{key}r",
            register_name="Voters",
            person=who["name"],
            address=who["home"],
            confidence=level,
        )
    )
    page = BrokerRecord(
        name=who["name"],
        age=str(who["age"]),
        addresses=[who["home"]],
        relatives=who["relatives"],
    )
    found.append(
        BrokerExposure(
            dedup_key=f"{key}b",
            broker=f"Broker{key}",
            domain=f"broker{key}.com",
            records=[page],
            confidence=level,
        )
    )
    return found


def scans(*facts: str) -> Iterator[tuple[str, ScanState]]:
    """The name of 120 invented people, and the results about them and strangers."""
    rng = random.Random(7)
    for _ in range(120):
        common = rng.random() < 0.5
        last = rng.choice((COMMON if common else RARE).split())
        name = f"{rng.choice(FIRST.split())} {last}"
        target = invent(rng, name)
        near = target["city"]
        # a common name has more strangers, and one of them lives in the same city
        homes = [near, "", "", ""] if common else [""]
        findings = results(rng, target, "t", near)
        for n, home in enumerate(homes):
            findings += results(rng, invent(rng, name, home), f"s{n}", near)
        rng.shuffle(findings)
        city, state = target["city"].split(", ")
        target["birth_year"] = date.today().year - target["age"]
        target["relatives"] = target["relatives"][:2]
        request = ScanRequest(
            name=name,
            city=city,
            state=state,
            employers=[target["job"]],
            schools=[target["school"]],
            **{fact: target[fact] for fact in facts},
        )
        scan = intake(request).model_copy(update={"findings": findings})
        yield last, match_node(scan)


def rates() -> tuple[float, float]:
    """(precision, recall) of the results that the scan calls probable."""
    right = wrong = missed = 0
    for _, after in scans():
        for f in after.findings:
            said = f.confidence in ("probable", "confirmed")
            mine = f.dedup_key.startswith("t")
            right += said and mine
            wrong += said and not mine
            missed += mine and not said
    return right / (right + wrong), right / (right + missed)


def test_the_matching_finds_the_person_and_not_the_strangers():
    precision, recall = rates()
    print(f"precision {precision:.3f}, recall {recall:.3f}")
    assert precision >= 0.9 and recall >= 0.55


def clear(*facts: str) -> tuple[set[str], set[str], int]:
    """The last names whose page needs no question, those whose page needs one, and
    how many pages of strangers need none."""
    names: dict[bool, set[str]] = {True: set(), False: set()}
    strangers = 0
    for last, after in scans(*facts):
        for f in after.findings_of(BrokerExposure):
            says = bool(f.payload.get("clear"))
            if f.dedup_key.startswith("t"):
                names[says].add(last)
            else:
                strangers += says
    return names[True], names[False], strangers


def test_no_page_of_a_stranger_is_clear():
    yes, no, strangers = clear("birth_year")
    assert yes == {*RAREST} and {*COMMON.split()} <= no and strangers == 0
    # two relatives are enough for each name
    yes, no, strangers = clear("birth_year", "relatives")
    assert yes == {*COMMON.split(), *RARE.split()} and not no and strangers == 0
