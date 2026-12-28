"""How often the matching is right, on invented people with known answers."""

import random

from eidolon.core.findings import Account, BrokerExposure, BrokerRecord, PersonRecord
from eidolon.core.request import ScanRequest
from eidolon.pipeline.intake import intake
from eidolon.pipeline.matching import match_node

COMMON = "Smith Johnson Nguyen Garcia Lee Brown"
RARE = "Doe Mercer Quackenbush Okafor Zzyzx Lindqvist"
FIRST = "Jane Ada Robert Maria Kevin Priya"
CITIES = """Albany, NY; Reno, NV; Austin, TX; Dayton, OH; Fresno, CA; Boise, ID; Tulsa, OK;
Mobile, AL; Tampa, FL; Macon, GA; Peoria, IL; Gary, IN; Topeka, KS; Salem, OR; Erie, PA;
Provo, UT; Tacoma, WA; Fargo, ND; Omaha, NE; Duluth, MN"""
WORDS = "Birch Cedar Maple Harbor Summit Lantern Copper Granite Prairie Falcon Willow"


def invent(rng: random.Random, name: str, city: str = "") -> dict:
    city = city or rng.choice(CITIES.replace("\n", " ").split("; "))
    words = rng.sample(WORDS.split(), 3)
    zip_code = rng.randint(10000, 99999)
    street = f"{rng.randint(1, 999)} {rng.choice(['Oak', 'Fir', 'Elm'])} St"
    return {
        "name": name,
        "city": city,
        "home": f"{street}, {city} {zip_code}",
        "job": rng.choice([f"{words[0]} {words[1]} Labs", "Walmart"]),
        "school": f"{words[2]} College",
        "age": rng.randint(20, 80),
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
    page = BrokerRecord(name=who["name"], age=str(who["age"]), addresses=[who["home"]])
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


def rates(people: int = 120) -> tuple[float, float]:
    """(precision, recall) of the results that the scan calls probable."""
    rng = random.Random(7)
    right = wrong = missed = 0
    for _ in range(people):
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
        request = ScanRequest(
            name=name,
            city=city,
            state=state,
            employers=[target["job"]],
            schools=[target["school"]],
        )
        after = match_node(intake(request).model_copy(update={"findings": findings}))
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
