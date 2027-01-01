"""A result counts only when more than the name matches."""

from datetime import date

import pytest

from eidolon.analysis.facts import broker_pages
from eidolon.core.findings import (
    Account,
    BrokerExposure,
    BrokerRecord,
    PersonRecord,
)
from eidolon.core.optout import seen_pages
from eidolon.core.pages import SeenPage
from eidolon.core.places import places_in
from eidolon.core.request import ScanRequest
from eidolon.core.state import ScanState
from eidolon.pipeline.collect import apply_selector_confidence
from eidolon.pipeline.decisions import decision_node
from eidolon.pipeline.matching import match_node
from eidolon.report.builders import build_report_model
from eidolon.sources.registry import REGISTRY
from tests.invented import intake


@pytest.fixture(autouse=True)
def output(tmp_path, monkeypatch):
    monkeypatch.setenv("RESULTS_OUTPUT_PATH", str(tmp_path))


def account(site="Site", confidence="unverified", **profile) -> Account:
    return Account(
        dedup_key=site,
        title=site,
        platform=site,
        url=f"https://{site.lower()}.com/janedoe",
        selector="janedoe",
        confidence=confidence,
        payload={"profile": {"fullname": "Jane Doe", **profile}},
    )


def match(*accounts, **facts) -> ScanState:
    target = {"name": "Jane Doe", "city": "Queens", "state": "NY", **facts}
    state = intake(ScanRequest(**target))
    return match_node(state.model_copy(update={"findings": list(accounts)}))


def level(state: ScanState) -> str:
    return state.findings[0].confidence.value


def groups(state: ScanState) -> dict[str, list[str]]:
    return {g.title: g.items for g in build_report_model(state).known_groups}


def test_the_same_name_alone_proves_nothing():
    state = match(account("Telegram"))
    assert level(state) == "unverified"
    _, line = groups(state)["Same Name, but Nothing Else Matches"]
    assert line == "Telegram: https://telegram.com/janedoe"


@pytest.mark.parametrize(
    "profile, expected",
    [
        ({"location": "Astoria, NY"}, "possible"),
        ({"location": "nyc"}, "possible"),
        ({"bio": "Nurse in New York"}, "possible"),
        # a place without the name fits millions of people
        ({"fullname": "Pat Roe", "location": "Queens, NY"}, "unverified"),
        ({"location": "Boston"}, "unverified"),
    ],
)
def test_the_name_and_the_place_together_count(profile, expected):
    assert level(match(account(**profile))) == expected


@pytest.mark.parametrize(
    "text, other",
    [
        ("Jane Doe. Boston, MA. Banker", "place Boston, MA"),
        ("Lives in Ohio", "place Ohio"),
        ("Queens, then Boston, MA", ""),
        ("Boston, MA. Before that, Queens", ""),
        ("Jane Doe, MD", ""),
        ("Studied at University of Washington", ""),
        ("Works at Boston Consulting", ""),
    ],
)
def test_the_first_place_on_a_page_decides(text, other):
    state = match(account("Website", page=text))
    assert state.findings[0].payload.get("other_person", "") == other
    assert ("Probably Other People" in groups(state)) == bool(other)


def test_a_city_or_a_country_alone_counts_in_a_location_field_only():
    find = [w for _, w, _ in places_in("Hanoi, Vietnam", alone=True)]
    assert find == ["Hanoi", "Vietnam"]
    assert places_in("Hanoi, Vietnam") == []
    west = places_in("West Virginia")
    assert [code for *_, code in west] == ["wv"]


def test_a_link_on_a_proven_profile_counts():
    own = account("Own", "confirmed", website="https://site.com/janedoe")
    state = match(account(), own)
    assert level(state) == "probable"
    assert "a link on the Own profile" in state.findings[0].payload["matches"]
    # anyone can link to someone else
    fan = account(website="https://own.com/janedoe")
    assert level(match(fan, account("Own", "confirmed"))) == "unverified"


@pytest.mark.parametrize(
    "source, own, other",
    [("maigret", "probable", "unverified"), ("github", "confirmed", "probable")],
)
def test_maigret_alone_is_no_proof(source, own, other):
    """It checks no certificates, so somebody can change what it reads."""
    state = intake(ScanRequest(email="jane@b.com"))
    shows = {"email": "jane@b.com", "phone": "+14155550123"}
    first = account("First", link="https://second.com/x", **shows)
    second = account("Second", phone="+14155550123")
    first.sources, second.sources = [source], ["username_apis"]
    second.url = "https://second.com/x"
    found, _ = apply_selector_confidence(state, [first, second])
    after = match_node(state.model_copy(update={"findings": found})).findings
    assert [x.confidence for x in after] == [own, other]


def test_the_report_says_what_matches():
    state = match(account(location="Queens, NY"))
    (item,) = groups(state)["Accounts That May Be Yours"]
    assert "Matches you: name, same area (Queens)." in item


def test_a_second_run_changes_nothing():
    known = {"employers": ["Acme Rockets"], "past_places": ["Reno"]}
    job = record("Nurse at Acme Rockets", confidence="unverified")
    state = match(
        account(location="Queens"), account("B", location="Boston"), job, **known
    )
    assert match_node(state) == state


def record(job="", person="DOE, JANE", address="1 Oak St, Astoria, NY", **fields):
    return PersonRecord(
        dedup_key="r",
        register_name="Donations",
        person=person,
        address=address,
        jobs=[job] if job else [],
        **fields,
    )


@pytest.mark.parametrize(
    "found, facts, expected",
    [
        (account(bio="Nurse, Fir Hospital"), {"employers": ["Fir Hospital"]}, 1),
        (account(school="Elm College"), {"schools": ["Elm College"]}, 1),
        (account(location="Reno, NV"), {"past_places": ["Reno, NV"]}, 1),
        (account(country="Vietnam"), {"past_places": ["Hanoi, Vietnam"]}, 0),
        (account(birthday="1990-02-01"), {"birth_date": "1990"}, 1),
        (account(fullname="Jane Q. Doe"), {"middle_name": "Quinn"}, 1),
        # one difference does not remove a match, two do
        (record("Nurse at Fir Hospital"), {"employers": ["Acme Rockets"]}, 1),
        (record(person="DOE, JANE X"), {"middle_name": "Q"}, 0),
        (record("Nurse at Acme Rockets"), {"employers": ["ACME ROCKETS LLC"]}, 2),
        (
            record(address="2 Elm St, Reno, NV", confidence="unverified"),
            {"past_places": ["Reno"]},
            1,
        ),
    ],
)
def test_a_fact_from_the_user_counts(found, facts, expected):
    assert (
        level(match(found, **facts)) == ("unverified", "possible", "probable")[expected]
    )


def test_a_different_school_is_shown_but_is_not_proof():
    found = account(location="Queens", bio="Fir University, class of 2020")
    state = match(found, schools=["Elm College"])
    (item,) = groups(state)["Accounts That May Be Yours"]
    assert "Differs: school (Fir University)." in item


def test_a_person_of_another_age_leaves_the_broker_page():
    young, old = (BrokerRecord(name="Jane Doe", age=a) for a in ("20", "71"))
    born = str(date.today().year - 71)
    page = BrokerExposure(dedup_key="b", broker="Broker", records=[young, old])
    (kept,) = match(page, birth_date=born).findings
    assert kept.records == [old] and broker_pages(match(page, birth_date=born))
    other = page.model_copy(update={"records": [young]})
    assert broker_pages(match(other, birth_date=born)) == []


OAK, ELM = "12 Oak St, Albany, NY 12207", "1 Elm St, Reno, NV 89501"
ROW = {"name": "Jane Lindqvist", "age": f"{date.today().year - 1985}"}
JANE = {"name": "Jane Lindqvist", "city": "Albany", "state": "NY"}
SMITH = {"name": "Jane Smith"}
FAMILY = {**SMITH, "relatives": ["Ada B. Smith", "Bo Smith", "Ann Mercer"]}


def page(link="https://nuwber.com/person/1", **shows):
    return SeenPage(url=link, **{**ROW, "addresses": [OAK], **shows}).finding()


@pytest.mark.parametrize(
    "shows, knows, clear",
    [
        ({}, {}, True),
        ({"age": ""}, {}, False),
        ({"age": "born in 1985"}, {}, True),
        ({"age": "20"}, {}, False),
        ({"age": "born in March 1985"}, {"birth_date": "1985-03-09"}, True),
        ({"age": "born in October 1985"}, {"birth_date": "1985-03-09"}, False),
        ({"age": "born in October 1985"}, {"birth_date": "1985"}, True),
        # a site writes January if it knows only the year
        ({"age": "born in January 1985"}, {"birth_date": "1985-03-09"}, True),
        ({"addresses": []}, {}, False),
        # only the first address is the one of today
        ({"addresses": [ELM, OAK]}, {}, False),
        ({"addresses": [ELM]}, {"past_places": ["Reno, NV"]}, True),
        ({"addresses": [ELM]}, {"past_places": ["Nevada"]}, False),
        ({"addresses": ["1 Elm St, Paris, TX"]}, {"past_places": ["Paris, France"]}, 0),
        ({"addresses": ["1 K St, Washington, DC"]}, {"past_places": ["Washington"]}, 0),
        (
            {"addresses": ["1 K St, Washington, DC"]},
            {"past_places": ["Washington, DC"]},
            True,
        ),
        ({"name": "Jane Q Lindqvist"}, {}, False),
        ({"name": "Jane Q Lindqvist"}, {"middle_name": "Quinn"}, True),
        ({"name": "Jane X Lindqvist"}, {"middle_name": "Quinn"}, False),
        ({"name": "Ada Lindqvist"}, {}, False),
        # thousands of people have this name
        (SMITH, SMITH, False),
        (FAMILY, SMITH, False),
        # many of them have a relative with the name "Ada Smith"
        (FAMILY, {**SMITH, "relatives": ["Ada Smith"]}, False),
        (FAMILY, {**SMITH, "relatives": ["Ada Smith", "Bo Smith"]}, True),
        (FAMILY, {**SMITH, "relatives": ["Ada Smith", "Cy Smith"]}, False),
        (FAMILY, {**SMITH, "relatives": ["Ann Mercer"]}, True),
        ({**SMITH, "phones": ["(518) 555-0142"]}, {**SMITH, "phone": "5185550142"}, 1),
    ],
)
def test_a_page_is_clear_when_nobody_else_fits(shows, knows, clear):
    state = match(page(**shows), **{**JANE, "birth_date": 1985, **knows})
    assert bool(state.findings[0].payload.get("clear")) == bool(clear)


@pytest.mark.parametrize(
    "shows, other",
    [
        ({}, False),
        ({"age": ""}, False),
        ({"age": "20"}, True),
        ({"age": "born in October 1985"}, True),
        ({"name": "Jane K Lindqvist"}, True),
        # the site has a wrong age, and the phone number of the user
        ({"age": "20", "phones": ["(518) 555-0142"]}, False),
    ],
)
def test_a_page_that_differs_is_about_another_person(shows, other):
    knows = {"birth_date": "1985-03-09", "middle_name": "Q", "phone": "5185550142"}
    state = match(page(**shows), **JANE, **knows)
    assert bool(state.findings[0].payload.get("other_person")) == other
    assert len(seen_pages(state)) == (not other)


@pytest.mark.parametrize(
    "shows, clear",
    [({}, True), ({"age": ""}, False), ({"age": "70"}, False), ({"name": "J Doe"}, 0)],
)
def test_a_page_of_the_user_makes_the_next_one_clear(shows, clear):
    first = page(**SMITH, phones=["(518) 555-0142"])
    second = page(
        "https://www.spokeo.com/p/1", **{**SMITH, **shows}, phones=["5185550142"]
    )
    target = {**JANE, **SMITH}
    assert not match(first, second, **target).findings[1].payload["clear"]
    first = first.model_copy(update={"confidence": "confirmed"})
    after = match(first, second, **target).findings[1]
    assert after.payload.get("clear", False) == bool(clear)


def test_the_answer_of_the_user_wins_over_an_age_that_differs():
    state = match(page(), **JANE, birth_date=1950)
    assert level(state) == "unverified"
    mine = state.model_copy(update={"mine": [state.findings[0].records[0].url]})
    assert level(match_node(decision_node(mine))) == "confirmed"


def test_the_facts_are_remembered_and_go_to_no_source():
    first = match(employers=["Acme Rockets"], birth_date="1990")
    again = match(middle_name="Ann").known
    assert (again.employers, again.birth_year) == (["Acme Rockets"], 1990)
    assert [c.type for c in first.classifications] == ["name"]
    for spec in REGISTRY:
        sent = spec.input_for(first)
        assert "Acme" not in str(sent) and "1990" not in str(sent)


@pytest.mark.parametrize(
    "bad", [{"birth_date": "90"}, {"employers": ["x\n" * 60]}, {"middle_name": "!"}]
)
def test_a_bad_fact_is_refused(bad):
    with pytest.raises(ValueError):
        ScanRequest(name="Jane Doe", state="NY", **bad)


def test_a_username_alone_is_not_a_name_match():
    state = match(account(fullname=""), account("B", fullname="JaneDoe"))
    assert list(groups(state)) == ["Accounts With This Username"]
    near = match(account(fullname="", location="Queens"))
    assert level(near) == "possible"


SITE = account("Website", "unverified", page="Jane Doe", emails="hi@janedoe.example")


@pytest.mark.parametrize(
    "found, other",
    [
        (account(location="Queens", bio="Mail hi@janedoe.example"), True),
        (account(location="Queens", website="https://website.com/janedoe"), True),
        (account(location="Queens"), False),
        (account(confidence="confirmed", bio="hi@janedoe.example"), False),
    ],
)
def test_a_rejected_result_marks_the_same_person(found, other):
    state = match(found, SITE, not_mine=[SITE.url])
    state = match_node(decision_node(state))
    (account_,) = state.findings
    assert bool(account_.payload.get("other_person")) == other
    assert ("Probably Other People" in groups(state)) == other


@pytest.mark.parametrize(
    "own, expected", [(None, "possible"), ("Fir Bank", "probable")]
)
def test_the_employer_of_a_rejected_person_counts_against(own, expected):
    other = record("Teller at Fir Bank", address="9 Elm St, Dover, DE")
    mine = record("Clerk at Fir Bank").model_copy(update={"dedup_key": "m"})
    facts = {"employers": [own]} if own else {}
    state = match(other, mine, not_mine=[other.address], **facts)
    state = match_node(decision_node(state))
    assert level(state) == expected
    assert bool(state.findings[0].payload["conflicts"]) == (own is None)
