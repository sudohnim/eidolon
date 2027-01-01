"""The pages that the user opened in a browser."""

from datetime import date, timedelta
from urllib.parse import urlsplit

import pytest

from eidolon.app import optouts, runner
from eidolon.app.optouts import SiteResult
from eidolon.core import people, repository
from eidolon.core.findings import BrokerExposure, BrokerRecord
from eidolon.core.pages import SeenPage, with_pages
from eidolon.core.request import ScanRequest
from eidolon.core.state import ScanState
from eidolon.mcp import questions, server
from eidolon.pipeline.look import places_to_look
from tests.invented import decide, scan_person, shown

NUWBER = "https://nuwber.com/person/1"
JANE = {"name": "Jane Quackenbush", "city": "Albany", "state": "NY"}
SHOWN = {
    "name": "Jane Quackenbush",
    "age": "41",
    "addresses": ["12 Oak St, Albany, NY 12207"],
    "phones": ["(518) 555-0142"],
}


@pytest.fixture
def person():
    return scan_person(ScanRequest(**JANE)).person


CLUB = "https://club.example/members"


def add(person, url=NUWBER, **more):
    """The agent records a page, and the user said yes to a link of them."""
    page = SeenPage(url=url, **more)
    said = {"status": "gone", "page": url} if page.gone else {"pages": [page]}
    site = page.site.site if page.site else urlsplit(url).hostname
    result = SiteResult(**{"site": site, "status": "found"} | said)
    return server.record([result], person)


def of_site(person, site):
    return [x for x in runner.state_of(person).leaks if site in x.leak]


def test_the_next_scan_keeps_the_page_until_the_user_says_that_it_is_gone(person):
    add(person, **SHOWN)
    assert shown(person) == {"yours?": 1}
    decide(person, mine=[NUWBER])
    assert shown() == {"ready": 1}
    runner.scan_person(person)
    assert shown() == {"ready": 1}
    add(person, gone=True)
    assert shown() == {"ready": 1}
    optouts.answer(repository.load(person), {("gone", NUWBER): True})
    assert shown() == {"gone": 1}
    runner.scan_person(person)
    assert shown() == {"gone": 1}


def test_two_people_on_one_list_are_two_pages(person):
    """A list without a link for each person gets the age at the end of its link."""
    link = "https://www.intelius.com/results/?firstName=Jane&lastName=Quackenbush"
    pages = [SeenPage(url=f"{link}#{x}", **SHOWN | {"age": x}) for x in ("41", "70")]
    said = SiteResult(site="peopleconnect.us", status="found", pages=pages)
    server.record([said], person)
    assert shown(person) == {"yours?": 2}


def test_an_old_look_is_no_proof_that_a_change_failed(person):
    add(person, CLUB, **SHOWN)
    decide(person, mine=[CLUB])
    [leak] = of_site(person, "club.example")
    server.record(person=person, leaks={leak.id: "done"})
    past = date.today() - timedelta(days=60)
    with people.edit(person) as one:
        [page] = one.pages
        page.seen_on = past
        for leak in one.leaks:
            if leak.status == "done":
                leak.check_on = f"{date.today() - timedelta(days=5)}"
    runner.scan_person(person)
    assert [x.status for x in of_site(person, "club.example")] == ["done"]
    add(person, CLUB, **SHOWN)
    [leak] = of_site(person, "club.example")
    assert (leak.status, leak.back) == ("open", True)


ARCHIVE = "https://www.courtlistener.com/docket/1/doe-v-roe/"


@pytest.mark.parametrize("link", [CLUB, ARCHIVE, "https://nuwber.com.evil.test/1"])
def test_a_link_of_another_site_must_come_from_the_user(person, link):
    """Without a playbook, the server asks. Another name of the site is no way out."""
    page = {"url": link, "name": "Jane Quackenbush"}
    said = {"site": urlsplit(link).hostname, "status": "found", "pages": [page]}
    asked = questions.question("record", {"sites": [said], "person": person})
    assert asked.text == f"Did you give this link? {link}"
    false = said | {"site": "nuwber.com"}
    assert questions.question("record", {"sites": [false], "person": person}) is None
    with pytest.raises(ValueError, match="nuwber.com"):
        server.record([SiteResult(**false)], person)
    # a page with a playbook needs its own site
    wrong = said | {"pages": [page | {"url": NUWBER}]}
    with pytest.raises(ValueError, match="there is no playbook for"):
        server.record([SiteResult(**wrong)], person)
    assert people.load(person).pages == []


def test_a_page_of_another_site_is_a_leak(person):
    add(person, CLUB, **SHOWN)
    decide(person, mine=[CLUB])
    [leak] = of_site(person, "club.example")
    assert leak.fix.skill == "search-removal"


@pytest.mark.parametrize("url", ["nuwber.com/1", "file:///etc/passwd", "javascript:1"])
def test_a_page_needs_a_full_link(url):
    with pytest.raises(ValueError, match="full link"):
        SeenPage(url=url)


def test_each_site_without_a_result_has_a_search_link(person):
    links = places_to_look(runner.state_of(person))
    assert links["TruePeopleSearch"].endswith(
        "?name=Jane+Quackenbush&citystatezip=Albany%2C+NY"
    )
    assert links["Nuwber"] == (
        "https://www.google.com/search?q=site%3Anuwber.com+"
        "%22Jane+Quackenbush%22+Albany"
    )
    assert not any("{" in link for link in links.values())
    add(person, **SHOWN)
    assert "Nuwber" not in places_to_look(runner.state_of(person))


def test_a_search_link_has_the_name_without_accents():
    state = scan_person(ScanRequest(name="José Núñez", state="NY"))
    links = places_to_look(state)
    assert links["FastPeopleSearch"].endswith("/jose-nunez")
    assert links["TruePeopleSearch"].startswith("https://www.truepeoplesearch.com/")
    assert "?name=Jose+Nunez&" in links["TruePeopleSearch"]


@pytest.mark.parametrize(
    "place, ends",
    [
        (
            {"city": "St. Louis", "state": "MO"},
            {
                "PeopleFinders": "/people/jose-nunez/mo/st-louis",
                "PeopleSearchNow": "/person/jose-nunez_st-louis_mo",
                "ThatsThem": "/name/Jose-Nunez/st-louis-mo",
                "AnyWho": "/people/jose+nunez/missouri/st+louis",
                "NICTUSA": "/directory/n/jose-nunez/mo/st-louis/",
                "People-Search.org": "/name/jose-nunez/missouri/st-louis/",
                "PeopleConnect": "&lastName=Nunez&state=mo&city=st-louis",
                "FamilyTreeNow": "?first=Jose&last=Nunez&citystatezip=St+Louis%2C+MO",
            },
        ),
        (
            {"state": "New York"},
            {
                "PeopleFinders": "/people/jose-nunez/ny",
                "PeopleSearchNow": "/person/jose-nunez",
                "ThatsThem": "/name/Jose-Nunez",
                "AnyWho": "/people/jose+nunez/new+york",
                "People-Search.org": "/name/jose-nunez/new-york",
                "PeopleConnect": "&lastName=Nunez&state=ny&city=",
            },
        ),
        (
            {"city": "Reno"},
            {
                "PeopleFinders": "/people/jose-nunez",
                "PeopleSearchNow": "/person/jose-nunez",
                "ThatsThem": "/name/Jose-Nunez",
                "AnyWho": "/people/jose+nunez",
                "People-Search.org": "/name/jose-nunez",
            },
        ),
    ],
)
def test_a_search_link_stops_before_a_place_that_is_missing(place, ends):
    links = places_to_look(scan_person(ScanRequest(name="José Núñez", **place)))
    for site, end in ends.items():
        assert links[site].endswith(end), links[site]


@pytest.mark.parametrize(
    "place, end",
    [
        ({"city": "Columbus", "state": "OH"}, "/jane-doe/columbus"),
        (
            {"city": "Albany", "state": "NY", "past_places": ["Columbus, OH"]},
            "/jane-doe",
        ),
        ({"city": "Columbus"}, "/jane-doe"),
        ({"city": "Albany", "state": "NY"}, None),
    ],
)
def test_a_site_of_one_state_is_for_people_who_lived_there(place, end):
    links = places_to_look(scan_person(ScanRequest(name="Jane Doe", **place)))
    start = "https://www.ohioresidentdatabase.com/name"
    assert links.get("Ohio Resident Database") == (end and start + end)


def test_a_person_outside_of_the_us_gets_no_us_sites():
    state = scan_person(ScanRequest(name="Jane Quackenbush", state="Bavaria"))
    links = places_to_look(state)
    assert all("google.com/search" in x for x in links.values()) and links
    assert not any("site%3A" in x and "linkedin" not in x for x in links.values())


def test_a_page_that_is_gone_leaves_the_other_pages_of_the_broker():
    urls = [NUWBER, "https://nuwber.com/person/2"]
    records = [BrokerRecord(name="Jane", url=url) for url in urls]
    found = BrokerExposure(dedup_key="broker:nuwber.com", records=records)
    gone = [SeenPage(url=NUWBER, gone=True)]
    state, changed = with_pages(ScanState(findings=[found]), gone)
    assert [r.url for r in state.findings[0].records] == urls[1:]
    assert found.dedup_key in changed
