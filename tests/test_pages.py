"""The pages that the user opened in a browser."""

from datetime import date, timedelta

import pytest

from eidolon.app import optouts, runner
from eidolon.core import people, repository
from eidolon.core.findings import BrokerExposure, BrokerRecord
from eidolon.core.pages import SeenPage, with_pages
from eidolon.core.request import ScanRequest
from eidolon.core.state import ScanState
from eidolon.mcp import server
from eidolon.pipeline.look import places_to_look
from tests.invented import run_scan, scan_person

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
    return run_scan(ScanRequest(**JANE)).person


def add(person, url=NUWBER, link_from_user=False, **shown):
    page = SeenPage(url=url, **shown)
    return server.add_page(page, link_from_user, person)


def of_site(leaks, site):
    return [x for x in leaks if site in x["leak"]]


def test_the_next_scan_keeps_the_page_until_the_user_says_that_it_is_gone(person):
    assert add(person, **SHOWN)["pages"] == {"yours?": 1}
    assert server.update_plan(person, mine=[NUWBER])["pages"] == {"ready": 1}
    runner.scan_person(person)
    assert server.get_plan()["pages"] == {"ready": 1}
    assert add(person, gone=True)["pages"] == {"ready": 1}
    optouts.answer(repository.load(person), {("gone", NUWBER): True})
    assert server.get_plan()["pages"] == {"gone": 1}
    runner.scan_person(person)
    assert server.get_plan()["pages"] == {"gone": 1}


def test_an_old_look_is_no_proof_that_a_change_failed(person):
    link = "https://club.example/members"
    add(person, url=link, link_from_user=True, **SHOWN)
    leaks = server.update_plan(person, mine=[link])["leaks"]
    server.update_plan(person, done=[of_site(leaks, "club.example")[0]["id"]])
    past = date.today() - timedelta(days=60)
    with people.edit(person) as one:
        [page] = one.pages
        page.seen_on = past
        for leak in one.leaks:
            if leak.status == "done":
                leak.check_on = f"{date.today() - timedelta(days=5)}"
    runner.scan_person(person)
    [leak] = of_site(server.get_plan()["leaks"], "club.example")
    assert leak["status"] == "done"
    leaks = add(person, url=link, link_from_user=True, **SHOWN)["leaks"]
    [leak] = of_site(leaks, "club.example")
    assert (leak["status"], leak["back"]) == ("open", True)


def test_an_archive_without_an_opt_out_is_no_people_search_site(person):
    link = "https://www.courtlistener.com/docket/1/doe-v-roe/"
    with pytest.raises(ValueError, match="not in the list of people-search sites"):
        add(person, url=link, **SHOWN)


def test_a_link_of_another_site_must_come_from_the_user(person):
    link = "https://club.example/members"
    with pytest.raises(ValueError, match="ask the user for the link"):
        add(person, url=link, **SHOWN)
    with pytest.raises(ValueError, match="ask the user for the link"):
        add(person, url="https://nuwber.com.evil.test/1", **SHOWN)
    add(person, url=link, link_from_user=True, **SHOWN)
    leaks = server.update_plan(person, mine=[link])["leaks"]
    [leak] = of_site(leaks, "club.example")
    assert leak["fix"]["skill"] == "search-removal"


@pytest.mark.parametrize("url", ["nuwber.com/1", "file:///etc/passwd", "javascript:1"])
def test_a_page_needs_a_full_link(url):
    with pytest.raises(ValueError, match="full link"):
        SeenPage(url=url)


def test_the_plan_has_a_search_link_for_each_site_without_a_result(person):
    links = server.get_plan(person)["look_at"]
    assert links["TruePeopleSearch"].endswith(
        "?name=Jane+Quackenbush&citystatezip=Albany%2C+NY"
    )
    assert links["Nuwber"] == (
        "https://www.google.com/search?q=site%3Anuwber.com+"
        "%22Jane+Quackenbush%22+Albany"
    )
    assert not any("{" in link for link in links.values())
    add(person, **SHOWN)
    assert "Nuwber" not in server.get_plan(person)["look_at"]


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
            },
        ),
        (
            {"city": "Reno"},
            {
                "PeopleFinders": "/people/jose-nunez",
                "PeopleSearchNow": "/person/jose-nunez",
                "ThatsThem": "/name/Jose-Nunez",
                "AnyWho": "/people/jose+nunez",
            },
        ),
    ],
)
def test_a_search_link_stops_before_a_place_that_is_missing(place, ends):
    links = places_to_look(scan_person(ScanRequest(name="José Núñez", **place)))
    for site, end in ends.items():
        assert links[site].endswith(end), links[site]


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
