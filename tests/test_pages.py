"""The pages that the user opened in a browser."""

from datetime import date, timedelta

import pytest

from eidolon.app import runner
from eidolon.core import repository, subjects
from eidolon.core.findings import BrokerExposure, BrokerRecord
from eidolon.core.pages import SeenPage, with_pages
from eidolon.core.playbooks import playbook_of
from eidolon.core.request import ScanRequest
from eidolon.core.state import ScanState
from eidolon.mcp import server
from eidolon.pipeline.look import places_to_look

NUWBER = "https://nuwber.com/person/1"
JANE = {"name": "Jane Quackenbush", "city": "Albany", "state": "NY"}
SHOWN = {
    "name": "Jane Quackenbush",
    "age": "41",
    "addresses": ["12 Oak St, Albany, NY 12207"],
    "phones": ["(518) 555-0142"],
}


@pytest.fixture
def scan_id():
    return runner.run_scan(ScanRequest(**JANE)).scan_id


def add(scan_id, url=NUWBER, link_from_user=False, **shown):
    page = SeenPage(url=url, **shown)
    return server.add_page(scan_id, page, link_from_user)["leaks"]


def of_site(leaks, site):
    return [x for x in leaks if site in x["leak"]]


def test_a_page_gives_a_question_then_a_leak_with_a_fix(scan_id):
    [question] = of_site(add(scan_id, **SHOWN), "Nuwber")
    assert question["status"] == "undecided"
    assert question["fix"]["inputs"]["values"] == [NUWBER]
    leaks = server.update_plan(scan_id, mine=[NUWBER])["leaks"]
    [leak] = of_site(leaks, "Nuwber")
    assert leak["leak"] == (
        "Nuwber sells a page about you with your name, age, address and phone"
    )
    assert leak["fix"]["skill"] == "broker-optout"
    assert leak["fix"]["inputs"]["form"] == "https://nuwber.com/removal/link"


def test_the_next_scan_keeps_the_page_until_the_user_says_that_it_is_gone(scan_id):
    add(scan_id, **SHOWN)
    server.update_plan(scan_id, mine=[NUWBER])
    second = runner.run_scan(ScanRequest(**JANE)).scan_id
    [leak] = of_site(server.get_plan(second)["leaks"], "Nuwber")
    assert leak["status"] == "open"
    [leak] = of_site(add(second, gone=True), "Nuwber")
    assert leak["status"] == "closed"
    third = runner.run_scan(ScanRequest(**JANE)).scan_id
    [leak] = of_site(server.get_plan(third)["leaks"], "Nuwber")
    assert leak["status"] == "closed"


def test_an_old_look_is_no_proof_that_a_change_failed(scan_id):
    add(scan_id, **SHOWN)
    leaks = server.update_plan(scan_id, mine=[NUWBER])["leaks"]
    server.update_plan(scan_id, done=[of_site(leaks, "Nuwber")[0]["id"]])
    past = date.today() - timedelta(days=60)
    with subjects.edit(repository.load(scan_id)) as subject:
        [page] = subject.pages
        page.seen_on = past
        for leak in subject.leaks:
            if leak.status == "done":
                leak.check_on = f"{date.today() - timedelta(days=5)}"
    second = runner.run_scan(ScanRequest(**JANE)).scan_id
    [leak] = of_site(server.get_plan(second)["leaks"], "Nuwber")
    assert leak["status"] == "done"
    [leak] = of_site(add(second, **SHOWN), "Nuwber")
    assert (leak["status"], leak["back"]) == ("open", True)


def test_two_sites_with_one_form_are_one_leak(scan_id):
    links = ["https://www.truthfinder.com/p/1", "https://www.intelius.com/p/1"]
    for link in links:
        add(scan_id, url=link, **SHOWN)
    leaks = server.update_plan(scan_id, mine=links)["leaks"]
    [leak] = of_site(leaks, "intelius.com")
    assert leak["fix"]["title"] == (
        "Ask truthfinder.com and intelius.com to remove your page"
    )
    assert len({x["id"] for x in leaks}) == len(leaks)


def test_an_archive_without_an_opt_out_is_no_people_search_site(scan_id):
    link = "https://www.courtlistener.com/docket/1/doe-v-roe/"
    with pytest.raises(ValueError, match="not in the list of people-search sites"):
        add(scan_id, url=link, **SHOWN)


def test_a_link_of_another_site_must_come_from_the_user(scan_id):
    link = "https://club.example/members"
    with pytest.raises(ValueError, match="ask the user for the link"):
        add(scan_id, url=link, **SHOWN)
    with pytest.raises(ValueError, match="ask the user for the link"):
        add(scan_id, url="https://nuwber.com.evil.test/1", **SHOWN)
    leaks = add(scan_id, url=link, link_from_user=True, **SHOWN)
    leaks = server.update_plan(scan_id, mine=[link])["leaks"]
    [leak] = of_site(leaks, "club.example")
    assert leak["fix"]["skill"] == "search-removal"


@pytest.mark.parametrize("url", ["nuwber.com/1", "file:///etc/passwd", "javascript:1"])
def test_a_page_needs_a_full_link(url):
    with pytest.raises(ValueError, match="full link"):
        SeenPage(url=url)


def test_the_plan_has_a_search_link_for_each_site_without_a_result(scan_id):
    links = server.get_plan(scan_id)["look_at"]
    assert links["TruePeopleSearch"].endswith(
        "?name=Jane+Quackenbush&citystatezip=Albany%2C+NY"
    )
    assert links["Nuwber"] == (
        "https://www.google.com/search?q=site%3Anuwber.com+"
        "%22Jane+Quackenbush%22+Albany"
    )
    assert not any("{" in link for link in links.values())
    add(scan_id, **SHOWN)
    assert "Nuwber" not in server.get_plan(scan_id)["look_at"]


def test_a_search_link_has_the_name_without_accents():
    state = runner.scan_person(ScanRequest(name="José Núñez", state="NY"))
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
    links = places_to_look(runner.scan_person(ScanRequest(name="José Núñez", **place)))
    for site, end in ends.items():
        assert links[site].endswith(end), links[site]


def test_a_person_outside_of_the_us_gets_no_us_sites():
    state = runner.scan_person(ScanRequest(name="Jane Quackenbush", state="Bavaria"))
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


def test_a_new_form_of_a_site_does_not_close_its_leak(scan_id, monkeypatch):
    add(scan_id, **SHOWN)
    [before] = of_site(server.update_plan(scan_id, mine=[NUWBER])["leaks"], "Nuwber")
    new = playbook_of("nuwber.com").model_copy(
        update={"optout": "https://nuwber.com/x"}
    )
    monkeypatch.setattr("eidolon.core.pages.playbook_of", lambda host: new)
    [after] = of_site(add(scan_id, **SHOWN), "Nuwber")
    assert after["fix"]["inputs"]["form"] == "https://nuwber.com/x"
    assert (after["id"], after["status"]) == (before["id"], "open")
