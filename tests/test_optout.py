"""The opt-out loop: what happened with each page on a people-search site."""

import re
from datetime import date, datetime, timedelta, timezone

import pytest

from eidolon import config, fix
from eidolon.app import optouts, runner
from eidolon.app.optouts import SiteResult
from eidolon.core import people, repository
from eidolon.core.optout import FOLLOWS, SEARCHED, OptOut
from eidolon.core.pages import SeenPage
from eidolon.core.playbooks import playbook_of, rank, version
from eidolon.core.request import ScanRequest
from eidolon.core.streets import label
from eidolon.mcp import server
from eidolon.pipeline.leaks.brokers import deletion_request
from eidolon.pipeline.look import site_links
from eidolon.sources.base import SourceLocked, Tool
from tests import invented
from tests.invented import decide, scan_person, shown

JANE = {"name": "Jane Quackenbush", "city": "Albany", "state": "NY"}
HOME = "12 Oak St, Albany"
NUWBER = "https://nuwber.com/person/1"
SPOKEO = "https://www.spokeo.com/p/1"
STATES = list(FOLLOWS)


@pytest.mark.parametrize("before", STATES)
@pytest.mark.parametrize("after", STATES)
def test_only_the_table_lets_a_status_change(before, after):
    page = OptOut(site="nuwber.com", page=NUWBER, status=before)
    if after in FOLLOWS[before]:
        assert page.to(after).status == after
    else:
        with pytest.raises(ValueError, match="cannot become"):
            page.to(after)


def test_a_search_gives_only_what_it_can_find():
    search = OptOut(site="nuwber.com")
    for status in SEARCHED:
        assert search.to(status).to("not found").status == "not found"
    with pytest.raises(ValueError, match="cannot become 'sent'"):
        search.to("sent")


def test_a_request_is_not_sent_without_the_approval():
    assert [x for x in STATES if "sent" in FOLLOWS[x]] == ["approved"]
    # each status has a way out, and each way ends at a proof
    for start in STATES:
        seen, todo = set(), [start]
        while todo:
            if (one := todo.pop()) not in seen:
                seen.add(one)
                todo += FOLLOWS[one]
        assert "gone" in seen


def test_the_next_search_has_a_day():
    def days(status, before):
        page = "" if status == "not found" else NUWBER
        now = OptOut(site="nuwber.com", page=page, status=before).to(status, days=7)
        return now.check_on and (now.check_on - date.today()).days

    assert days("sent", "approved") == days("confirmed", "sent") == 7
    assert days("not found", "not searched") == days("gone", "sent") == 120
    assert days("approved", "found") is None


def test_the_status_stays_after_a_restart_and_goes_with_the_person():
    person = scan_person(ScanRequest(**JANE)).person
    page = OptOut(
        site="nuwber.com", page=NUWBER, status="sent", playbook=version("nuwber.com")
    )
    with people.edit(person) as one:
        one.add(people.Person(optouts=[page]))
    # a later scan of the same person keeps it
    assert scan_person(ScanRequest(**JANE)).person == person
    assert people.load(person).optouts == [page]
    with people.edit(person) as one:
        one.add(people.Person(optouts=[page.to("confirmed", days=1)]))
    [kept] = people.load(person).optouts
    assert kept.status == "confirmed"
    assert kept.check_on == date.today() + timedelta(days=1)
    people.delete(person)
    assert people.everyone() == []


@pytest.fixture
def person():
    """A scan in which no source found a people-search site."""
    person = invented.scan_without_leaks(ScanRequest(**JANE))
    return invented.tell(invented.JANE, person).id


def remember(person, *pages):
    with people.edit(person) as one:
        one.add(people.Person(optouts=list(pages)))


def all_searched(person, *but):
    """Each site had a search that found nothing, ``but`` these."""
    every = [x for x in site_links(repository.load(person)) if x not in but]
    remember(person, *(OptOut(site=site).to("not found") for site in every))


def seen(url=NUWBER, address="12 Oak St, Albany", days=0):
    when = date.today() - timedelta(days=days)
    return SeenPage(url=url, name="Jane Quackenbush", addresses=[address], seen_on=when)


def tell(person, site, status, page="", reason="", pages=()):
    """The agent records one result, and gets the next step."""
    result = SiteResult(
        site=site, status=status, page=page, reason=reason, pages=list(pages)
    )
    return server.record([result], person)


def add(person, url, mine=True, **shown):
    tell(person, url.split("/")[2], "found", pages=[seen(url, **shown)])
    if mine:
        decide(person, mine=[url])


def say(person, *yes, no=(), later=()):
    """The user answers for their pages, and the run gives the next step."""
    said = dict.fromkeys(yes, True) | dict.fromkeys(no, False) | dict.fromkeys(later)
    steps = asked(person)
    answers = {(steps[page], page): value for page, value in said.items()}
    optouts.answer(repository.load(person), answers)
    return server.next_step(person)


def asked(person):
    """page -> what the one question asks about it"""
    rows = optouts.to_answer(repository.load(person))
    return {x["page"]: x["step"] for x in rows}


def sites(run):
    return [x["site"] for x in run["sites"]]


def test_a_run_starts_with_a_few_searches_and_continues_after_them(person):
    first = server.next_step(person)
    assert first["step"] == "search" and len(first["sites"]) == 5
    assert all(len(x["search"]) == 1 for x in first["sites"])
    assert server.next_step(person) == first
    remember(person, *(OptOut(site=s).to("not found") for s in sites(first)[:3]))
    second = server.next_step(person)
    assert sites(second)[:2] == sites(first)[3:]
    assert second["left"]["search"] == first["left"]["search"] - 3
    all_searched(person)
    last = server.next_step(person)
    assert last["step"] == "wait" and "sites" not in last
    assert last["next_search"] == f"{date.today() + timedelta(days=120)}"


def test_the_worst_sites_that_one_request_closes_come_first(person):
    links = list(site_links(repository.load(person)))
    assert links == sorted(links, key=lambda x: rank(playbook_of(x)))
    assert "familytreenow.com" in links[:10] and "radaris.com" not in links[:10]
    # nobody can leave a site that does not work
    assert playbook_of("xlek.com").broken and "xlek.com" not in links
    spokeo = playbook_of("spokeo.com")
    phone = spokeo.model_copy(update={"harm": "phone"})
    user = spokeo.model_copy(update={"person_check": "always"})
    assert rank(spokeo) < rank(user) < rank(phone)


def test_each_page_gets_the_step_of_its_status(person):
    all_searched(person)
    add(person, NUWBER, mine=False)
    assert server.next_step(person)["step"] == "approve"
    assert asked(person) == {NUWBER: "ask"}
    decide(person, mine=[NUWBER])
    page = OptOut(site="nuwber.com", page=NUWBER, status="found")
    run = server.next_step(person)
    # the server shows the pages to the user itself
    assert run["step"] == "approve" and "sites" not in run
    assert asked(person) == {NUWBER: "approve"}
    # nobody visited this site yet, so the user must be there for its form
    for status, step, need in (
        ("approved", "list", ["send"]),
        ("sent", "confirm", []),
        ("confirmed", "wait", []),
        ("refused", "list", ["write"]),
    ):
        page = page.to(status, days=7)
        remember(person, page)
        run = server.next_step(person)
        assert run["step"] == step
        assert [x["step"] for x in run.get("sites", []) if "user" in x] == need


def test_a_ready_page_waits_for_nothing_that_the_user_does(person):
    """The first run with a real person: 20 ready pages, and 38 sites refused."""
    pages = [f"https://www.spokeo.com/p/{n}" for n in range(20)]
    for page in pages:
        add(person, page)
    add(person, NUWBER, mine=False, address="1 Elm St, Troy")
    rest = set(site_links(repository.load(person))) - {"spokeo.com", "nuwber.com"}
    for site in rest:
        run = tell(person, site, "needs user", reason="Blocked")
    assert (run["step"], run["left"]) == ("approve", {"approve": 21, "list": len(rest)})
    assert asked(person) == dict.fromkeys(pages, "approve") | {NUWBER: "ask"}
    run = say(person, *pages, no=[NUWBER])
    assert (run["step"], len(run["sites"])) == ("send", 5)
    remember(person, *(approved(p, "spokeo.com").to("sent") for p in pages))
    assert server.next_step(person)["step"] == "confirm"
    done = OptOut(site="spokeo.com", status="sent").model_copy
    remember(person, *(done(update={"page": p}).to("confirmed") for p in pages))
    run = server.next_step(person)
    assert (run["step"], run["left"]) == ("list", {"list": len(rest)})
    first = run["sites"][0]
    assert (first["step"], first["reason"]) == ("search", "Blocked")
    assert first["user"] and first["search"][0].startswith("https://")
    # the user can do it later on, and a result ends it
    tell(person, first["site"], "not found")
    assert server.next_step(person)["left"] == {"list": len(rest) - 1}


def test_a_request_that_needs_the_user_goes_to_their_list(person):
    all_searched(person)
    add(person, SPOKEO)
    with pytest.raises(ValueError, match="is 'found', so it has no step"):
        tell(person, "spokeo.com", "needs user", SPOKEO)
    remember(person, approved(SPOKEO, "spokeo.com"))
    assert server.next_step(person)["step"] == "send"
    for need, after in (("send", "sent"), ("confirm", "confirmed")):
        run = tell(person, "spokeo.com", "needs user", SPOKEO)
        assert (run["step"], run["sites"][0]["step"]) == ("list", need)
        assert shown(person) in ({"ready": 1}, {"sent": 1})
        run = tell(person, "spokeo.com", after, SPOKEO)
        assert run["step"] == {"sent": "confirm", "confirmed": "wait"}[after]


def test_one_table_says_what_waits_for_the_user_and_until_when(person):
    all_searched(person)
    sites = {*site_links(repository.load(person))}
    assert server.status(person).splitlines() == [
        f"Last scan: {date.today()}.",
        "It found no leak.",
        "",
        "No site waits for you.",
        "",
        "Left to do: nothing.",
        "Pages: none.",
        f"No page: {len(sites)} sites.",
        f"Next search: {date.today() + timedelta(days=120)}.",
    ]
    links = {x: f"https://{x}/p/1" for x in ("spokeo.com", "radaris.com", "unmask.com")}
    for site, link in links.items():
        remember(
            person, approved(link, site).to("sent" if site[0] in "sr" else "refused")
        )
        if site != "unmask.com":
            tell(person, site, "needs user", link)
    for site in ("whitepages.com", "thatsthem.com"):
        remember(person, OptOut(site=site))
        tell(person, site, "needs user", reason="Access denied")
    add(person, NUWBER, mine=False, address="1 Elm St, Troy")
    until = datetime.now() + timedelta(days=3)
    page = server.status(person).partition("found no leak.\n\n")[2]
    head, _, *rows, _, left, pages, empty, day = page.splitlines()
    assert head == "| Sites | State | You do | Until |"
    assert rows == [
        "| Radaris | sent | Open the link, or give the code, that the site sent | "
        "soon: nobody knows the limit |",
        "| Spokeo | sent | Open the link, or give the code, that the site sent | "
        f"{until:%Y-%m-%d %H:%M} |",
        "| Nuwber | yours? | Say if this is the right person | any time |",
        "| UnMask | refused | Send the request by email, because the site refused | "
        "any time |",
        "| Whitepages, ThatsThem | to search | Open the search of the site, and look "
        "for the person | any time |",
    ]
    assert (left, pages) == (
        "Left to do: nothing.",
        "Pages: 1 yours?, 2 sent, 1 refused.",
    )
    none = len(sites - {"whitepages.com", "thatsthem.com", "nuwber.com", *links})
    assert empty == f"No page: {none} sites."
    assert day == f"Next search: {date.today() + timedelta(days=120)}."


def test_a_run_without_the_user_gets_the_searches_first(person, monkeypatch):
    remember(person, approved(SPOKEO, "spokeo.com").to("sent"))
    assert server.next_step(person)["step"] == "confirm"
    monkeypatch.setenv("EIDOLON_UNATTENDED", "true")
    assert server.next_step(person)["step"] == "search"


def test_a_page_of_another_person_leaves_the_run(person):
    all_searched(person)
    add(person, NUWBER)
    remember(person, OptOut(site="nuwber.com", page=NUWBER, status="approved"))
    decide(person, not_mine=[NUWBER])
    assert server.next_step(person)["step"] == "wait"


def test_the_sites_that_need_the_user_come_last_and_in_small_groups(
    person, monkeypatch
):
    all_searched(person)
    links = [
        *(f"https://www.spokeo.com/p/{n}" for n in range(6)),
        "https://nuwber.com/person/1",
    ]
    for link in links:
        site = playbook_of(link.split("/")[2]).site
        remember(person, OptOut(site=site, page=link, status="approved"))
    changed = {
        "nuwber.com": playbook_of("spydialer.com"),
        "spokeo.com": playbook_of("spokeo.com").model_copy(update={"link_minutes": 10}),
    }
    monkeypatch.setattr(
        optouts, "playbook_of", lambda x: changed.get(x) or playbook_of(x)
    )
    run = server.next_step(person)
    assert (run["step"], sites(run)) == ("send", ["nuwber.com"])
    remember(person, OptOut(site="nuwber.com", page=links[-1], status="sent"))
    run = server.next_step(person)
    assert (run["step"], sites(run)) == ("list", ["spokeo.com"] * 3)


def test_a_link_that_works_long_waits_until_all_requests_are_sent(person):
    all_searched(person)
    long, short = SPOKEO, "https://radaris.com/~Jane-Doe/1"
    other = OptOut(site="unmask.com", page="https://unmask.com/1", status="approved")
    remember(
        person,
        other,
        OptOut(site="radaris.com", page=short, status="approved"),
        OptOut(site="spokeo.com", page=long, status="approved"),
    )
    run = server.next_step(person)
    assert (run["step"], sites(run)) == ("send", ["spokeo.com", "unmask.com"])
    assert run["sites"][0]["can_wait"]

    def sent(site, page, hours):
        when = datetime.now(timezone.utc) - timedelta(hours=hours)
        remember(person, OptOut(site=site, page=page, status="sent", changed_at=when))
        run = server.next_step(person)
        return run["step"], sites(run)

    assert sent("spokeo.com", long, 0) == ("send", ["unmask.com"])
    remember(person, other.to("refused"))
    assert server.next_step(person)["step"] == "confirm"
    # nobody knows how long this link works, so it comes first
    assert sent("radaris.com", short, 0) == ("confirm", ["radaris.com", "spokeo.com"])
    # after two days this link works for one more day, and the other one is old
    assert sent("radaris.com", short, 50) == ("confirm", ["spokeo.com"])
    assert sent("spokeo.com", long, 50) == ("confirm", ["spokeo.com"])
    assert sent("spokeo.com", long, 80) == ("list", ["unmask.com"])


def test_a_link_that_stops_soon_comes_before_the_next_request(person):
    all_searched(person)
    when = datetime.now(timezone.utc) - timedelta(hours=62)
    remember(
        person,
        OptOut(site="spokeo.com", page=SPOKEO, status="sent", changed_at=when),
        OptOut(site="nuwber.com", page=NUWBER, status="approved"),
    )
    assert server.next_step(person)["step"] == "confirm"


def test_a_request_gets_a_new_search_after_its_waiting_time(person):
    all_searched(person)
    add(person, NUWBER)
    page = OptOut(site="nuwber.com", page=NUWBER, status="sent").to("confirmed")
    remember(person, page.model_copy(update={"check_on": date.today()}))
    # the user looked today and the page is still there
    assert server.next_step(person)["step"] == "approve"
    assert status_of(person) == "back"
    tomorrow = date.today() + timedelta(days=1)
    remember(person, page.model_copy(update={"check_on": tomorrow}))
    assert server.next_step(person)["step"] == "wait"
    # nobody looked since the request
    page = page.model_copy(update={"page": NUWBER + "2", "check_on": date.today()})
    remember(person, page)
    run = server.next_step(person)
    assert (run["step"], sites(run)) == ("search", ["nuwber.com"])
    # a search can leave a page out, so the link of each one proves that it is gone
    assert run["sites"][0]["search"][1:] == [NUWBER, NUWBER + "2"]


def test_a_search_that_needs_typed_text_waits_on_the_list(person):
    all_searched(person, "spokeo.com", "gladiknow.com")
    run = server.next_step(person)
    assert (run["step"], sites(run)) == ("search", ["spokeo.com"])
    run = tell(person, "spokeo.com", "not found")
    assert (run["step"], sites(run)) == ("list", ["gladiknow.com"])
    assert run["sites"][0]["search"] == [playbook_of("gladiknow.com").search]
    assert tell(person, "gladiknow.com", "not found")["step"] == "wait"


def test_a_page_that_comes_back_starts_again(person):
    all_searched(person)
    add(person, NUWBER)
    old = OptOut(site="nuwber.com", page=NUWBER, status="sent").to("gone")
    early = old.changed_at - timedelta(days=30)
    remember(person, old.model_copy(update={"changed_at": early}))
    assert server.next_step(person)["step"] == "approve"
    assert status_of(person) == "back"


def test_a_page_that_is_gone_asks_for_one_more_search(person):
    all_searched(person)
    remember(person, OptOut(site="nuwber.com", page=NUWBER, status="sent").to("gone"))
    run = server.next_step(person)
    assert (run["step"], sites(run)) == ("search", ["nuwber.com"])
    all_searched(person)
    assert server.next_step(person)["step"] == "wait"


def test_a_site_that_did_not_work_comes_again_the_next_day(person):
    all_searched(person)
    broken = OptOut(site="nuwber.com").to("broken")
    remember(person, broken)
    assert server.next_step(person)["step"] == "wait"
    early = broken.changed_at - timedelta(days=1)
    remember(person, broken.model_copy(update={"changed_at": early}))
    assert sites(server.next_step(person)) == ["nuwber.com"]


def approved(page=NUWBER, site="nuwber.com"):
    return OptOut(site=site, page=page, status="approved", playbook=version(site))


def status_of(person, page=NUWBER):
    pages = people.requests_of(repository.load(person))
    return next(p.status for p in pages if p.page == page)


def test_a_request_goes_from_the_search_to_the_proof(person):
    all_searched(person)
    add(person, NUWBER)
    remember(person, approved())
    assert tell(person, "nuwber.com", "sent", NUWBER)["step"] == "confirm"
    assert tell(person, "nuwber.com", "confirmed", NUWBER)["step"] == "wait"
    run = tell(person, "www.nuwber.com", "not found")
    # only the user says that a page is gone
    assert (status_of(person), run["step"]) == ("confirmed", "approve")
    assert asked(person) == {NUWBER: "gone"}
    assert say(person, NUWBER)["step"] == "wait"
    assert status_of(person) == "gone"


def test_a_page_has_its_state_only_in_the_requests(person):
    for link in (NUWBER, NUWBER + "2", SPOKEO):
        add(person, link)
    add(person, "https://radaris.com/p/1", mine=False, address="1 Elm St, Troy")
    remember(person, approved().to("sent"))
    tell(person, "nuwber.com", "gone", NUWBER + "2")
    say(person, NUWBER + "2")
    assert shown(person) == {"yours?": 1, "ready": 1, "sent": 1, "gone": 1}
    said = f"{repository.load(person).leaks} {people.everyone()[0].leaks}"
    assert not re.search("nuwber|spokeo|radaris", said, re.I)
    text = server.get_report(person)
    for line in ("Yours?: 1 (Radaris)", "Ready: 1 (Spokeo)", "Sent: 1 (Nuwber)"):
        assert f"- {line}\n" in text
    # the next scan keeps each state, and calls nothing closed
    second = runner.scan_person(person)
    assert shown(person) == {"yours?": 1, "ready": 1, "sent": 1, "gone": 1}
    assert "closed" not in [x.status for x in second.leaks]


def test_a_wrong_order_is_an_error(person):
    add(person, NUWBER)
    for site, status, page, error in (
        ("nuwber.com", "sent", NUWBER, "cannot become 'sent'"),
        ("nuwber.com", "confirmed", NUWBER, "cannot become 'confirmed'"),
        ("nuwber.com", "sent", "", "cannot become 'sent'"),
        ("nuwber.com", "gone", NUWBER + "9", "record the search that found it"),
        ("radaris.com", "found", "", "give the pages of the search"),
        ("evil.test", "found", "", "no playbook"),
        ("nuwber.com", "approved", NUWBER, "Input should be"),
    ):
        with pytest.raises(ValueError, match=error):
            tell(person, site, status, page)
    for status, page in (("not found", NUWBER), ("found", SPOKEO)):
        with pytest.raises(ValueError, match="only then|no page of|not a page of"):
            tell(person, "nuwber.com", status, pages=[seen(page)])
    with pytest.raises(ValueError, match="that is gone with its link in page"):
        tell(person, "nuwber.com", "found", pages=[SeenPage(url=NUWBER, gone=True)])
    [search] = people.everyone()[0].optouts
    assert (search.status, status_of(person)) == ("found", "found")


def test_one_wrong_result_does_not_stop_the_others(person):
    all_searched(person)
    add(person, NUWBER)
    results = [
        SiteResult(site="nuwber.com", status="sent", page=NUWBER),
        SiteResult(site="radaris.com", status="found"),
        SiteResult(site="spokeo.com", status="found", pages=[seen(SPOKEO)]),
    ]
    run = server.record(results, person)
    assert run["changed"] == [f"{SPOKEO}: undecided"]
    sent, found = run["errors"]
    assert sent.startswith(f"{NUWBER}: ") and "cannot become 'sent'" in sent
    assert (
        found == "radaris.com: give the pages of the search with 'found', and only then"
    )


def test_a_search_says_what_happened_with_each_page_of_its_site(person):
    """The request for one record is done, another one is new, and a third one waits."""
    all_searched(person)
    sent, new, ready = (f"{NUWBER}{n}" for n in (1, 2, 3))
    for page in (sent, ready):
        add(person, page, days=9)
    remember(person, approved(sent).to("sent").to("confirmed"))
    run = tell(person, "nuwber.com", "found", pages=[seen(new)])
    assert run["changed"] == [f"{new}: undecided"]
    assert asked(person) == {new: "ask", sent: "gone", ready: "approve"}
    # the search shows only a page of another person
    decide(person, not_mine=[NUWBER + "4"])
    run = tell(person, "nuwber.com", "found", pages=[seen(NUWBER + "4")])
    assert run["changed"] == [f"{NUWBER}4: another person"]
    assert set(asked(person).values()) == {"gone"}


def test_a_changed_playbook_needs_a_new_approval(person):
    add(person, NUWBER)
    remember(person, approved().model_copy(update={"playbook": "an older one"}))
    with pytest.raises(ValueError, match="changed after the OK"):
        tell(person, "nuwber.com", "sent", NUWBER)


def test_a_refusal_keeps_the_reason(person):
    all_searched(person)
    add(person, NUWBER)
    remember(person, approved())
    run = tell(person, "nuwber.com", "refused", NUWBER, "Not in your state")
    [row] = run["sites"]
    assert (row["step"], row["reason"]) == ("write", "Not in your state")


def test_a_site_that_knows_nobody_gets_the_corrected_details(
    person, monkeypatch, capsys
):
    all_searched(person)
    add(person, NUWBER)
    remember(person, approved())
    run = tell(person, "nuwber.com", "refused", NUWBER, "no record")
    [row] = run["sites"]
    assert (run["step"], row["step"]) == ("list", "check")
    assert row["shows"]["name"] == "Jane Quackenbush" and "request" not in row
    for answers, status in (("n", "refused"), ("yq", "approved")):
        given = iter(answers)
        monkeypatch.setattr("builtins.input", lambda _: next(given))
        fix.main(["optout", person])
        assert status_of(person) == status
    assert "found nobody with these details" in capsys.readouterr().out


def test_a_page_that_the_user_saw_gone_needs_only_one_more_search(person):
    all_searched(person)
    add(person, NUWBER)
    remember(person, approved().to("sent"))
    tell(person, "nuwber.com", "gone", NUWBER)
    assert asked(person) == {NUWBER: "gone"}
    assert say(person, NUWBER)["step"] == "search"
    assert status_of(person) == "gone"
    assert tell(person, "nuwber.com", "not found")["step"] == "wait"


def test_twenty_searches_that_find_nothing_give_one_question(person):
    all_searched(person)
    pages = [
        f"https://{site}/p/1" for site in list(site_links(repository.load(person)))[:20]
    ]
    for page in pages:
        add(person, page, days=9)
        site = playbook_of(page.split("/")[2]).site
        late = approved(page, site).to("sent").to("confirmed")
        remember(person, late.model_copy(update={"check_on": date.today()}))
    for page in pages:
        assert server.next_step(person)["step"] == "search"
        tell(person, page.split("/")[2], "not found")
    assert server.next_step(person)["left"] == {"approve": 20}
    assert set(asked(person).values()) == {"gone"}
    # the user still sees one of them, and it gets a new search later on
    run = say(person, *pages[1:], no=pages[:1])
    assert (run["step"], shown(person)) == (
        "wait",
        {"sent": 1, "gone": 19},
    )
    assert run["next_search"] > f"{date.today()}"


def test_a_page_that_a_later_search_finds_is_not_gone(person):
    add(person, NUWBER)
    tell(person, "nuwber.com", "not found")
    assert asked(person) == {NUWBER: "gone"}
    tell(person, "nuwber.com", "found", pages=[seen()])
    assert asked(person) == {NUWBER: "approve"}


def test_a_page_without_an_answer_goes_to_the_list(person):
    all_searched(person)
    add(person, NUWBER)
    add(person, SPOKEO)
    add(person, NUWBER + "2", mine=False, address="1 Elm St, Troy")
    run = say(person, NUWBER, no=[SPOKEO], later=[NUWBER + "2"])
    assert run["left"] == {"list": 3} and status_of(person) == "approved"
    remember(person, approved().to("sent").to("confirmed"))
    assert asked(person) == {SPOKEO: "approve", NUWBER + "2": "ask"}
    # a new scan does not ask again
    second = runner.scan_person(person).person
    assert server.next_step(second)["left"]["list"] == 2
    run = say(second, SPOKEO, NUWBER + "2")
    assert status_of(second, SPOKEO) == status_of(second, NUWBER + "2") == "approved"
    assert {*asked(second).values()} == {"leak"}


def test_only_what_the_user_approved_can_be_sent(person):
    all_searched(person)
    second = NUWBER + "2"
    add(person, NUWBER)
    add(person, second)
    run = say(person, NUWBER)
    assert run["step"] == "approve" and run["left"] == {"list": 1, "approve": 1}
    tell(person, "nuwber.com", "sent", NUWBER)
    with pytest.raises(ValueError, match="cannot become 'sent'"):
        tell(person, "nuwber.com", "sent", second)
    kept = next(x for x in people.everyone()[0].optouts if x.page == NUWBER)
    assert (kept.fields, kept.receivers) == (["page link"], ["nuwber.com"])


def test_a_site_is_done_when_a_new_search_shows_no_record(person):
    all_searched(person)
    second = NUWBER + "2"
    for page in (NUWBER, second):
        add(person, page)
    say(person, NUWBER, second)
    tell(person, "nuwber.com", "sent", NUWBER)
    tell(person, "nuwber.com", "gone", NUWBER)
    run = say(person, NUWBER)
    # each record has its own state, and the next one continues
    assert (status_of(person), status_of(person, second)) == ("gone", "approved")
    assert run["left"] == {"list": 1, "search": 1}
    tell(person, "nuwber.com", "sent", second)
    tell(person, "nuwber.com", "not found")
    run = say(person, second)
    assert (run["step"], status_of(person, second)) == ("wait", "gone")


def test_the_same_loop_works_on_the_command_line(person, monkeypatch, capsys):
    all_but = [s for s in site_links(repository.load(person)) if s != "nuwber.com"]
    remember(person, *(OptOut(site=site).to("not found") for site in all_but))
    opened = []
    monkeypatch.setattr("webbrowser.open", opened.append)
    answers = [
        *("o", "f", "not a link", "", "https://evil.test/1", "", NUWBER, HOME, "y", ""),
        "y",
        *("o", "s", "c"),
    ]
    given = iter(answers)
    monkeypatch.setattr("builtins.input", lambda _: next(given))
    fix.main(["optout", person])
    out = capsys.readouterr().out
    assert next(given, None) is None
    assert "Give the full link" in out and "This is no page of nuwber.com" in out
    assert "each site can get this" in out and "goes to: nuwber.com" in out
    assert f"Nuwber  {NUWBER}, Jane Quackenbush, {label(HOME)}" in out
    assert "Never go around the block." in out
    assert [x.split("/")[2] for x in opened] == ["www.google.com", "nuwber.com"]
    assert status_of(person) == "confirmed"
    assert f"again on {date.today() + timedelta(days=7)}" in out


def test_the_user_can_stop_or_leave_a_site_for_later(person, monkeypatch, capsys):
    all_searched(person)
    add(person, NUWBER)
    remember(person, approved())
    for answers, status in (
        ("q", "approved"),
        ("l", "approved"),
        ("rNot in NY", "refused"),
    ):
        given = iter([answers[0], answers[1:]])
        monkeypatch.setattr("builtins.input", lambda _: next(given))
        fix.main(["optout", person])
        assert status_of(person) == status
    out = capsys.readouterr().out
    assert "Nuwber refused: Not in NY." in out and "The state has no such law" in out


def test_nothing_is_sent_without_the_ok_for_the_batch(person, monkeypatch):
    all_searched(person)
    add(person, NUWBER)
    monkeypatch.setattr("builtins.input", lambda _: "n")
    fix.main(["optout", person])
    assert status_of(person) == "found"


@pytest.mark.parametrize("answer, status", [("y", "approved"), ("n", None), ("l", "l")])
def test_the_loop_asks_only_about_the_pages_of_the_sites(
    person, monkeypatch, capsys, answer, status
):
    all_searched(person)
    add(person, NUWBER, mine=False)
    given = iter([answer, "q"])
    monkeypatch.setattr("builtins.input", lambda _: next(given))
    fix.main(["optout", person])
    out = capsys.readouterr().out
    assert "Stack Overflow" not in out
    if status == "approved":
        assert status_of(person) == "approved"
    else:
        assert "THE BATCH" not in out and next(given) == "q"
        assert ("for later" in out) == (answer == "l")


def test_a_page_without_a_link_can_be_decided():
    person = invented.tell().id
    repository.save(runner.state_of(person))
    all_searched(person)
    # a scan before 2026-12-28 can have a result with only the domain of a site
    for site in ("nuwber.com", "spokeo.com"):
        add(person, f"https://{site}/", mine=False)
    pages = asked(person)
    assert set(pages.values()) == {"ask"} and len(pages) == 2
    say(person, *pages)
    assert {status_of(person, page) for page in pages} == {"approved"}


@pytest.mark.parametrize(
    "place, right", [("CA", "CCPA"), ("TX", "my state"), ("NY", ""), ("Bavaria", "")]
)
def test_the_request_has_only_names_of_fields(place, right):
    text = deletion_request(place, "dpo@thryv.com")
    assert set(re.findall(r"{([^}]+)}", text)) == {"page link", "name"}
    assert text.count("@") == 1 and text.startswith("To: dpo@thryv.com\n")
    assert right in text and ("gives me" in text) == bool(right)
    assert "{privacy address of the site}" in deletion_request(place, "")
    # who acts for a person does not write as this person
    text = deletion_request(place, "", helped=True)
    assert "I am {helper name}." in text and not re.search(r"\b[Mm][ey]\b", text)
    assert ("gives them" in text) == bool(right)


def test_a_site_without_a_form_gets_an_email(person, monkeypatch, capsys):
    page = "https://www.yellowpages.com/albany-ny/mip/jane-1"
    all_searched(person)
    add(person, page)
    [row] = optouts.to_answer(repository.load(person))
    assert row["needs"] == ["page link", "name"] and row["write_to"] == "dpo@thryv.com"
    given = iter(["y", "q"])
    monkeypatch.setattr("builtins.input", lambda _: next(given))
    fix.main(["optout", person])
    out = capsys.readouterr().out
    assert "  | To: dpo@thryv.com" in out and "gives me" not in out
    assert "  | My page: {page link}" in out


def test_a_batch_has_the_pages_of_one_person():
    jane, mark = (
        scan_person(ScanRequest(**{**JANE, "name": name}, phone="+15185550123"))
        for name in ("Jane Quackenbush", "Mark Quackenbush")
    )
    add(jane.person, NUWBER)
    assert status_of(jane.person) == "found"
    assert {*asked(mark.person).values()} == {"leak"}
    with pytest.raises(ValueError, match="changed during the question"):
        optouts.answer(repository.load(mark.person), {("approve", NUWBER): True})
    assert status_of(jane.person) == "found"
    say(jane.person, NUWBER)
    assert status_of(jane.person) == "approved"
    assert all(not x.optouts for x in people.everyone() if "mark" in str(x.signs))


def test_a_daily_job_says_what_is_left_and_starts_nothing(person, monkeypatch, capsys):
    monkeypatch.setattr("builtins.input", lambda _: pytest.fail("it asks"))
    monkeypatch.setattr(runner, "scan_person", lambda *_: pytest.fail("it scans"))

    def due():
        fix.main(["optout", person, "--due"])
        return capsys.readouterr().out

    all_searched(person)
    day = date.today() + timedelta(days=120)
    nothing = "No site waits for you.\n\nLeft to do: nothing.\nPages: none.\n"
    sites = len(site_links(repository.load(person)))
    assert due() == f"{nothing}No page: {sites} sites.\nNext search: {day}.\n"
    late = OptOut(site="spokeo.com").to("not found")
    remember(person, late.model_copy(update={"check_on": date.today()}))
    assert "Left to do: 1 search.\n" in due()


def test_a_page_that_came_back_is_named_with_its_site(person, monkeypatch, capsys):
    all_searched(person)
    add(person, NUWBER)
    old = OptOut(site="nuwber.com", page=NUWBER, status="sent").to("gone")
    early = old.changed_at - timedelta(days=30)
    remember(person, old.model_copy(update={"changed_at": early}))
    monkeypatch.setattr("builtins.input", lambda _: "q")
    for option in ([], ["--due"]):
        fix.main(["optout", person, *option])
        assert "Came back: Nuwber.\n" in capsys.readouterr().out


def test_the_file_with_the_results_has_no_personal_data(person, capsys):
    all_searched(person)
    add(person, NUWBER)
    remember(person, approved().to("refused", reason="Jane, 12 Oak St is not in NY"))
    fix.main(["optout", person, "--results"])
    text = capsys.readouterr().out
    head, *rows = text.splitlines()
    assert head == "site,state,since,next search,playbook"
    used = version("nuwber.com")
    assert f"nuwber.com,refused,{date.today()},,{used}" in rows
    assert all(x.split(",")[0] in site_links(repository.load(person)) for x in rows)
    for fact in ("Jane", "Quackenbush", "Oak", "Albany", "NY", "person/1", person):
        assert fact not in text


def test_the_whole_loop_needs_no_key(monkeypatch):
    """A source without its key does not run, as in a real scan with an empty .env."""
    for key in config.SOURCE_KEYS:
        monkeypatch.setenv(key, "")
    run = Tool.run

    def only_free(self, inp):
        if missing := self.missing_keys():
            raise SourceLocked(missing)
        return run(self, inp)

    monkeypatch.setattr(Tool, "run", only_free)
    person = scan_person(ScanRequest(**JANE, email="jane@b.test")).person
    state = repository.load(person)
    assert {"hibp", "dehashed", "whoxy"} <= {
        name for name, r in state.results.items() if r.status == "skipped"
    }
    assert state.leaks and all(x.fix.skill for x in state.leaks)

    all_searched(person)
    add(person, SPOKEO)
    remember(person, OptOut(site="spokeo.com", page=SPOKEO, status="found"))
    assert say(person, SPOKEO)["step"] == "send"
    tell(person, "spokeo.com", "sent", SPOKEO)
    tell(person, "spokeo.com", "confirmed", SPOKEO)
    tell(person, "spokeo.com", "gone", SPOKEO)
    say(person, SPOKEO)
    new = runner.scan_person(person).person
    assert shown(new) == {"gone": 1}
