"""The opt-out loop: what happened with each page on a people-search site."""

import re
from datetime import date, datetime, timedelta, timezone

import pytest

from eidolon import config, fix
from eidolon.app import optouts, runner
from eidolon.app.optouts import SiteResult
from eidolon.core import repository, subjects
from eidolon.core.authorization import Authorization
from eidolon.core.optout import FOLLOWS, SEARCHED, OptOut
from eidolon.core.pages import SeenPage
from eidolon.core.playbooks import playbook_of, rank, version
from eidolon.core.request import ScanRequest
from eidolon.core.streets import label
from eidolon.mcp import server
from eidolon.pipeline.leaks.brokers import deletion_request
from eidolon.pipeline.look import site_links
from eidolon.sources.base import SourceLocked, Tool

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
    scan_id = runner.run_scan(ScanRequest(**JANE)).scan_id
    page = OptOut(
        site="nuwber.com", page=NUWBER, status="sent", playbook=version("nuwber.com")
    )
    with subjects.edit(repository.load(scan_id)) as subject:
        subject.add(subjects.Subject(optouts=[page]))
    # a later scan of the same person keeps it
    second = runner.run_scan(ScanRequest(**JANE)).scan_id
    [person] = subjects.everyone()
    assert person.optouts == [page]
    with subjects.edit(repository.load(second)) as subject:
        subject.add(subjects.Subject(optouts=[page.to("confirmed", days=1)]))
    [person] = subjects.everyone()
    [kept] = person.optouts
    assert kept.status == "confirmed"
    assert kept.check_on == date.today() + timedelta(days=1)
    subjects.forget(subjects.scans_of(second))
    assert subjects.everyone() == []


@pytest.fixture
def scan_id():
    """A scan in which no source found a people-search site."""
    return runner.run_scan(ScanRequest(**JANE)).scan_id


def remember(scan_id, *pages):
    with subjects.edit(repository.load(scan_id)) as subject:
        subject.add(subjects.Subject(optouts=list(pages)))


def all_searched(scan_id, *but):
    """Each site had a search that found nothing, ``but`` these."""
    every = [x for x in site_links(repository.load(scan_id)) if x not in but]
    remember(scan_id, *(OptOut(site=site).to("not found") for site in every))


def seen(url=NUWBER, address="12 Oak St, Albany", days=0):
    when = date.today() - timedelta(days=days)
    return SeenPage(url=url, name="Jane Quackenbush", addresses=[address], seen_on=when)


def tell(scan_id, site, status, page="", reason="", pages=()):
    """The agent records one result, and gets the next step."""
    result = SiteResult(
        site=site, status=status, page=page, reason=reason, pages=list(pages)
    )
    return server.record(scan_id, [result])


def add(scan_id, url, mine=True, **shown):
    tell(scan_id, url.split("/")[2], "found", pages=[seen(url, **shown)])
    if mine:
        server.update_plan(scan_id, mine=[url])


def say(scan_id, *yes, no=(), later=()):
    """The user answers for their pages, and the run gives the next step."""
    said = dict.fromkeys(yes, True) | dict.fromkeys(no, False) | dict.fromkeys(later)
    steps = asked(scan_id)
    answers = {(steps[page], page): value for page, value in said.items()}
    optouts.answer(repository.load(scan_id), answers)
    return server.next_step(scan_id)


def asked(scan_id):
    """page -> what the one question asks about it"""
    rows = optouts.to_answer(repository.load(scan_id))
    return {x["page"]: x["step"] for x in rows}


def sites(run):
    return [x["site"] for x in run["sites"]]


def test_a_run_starts_with_a_few_searches_and_continues_after_them(scan_id):
    first = server.next_step(scan_id)
    assert first["step"] == "search" and len(first["sites"]) == 5
    assert all(x["search"].startswith("https://") for x in first["sites"])
    assert server.next_step(scan_id) == first
    remember(scan_id, *(OptOut(site=s).to("not found") for s in sites(first)[:3]))
    second = server.next_step(scan_id)
    assert sites(second)[:2] == sites(first)[3:]
    assert second["left"]["search"] == first["left"]["search"] - 3
    all_searched(scan_id)
    last = server.next_step(scan_id)
    assert last["step"] == "wait" and "sites" not in last
    assert last["next_search"] == f"{date.today() + timedelta(days=120)}"


def test_the_worst_sites_that_one_request_closes_come_first(scan_id):
    links = list(site_links(repository.load(scan_id)))
    assert links == sorted(links, key=lambda x: rank(playbook_of(x)))
    assert "familytreenow.com" in links[:10] and "radaris.com" not in links[:10]
    # nobody can leave a site that does not work
    assert playbook_of("xlek.com").broken and "xlek.com" not in links
    spokeo = playbook_of("spokeo.com")
    phone = spokeo.model_copy(update={"harm": "phone"})
    user = spokeo.model_copy(update={"human_check": "always"})
    assert rank(spokeo) < rank(user) < rank(phone)


def test_each_page_gets_the_step_of_its_status(scan_id):
    all_searched(scan_id)
    add(scan_id, NUWBER, mine=False)
    assert server.next_step(scan_id)["step"] == "approve"
    assert asked(scan_id) == {NUWBER: "ask"}
    server.update_plan(scan_id, mine=[NUWBER])
    page = OptOut(site="nuwber.com", page=NUWBER, status="found")
    run = server.next_step(scan_id)
    # the server shows the pages to the user itself
    assert run["step"] == "approve" and "sites" not in run
    assert asked(scan_id) == {NUWBER: "approve"}
    # nobody visited this site yet, so the user must be there for its form
    for status, step, need in (
        ("approved", "list", ["send"]),
        ("sent", "confirm", []),
        ("confirmed", "wait", []),
        ("refused", "list", ["write"]),
    ):
        page = page.to(status, days=7)
        remember(scan_id, page)
        run = server.next_step(scan_id)
        assert run["step"] == step
        assert [x["step"] for x in run.get("sites", []) if "user" in x] == need


def test_a_ready_page_waits_for_nothing_that_the_user_does(scan_id):
    """The first run with a real person: 20 ready pages, and 38 sites refused."""
    pages = [f"https://www.spokeo.com/p/{n}" for n in range(20)]
    for page in pages:
        add(scan_id, page)
    add(scan_id, NUWBER, mine=False, address="1 Elm St, Troy")
    rest = set(site_links(repository.load(scan_id))) - {"spokeo.com", "nuwber.com"}
    for site in rest:
        run = tell(scan_id, site, "needs user", reason="Blocked")
    assert (run["step"], run["left"]) == ("approve", {"approve": 21, "list": len(rest)})
    assert asked(scan_id) == dict.fromkeys(pages, "approve") | {NUWBER: "ask"}
    run = say(scan_id, *pages, no=[NUWBER])
    assert (run["step"], len(run["sites"])) == ("send", 5)
    remember(scan_id, *(approved(p, "spokeo.com").to("sent") for p in pages))
    assert server.next_step(scan_id)["step"] == "confirm"
    done = OptOut(site="spokeo.com", status="sent").model_copy
    remember(scan_id, *(done(update={"page": p}).to("confirmed") for p in pages))
    run = server.next_step(scan_id)
    assert (run["step"], run["left"]) == ("list", {"list": len(rest)})
    first = run["sites"][0]
    assert (first["step"], first["reason"]) == ("search", "Blocked")
    assert first["user"] and first["search"].startswith("https://")
    # the user can do it later on, and a result ends it
    tell(scan_id, first["site"], "not found")
    assert server.next_step(scan_id)["left"] == {"list": len(rest) - 1}


def test_a_request_that_needs_the_user_goes_to_their_list(scan_id):
    all_searched(scan_id)
    add(scan_id, SPOKEO)
    with pytest.raises(ValueError, match="is 'found', so it has no step"):
        tell(scan_id, "spokeo.com", "needs user", SPOKEO)
    remember(scan_id, approved(SPOKEO, "spokeo.com"))
    assert server.next_step(scan_id)["step"] == "send"
    for need, after in (("send", "sent"), ("confirm", "confirmed")):
        run = tell(scan_id, "spokeo.com", "needs user", SPOKEO)
        assert (run["step"], run["sites"][0]["step"]) == ("list", need)
        assert server.get_plan(scan_id)["pages"] in ({"ready": 1}, {"sent": 1})
        run = tell(scan_id, "spokeo.com", after, SPOKEO)
        assert run["step"] == {"sent": "confirm", "confirmed": "wait"}[after]


def test_one_table_says_what_waits_for_the_user_and_until_when(scan_id):
    assert server.status(scan_id).splitlines() == [
        "Nothing waits for you.",
        "",
        f"Left to do: {len(site_links(repository.load(scan_id)))} searches.",
        "Your pages: none.",
    ]
    all_searched(scan_id, "whitepages.com", "thatsthem.com")
    links = {x: f"https://{x}/p/1" for x in ("spokeo.com", "radaris.com", "unmask.com")}
    for site, link in links.items():
        remember(
            scan_id, approved(link, site).to("sent" if site[0] in "sr" else "refused")
        )
        if site != "unmask.com":
            tell(scan_id, site, "needs user", link)
    for site in ("whitepages.com", "thatsthem.com"):
        tell(scan_id, site, "needs user", reason="Access denied")
    add(scan_id, NUWBER, mine=False, address="1 Elm St, Troy")
    until = datetime.now() + timedelta(days=3)
    head, _, *rows, _, left, pages, day = server.status(scan_id).splitlines()
    assert head == "| Sites | State | You do | Until |"
    assert rows == [
        "| Radaris | sent | Open the link, or give the code, that the site sent | "
        "soon: nobody knows the limit |",
        "| Spokeo | sent | Open the link, or give the code, that the site sent | "
        f"{until:%Y-%m-%d %H:%M} |",
        "| Nuwber | yours? | Say if the page is yours | any time |",
        "| UnMask | refused | Send the request by email, because the site refused | "
        "any time |",
        "| Whitepages, ThatsThem | to search | Open the search of the site, and look "
        "for your page | any time |",
    ]
    assert (left, pages) == (
        "Left to do: nothing.",
        "Your pages: 1 yours?, 2 sent, 1 refused.",
    )
    assert day == f"Next search: {date.today() + timedelta(days=120)}."


def test_a_run_without_the_user_gets_the_searches_first(scan_id, monkeypatch):
    remember(scan_id, approved(SPOKEO, "spokeo.com").to("sent"))
    assert server.next_step(scan_id)["step"] == "confirm"
    monkeypatch.setenv("EIDOLON_UNATTENDED", "true")
    assert server.next_step(scan_id)["step"] == "search"


def test_a_page_of_another_person_leaves_the_run(scan_id):
    all_searched(scan_id)
    add(scan_id, NUWBER)
    remember(scan_id, OptOut(site="nuwber.com", page=NUWBER, status="approved"))
    server.update_plan(scan_id, not_mine=[NUWBER])
    assert server.next_step(scan_id)["step"] == "wait"


def test_the_sites_that_need_the_user_come_last_and_in_small_groups(
    scan_id, monkeypatch
):
    all_searched(scan_id)
    links = [
        *(f"https://www.spokeo.com/p/{n}" for n in range(6)),
        "https://nuwber.com/person/1",
    ]
    for link in links:
        site = playbook_of(link.split("/")[2]).site
        remember(scan_id, OptOut(site=site, page=link, status="approved"))
    changed = {
        "nuwber.com": playbook_of("spydialer.com"),
        "spokeo.com": playbook_of("spokeo.com").model_copy(update={"link_minutes": 10}),
    }
    monkeypatch.setattr(
        optouts, "playbook_of", lambda x: changed.get(x) or playbook_of(x)
    )
    run = server.next_step(scan_id)
    assert (run["step"], sites(run)) == ("send", ["nuwber.com"])
    remember(scan_id, OptOut(site="nuwber.com", page=links[-1], status="sent"))
    run = server.next_step(scan_id)
    assert (run["step"], sites(run)) == ("list", ["spokeo.com"] * 3)


def test_a_link_that_works_long_waits_until_all_requests_are_sent(scan_id):
    all_searched(scan_id)
    long, short = SPOKEO, "https://radaris.com/~Jane-Doe/1"
    other = OptOut(site="unmask.com", page="https://unmask.com/1", status="approved")
    remember(
        scan_id,
        other,
        OptOut(site="radaris.com", page=short, status="approved"),
        OptOut(site="spokeo.com", page=long, status="approved"),
    )
    run = server.next_step(scan_id)
    assert (run["step"], sites(run)) == ("send", ["spokeo.com", "unmask.com"])
    assert run["sites"][0]["can_wait"]

    def sent(site, page, hours):
        when = datetime.now(timezone.utc) - timedelta(hours=hours)
        remember(scan_id, OptOut(site=site, page=page, status="sent", changed_at=when))
        run = server.next_step(scan_id)
        return run["step"], sites(run)

    assert sent("spokeo.com", long, 0) == ("send", ["unmask.com"])
    remember(scan_id, other.to("refused"))
    assert server.next_step(scan_id)["step"] == "confirm"
    # nobody knows how long this link works, so it comes first
    assert sent("radaris.com", short, 0) == ("confirm", ["radaris.com", "spokeo.com"])
    # after two days this link works for one more day, and the other one is old
    assert sent("radaris.com", short, 50) == ("confirm", ["spokeo.com"])
    assert sent("spokeo.com", long, 50) == ("confirm", ["spokeo.com"])
    assert sent("spokeo.com", long, 80) == ("list", ["unmask.com"])


def test_a_link_that_stops_soon_comes_before_the_next_request(scan_id):
    all_searched(scan_id)
    when = datetime.now(timezone.utc) - timedelta(hours=62)
    remember(
        scan_id,
        OptOut(site="spokeo.com", page=SPOKEO, status="sent", changed_at=when),
        OptOut(site="nuwber.com", page=NUWBER, status="approved"),
    )
    assert server.next_step(scan_id)["step"] == "confirm"


def test_a_request_gets_a_new_search_after_its_waiting_time(scan_id):
    all_searched(scan_id)
    add(scan_id, NUWBER)
    page = OptOut(site="nuwber.com", page=NUWBER, status="sent").to("confirmed")
    remember(scan_id, page.model_copy(update={"check_on": date.today()}))
    # the user looked today and the page is still there
    assert server.next_step(scan_id)["step"] == "approve"
    assert status_of(scan_id) == "back"
    tomorrow = date.today() + timedelta(days=1)
    remember(scan_id, page.model_copy(update={"check_on": tomorrow}))
    assert server.next_step(scan_id)["step"] == "wait"
    # nobody looked since the request
    page = page.model_copy(update={"page": NUWBER + "2", "check_on": date.today()})
    remember(scan_id, page)
    assert sites(server.next_step(scan_id)) == ["nuwber.com"]
    assert server.next_step(scan_id)["step"] == "search"


def test_a_page_that_comes_back_starts_again(scan_id):
    all_searched(scan_id)
    add(scan_id, NUWBER)
    old = OptOut(site="nuwber.com", page=NUWBER, status="sent").to("gone")
    early = old.changed_at - timedelta(days=30)
    remember(scan_id, old.model_copy(update={"changed_at": early}))
    assert server.next_step(scan_id)["step"] == "approve"
    assert status_of(scan_id) == "back"


def test_a_page_that_is_gone_asks_for_one_more_search(scan_id):
    all_searched(scan_id)
    remember(scan_id, OptOut(site="nuwber.com", page=NUWBER, status="sent").to("gone"))
    run = server.next_step(scan_id)
    assert (run["step"], sites(run)) == ("search", ["nuwber.com"])
    all_searched(scan_id)
    assert server.next_step(scan_id)["step"] == "wait"


def test_a_site_that_did_not_work_comes_again_the_next_day(scan_id):
    all_searched(scan_id)
    broken = OptOut(site="nuwber.com").to("broken")
    remember(scan_id, broken)
    assert server.next_step(scan_id)["step"] == "wait"
    early = broken.changed_at - timedelta(days=1)
    remember(scan_id, broken.model_copy(update={"changed_at": early}))
    assert sites(server.next_step(scan_id)) == ["nuwber.com"]


def approved(page=NUWBER, site="nuwber.com"):
    return OptOut(site=site, page=page, status="approved", playbook=version(site))


def status_of(scan_id, page=NUWBER):
    pages = subjects.requests_of(repository.load(scan_id))
    return next(p.status for p in pages if p.page == page)


def test_a_request_goes_from_the_search_to_the_proof(scan_id):
    all_searched(scan_id)
    add(scan_id, NUWBER)
    remember(scan_id, approved())
    assert tell(scan_id, "nuwber.com", "sent", NUWBER)["step"] == "confirm"
    assert tell(scan_id, "nuwber.com", "confirmed", NUWBER)["step"] == "wait"
    run = tell(scan_id, "www.nuwber.com", "not found")
    # only the user says that a page is gone
    assert (status_of(scan_id), run["step"]) == ("confirmed", "approve")
    assert asked(scan_id) == {NUWBER: "gone"}
    assert say(scan_id, NUWBER)["step"] == "wait"
    assert status_of(scan_id) == "gone"


def test_a_page_has_its_state_only_in_the_requests(scan_id):
    for link in (NUWBER, NUWBER + "2", SPOKEO):
        add(scan_id, link)
    add(scan_id, "https://radaris.com/p/1", mine=False, address="1 Elm St, Troy")
    remember(scan_id, approved().to("sent"))
    tell(scan_id, "nuwber.com", "gone", NUWBER + "2")
    say(scan_id, NUWBER + "2")
    plan = server.get_plan(scan_id)
    assert plan["pages"] == {"yours?": 1, "ready": 1, "sent": 1, "gone": 1}
    assert plan["pages"] == runner.result_of(repository.load(scan_id)).pages
    said = f"{plan['leaks']} {subjects.everyone()[0].leaks}"
    assert not re.search("nuwber|spokeo|radaris", said, re.I)
    text = server.get_report(scan_id)
    for line in ("Yours?: 1 (Radaris)", "Ready: 1 (Spokeo)", "Sent: 1 (Nuwber)"):
        assert f"- {line}\n" in text
    # the next scan keeps each state, and calls nothing closed
    second = runner.verify_scan(scan_id, Authorization.unattested()).scan_id
    plan = server.get_plan(second)
    assert plan["pages"] == {"yours?": 1, "ready": 1, "sent": 1, "gone": 1}
    assert "closed" not in [x["status"] for x in plan["leaks"]]


def test_a_wrong_order_is_an_error(scan_id):
    add(scan_id, NUWBER)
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
            tell(scan_id, site, status, page)
    for status, page in (("not found", NUWBER), ("found", SPOKEO)):
        with pytest.raises(ValueError, match="only then|no page of|not a page of"):
            tell(scan_id, "nuwber.com", status, pages=[seen(page)])
    with pytest.raises(ValueError, match="that is gone with its link in page"):
        tell(scan_id, "nuwber.com", "found", pages=[SeenPage(url=NUWBER, gone=True)])
    [search] = subjects.everyone()[0].optouts
    assert (search.status, status_of(scan_id)) == ("found", "found")


def test_one_wrong_result_does_not_stop_the_others(scan_id):
    all_searched(scan_id)
    add(scan_id, NUWBER)
    run = server.record(
        scan_id,
        [
            SiteResult(site="nuwber.com", status="sent", page=NUWBER),
            SiteResult(site="radaris.com", status="found"),
            SiteResult(site="spokeo.com", status="found", pages=[seen(SPOKEO)]),
        ],
    )
    assert run["changed"] == [f"{SPOKEO}: undecided"]
    sent, found = run["errors"]
    assert sent.startswith(f"{NUWBER}: ") and "cannot become 'sent'" in sent
    assert (
        found == "radaris.com: give the pages of the search with 'found', and only then"
    )


def test_a_search_says_what_happened_with_each_page_of_its_site(scan_id):
    """The request for one record is done, another one is new, and a third one waits."""
    all_searched(scan_id)
    sent, new, ready = (f"{NUWBER}{n}" for n in (1, 2, 3))
    for page in (sent, ready):
        add(scan_id, page, days=9)
    remember(scan_id, approved(sent).to("sent").to("confirmed"))
    run = tell(scan_id, "nuwber.com", "found", pages=[seen(new)])
    assert run["changed"] == [f"{new}: undecided"]
    assert asked(scan_id) == {new: "ask", sent: "gone", ready: "approve"}
    # the search shows only a page of another person
    server.update_plan(scan_id, not_mine=[NUWBER + "4"])
    run = tell(scan_id, "nuwber.com", "found", pages=[seen(NUWBER + "4")])
    assert run["changed"] == [f"{NUWBER}4: another person"]
    assert set(asked(scan_id).values()) == {"gone"}


def test_a_changed_playbook_needs_a_new_approval(scan_id):
    add(scan_id, NUWBER)
    remember(scan_id, approved().model_copy(update={"playbook": "an older one"}))
    with pytest.raises(ValueError, match="changed after the approval"):
        tell(scan_id, "nuwber.com", "sent", NUWBER)


def test_a_refusal_keeps_the_reason(scan_id):
    all_searched(scan_id)
    add(scan_id, NUWBER)
    remember(scan_id, approved())
    run = tell(scan_id, "nuwber.com", "refused", NUWBER, "Not in your state")
    [row] = run["sites"]
    assert (row["step"], row["reason"]) == ("write", "Not in your state")


def test_a_site_that_knows_nobody_gets_the_corrected_details(
    scan_id, monkeypatch, capsys
):
    all_searched(scan_id)
    add(scan_id, NUWBER)
    remember(scan_id, approved())
    run = tell(scan_id, "nuwber.com", "refused", NUWBER, "no record")
    [row] = run["sites"]
    assert (run["step"], row["step"]) == ("list", "check")
    assert row["shows"]["name"] == "Jane Quackenbush" and "request" not in row
    for answers, status in (("n", "refused"), ("yq", "approved")):
        given = iter(answers)
        monkeypatch.setattr("builtins.input", lambda _: next(given))
        fix.main(["optout", scan_id])
        assert status_of(scan_id) == status
    assert "know nobody with your details" in capsys.readouterr().out


def test_a_page_that_the_user_saw_gone_needs_only_one_more_search(scan_id):
    all_searched(scan_id)
    add(scan_id, NUWBER)
    remember(scan_id, approved().to("sent"))
    server.add_page(scan_id, SeenPage(url=NUWBER, gone=True))
    assert asked(scan_id) == {NUWBER: "gone"}
    assert say(scan_id, NUWBER)["step"] == "search"
    assert status_of(scan_id) == "gone"
    assert tell(scan_id, "nuwber.com", "not found")["step"] == "wait"


def test_twenty_searches_that_find_nothing_give_one_question(scan_id):
    all_searched(scan_id)
    pages = [
        f"https://{site}/p/1"
        for site in list(site_links(repository.load(scan_id)))[:20]
    ]
    for page in pages:
        add(scan_id, page, days=9)
        site = playbook_of(page.split("/")[2]).site
        late = approved(page, site).to("sent").to("confirmed")
        remember(scan_id, late.model_copy(update={"check_on": date.today()}))
    for page in pages:
        assert server.next_step(scan_id)["step"] == "search"
        tell(scan_id, page.split("/")[2], "not found")
    assert server.next_step(scan_id)["left"] == {"approve": 20}
    assert set(asked(scan_id).values()) == {"gone"}
    # the user still sees one of them, and it gets a new search later on
    run = say(scan_id, *pages[1:], no=pages[:1])
    assert (run["step"], server.get_plan(scan_id)["pages"]) == (
        "wait",
        {"sent": 1, "gone": 19},
    )
    assert run["next_search"] > f"{date.today()}"


def test_a_page_that_a_later_search_finds_is_not_gone(scan_id):
    add(scan_id, NUWBER)
    tell(scan_id, "nuwber.com", "not found")
    assert asked(scan_id) == {NUWBER: "gone"}
    tell(scan_id, "nuwber.com", "found", pages=[seen()])
    assert asked(scan_id) == {NUWBER: "approve"}


def test_a_page_without_an_answer_goes_to_the_list(scan_id):
    all_searched(scan_id)
    add(scan_id, NUWBER)
    add(scan_id, SPOKEO)
    add(scan_id, NUWBER + "2", mine=False, address="1 Elm St, Troy")
    run = say(scan_id, NUWBER, no=[SPOKEO], later=[NUWBER + "2"])
    assert run["left"] == {"list": 3} and status_of(scan_id) == "approved"
    remember(scan_id, approved().to("sent").to("confirmed"))
    assert asked(scan_id) == {SPOKEO: "approve", NUWBER + "2": "ask"}
    # a new scan does not ask again
    second = runner.verify_scan(scan_id, Authorization.unattested()).scan_id
    assert server.next_step(second)["left"] == {"list": 2}
    run = say(second, SPOKEO, NUWBER + "2")
    assert status_of(second, SPOKEO) == status_of(second, NUWBER + "2") == "approved"
    with pytest.raises(ValueError, match="no page waits for an answer"):
        asked(second)


def test_only_what_the_user_approved_can_be_sent(scan_id):
    all_searched(scan_id)
    second = NUWBER + "2"
    add(scan_id, NUWBER)
    add(scan_id, second)
    run = say(scan_id, NUWBER)
    assert run["step"] == "approve" and run["left"] == {"list": 1, "approve": 1}
    tell(scan_id, "nuwber.com", "sent", NUWBER)
    with pytest.raises(ValueError, match="cannot become 'sent'"):
        tell(scan_id, "nuwber.com", "sent", second)
    kept = next(x for x in subjects.everyone()[0].optouts if x.page == NUWBER)
    assert (kept.fields, kept.receivers) == (["page link"], ["nuwber.com"])


def test_a_site_is_done_when_a_new_search_shows_no_record(scan_id):
    all_searched(scan_id)
    second = NUWBER + "2"
    for page in (NUWBER, second):
        add(scan_id, page)
    say(scan_id, NUWBER, second)
    tell(scan_id, "nuwber.com", "sent", NUWBER)
    tell(scan_id, "nuwber.com", "gone", NUWBER)
    run = say(scan_id, NUWBER)
    # each record has its own state, and the next one continues
    assert (status_of(scan_id), status_of(scan_id, second)) == ("gone", "approved")
    assert run["left"] == {"list": 1, "search": 1}
    tell(scan_id, "nuwber.com", "sent", second)
    tell(scan_id, "nuwber.com", "not found")
    run = say(scan_id, second)
    assert (run["step"], status_of(scan_id, second)) == ("wait", "gone")


def test_the_same_loop_works_on_the_command_line(scan_id, monkeypatch, capsys):
    all_but = [s for s in site_links(repository.load(scan_id)) if s != "nuwber.com"]
    remember(scan_id, *(OptOut(site=site).to("not found") for site in all_but))
    opened = []
    monkeypatch.setattr("webbrowser.open", opened.append)
    answers = [
        *("o", "f", "not a link", "", "https://evil.test/1", "", NUWBER, HOME, "y", ""),
        "y",
        *("o", "s", "c"),
    ]
    given = iter(answers)
    monkeypatch.setattr("builtins.input", lambda _: next(given))
    fix.main(["optout", scan_id])
    out = capsys.readouterr().out
    assert next(given, None) is None
    assert "Give the full link" in out and "This is no page of nuwber.com" in out
    assert "needs: page link" in out and "goes to: nuwber.com" in out
    assert f"Nuwber  {NUWBER}, Jane Quackenbush, {label(HOME)}" in out
    assert "Never go around the block." in out
    assert [x.split("/")[2] for x in opened] == ["www.google.com", "nuwber.com"]
    assert status_of(scan_id) == "confirmed"
    assert f"again on {date.today() + timedelta(days=7)}" in out


def test_the_user_can_stop_or_leave_a_site_for_later(scan_id, monkeypatch, capsys):
    all_searched(scan_id)
    add(scan_id, NUWBER)
    remember(scan_id, approved())
    for answers, status in (
        ("q", "approved"),
        ("l", "approved"),
        ("rNot in NY", "refused"),
    ):
        given = iter([answers[0], answers[1:]])
        monkeypatch.setattr("builtins.input", lambda _: next(given))
        fix.main(["optout", scan_id])
        assert status_of(scan_id) == status
    out = capsys.readouterr().out
    assert "Nuwber refused: Not in NY." in out and "Your state has no such law" in out


def test_nothing_is_sent_without_the_ok_for_the_batch(scan_id, monkeypatch):
    all_searched(scan_id)
    add(scan_id, NUWBER)
    monkeypatch.setattr("builtins.input", lambda _: "n")
    fix.main(["optout", scan_id])
    assert status_of(scan_id) == "found"


@pytest.mark.parametrize("answer, status", [("y", "approved"), ("n", None), ("l", "l")])
def test_the_loop_asks_only_about_the_pages_of_the_sites(
    scan_id, monkeypatch, capsys, answer, status
):
    all_searched(scan_id)
    add(scan_id, NUWBER, mine=False)
    given = iter([answer, "q"])
    monkeypatch.setattr("builtins.input", lambda _: next(given))
    fix.main(["optout", scan_id])
    out = capsys.readouterr().out
    assert "Stack Overflow" not in out
    if status == "approved":
        assert status_of(scan_id) == "approved"
    else:
        assert "THE BATCH" not in out and next(given) == "q"
        assert ("for later" in out) == (answer == "l")


def test_a_page_without_a_link_can_be_decided():
    scan_id = runner.run_scan(ScanRequest(**JANE)).scan_id
    all_searched(scan_id)
    # a scan before 2026-12-28 can have a result with only the domain of a site
    for site in ("nuwber.com", "spokeo.com"):
        add(scan_id, f"https://{site}/", mine=False)
    pages = asked(scan_id)
    assert set(pages.values()) == {"ask"} and len(pages) == 2
    say(scan_id, *pages)
    assert {status_of(scan_id, page) for page in pages} == {"approved"}


@pytest.mark.parametrize(
    "place, right", [("CA", "CCPA"), ("TX", "my state"), ("NY", ""), ("Bavaria", "")]
)
def test_the_request_has_only_names_of_fields(place, right):
    text = deletion_request(place, "dpo@thryv.com")
    assert set(re.findall(r"{([^}]+)}", text)) == {"page link", "name"}
    assert text.count("@") == 1 and text.startswith("To: dpo@thryv.com\n")
    assert right in text and ("gives me" in text) == bool(right)
    assert "{privacy address of the site}" in deletion_request(place, "")


def test_a_site_without_a_form_gets_an_email(scan_id, monkeypatch, capsys):
    page = "https://www.yellowpages.com/albany-ny/mip/jane-1"
    all_searched(scan_id)
    add(scan_id, page)
    [row] = optouts.to_answer(repository.load(scan_id))
    assert row["needs"] == ["page link", "name"] and row["write_to"] == "dpo@thryv.com"
    given = iter(["y", "q"])
    monkeypatch.setattr("builtins.input", lambda _: next(given))
    fix.main(["optout", scan_id])
    out = capsys.readouterr().out
    assert "  | To: dpo@thryv.com" in out and "gives me" not in out
    assert "  | My page: {page link}" in out


def test_a_batch_has_the_pages_of_one_person():
    jane, mark = (
        runner.run_scan(ScanRequest(**{**JANE, "name": name}, phone="+15185550123"))
        for name in ("Jane Quackenbush", "Mark Quackenbush")
    )
    add(jane.scan_id, NUWBER)
    assert status_of(jane.scan_id) == "found"
    with pytest.raises(ValueError, match="no page waits"):
        asked(mark.scan_id)
    with pytest.raises(ValueError, match="changed during the question"):
        optouts.answer(repository.load(mark.scan_id), {("approve", NUWBER): True})
    assert status_of(jane.scan_id) == "found"
    say(jane.scan_id, NUWBER)
    assert status_of(jane.scan_id) == "approved"
    assert all(not x.optouts for x in subjects.everyone() if "mark" in str(x.signs))


def test_a_daily_job_says_what_is_left_and_starts_nothing(scan_id, monkeypatch, capsys):
    monkeypatch.setattr("builtins.input", lambda _: pytest.fail("it asks"))
    monkeypatch.setattr(runner, "run_scan", lambda *_, **__: pytest.fail("it scans"))

    def due():
        fix.main(["optout", scan_id, "--due"])
        return capsys.readouterr().out

    all_searched(scan_id)
    day = date.today() + timedelta(days=120)
    nothing = "Nothing waits for you.\n\nLeft to do: nothing.\nYour pages: none.\n"
    assert due() == f"{nothing}Next search: {day}.\n"
    late = OptOut(site="spokeo.com").to("not found")
    remember(scan_id, late.model_copy(update={"check_on": date.today()}))
    assert "Left to do: 1 search.\n" in due()


def test_a_page_that_came_back_is_named_with_its_site(scan_id, monkeypatch, capsys):
    all_searched(scan_id)
    add(scan_id, NUWBER)
    old = OptOut(site="nuwber.com", page=NUWBER, status="sent").to("gone")
    early = old.changed_at - timedelta(days=30)
    remember(scan_id, old.model_copy(update={"changed_at": early}))
    monkeypatch.setattr("builtins.input", lambda _: "q")
    for option in ([], ["--due"]):
        fix.main(["optout", scan_id, *option])
        assert "Came back: Nuwber.\n" in capsys.readouterr().out


def test_the_file_with_the_results_has_no_personal_data(scan_id, capsys):
    all_searched(scan_id)
    add(scan_id, NUWBER)
    remember(scan_id, approved().to("refused", reason="Jane, 12 Oak St is not in NY"))
    fix.main(["optout", scan_id, "--results"])
    text = capsys.readouterr().out
    head, *rows = text.splitlines()
    assert head == "site,result,since,next search,playbook"
    used = version("nuwber.com")
    assert f"nuwber.com,refused,{date.today()},,{used}" in rows
    assert all(x.split(",")[0] in site_links(repository.load(scan_id)) for x in rows)
    for fact in ("Jane", "Quackenbush", "Oak", "Albany", "NY", "person/1", scan_id):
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
    scan_id = runner.run_scan(ScanRequest(**JANE, email="jane@b.test")).scan_id
    state = repository.load(scan_id)
    assert {"hibp", "dehashed", "whoxy"} <= {
        name for name, r in state.results.items() if r.status == "skipped"
    }
    leaks = server.get_plan(scan_id)["leaks"]
    assert leaks and all(x["fix"]["skill"] for x in leaks)

    all_searched(scan_id)
    add(scan_id, SPOKEO)
    remember(scan_id, OptOut(site="spokeo.com", page=SPOKEO, status="found"))
    assert say(scan_id, SPOKEO)["step"] == "send"
    tell(scan_id, "spokeo.com", "sent", SPOKEO)
    tell(scan_id, "spokeo.com", "confirmed", SPOKEO)
    tell(scan_id, "spokeo.com", "gone", SPOKEO)
    say(scan_id, SPOKEO)
    new = runner.verify_scan(scan_id, Authorization.unattested()).scan_id
    assert server.get_plan(new)["pages"] == {"gone": 1}
