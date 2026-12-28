"""The opt-out loop: what happened with each page on a people-search site."""

from datetime import date, timedelta

import pytest

from eidolon.app import optouts, runner
from eidolon.core import repository, subjects
from eidolon.core.optout import FOLLOWS, SEARCHED, Approval, OptOut
from eidolon.core.pages import SeenPage
from eidolon.core.playbooks import playbook_of, version
from eidolon.core.request import ScanRequest
from eidolon.mcp import server
from eidolon.pipeline.look import site_links
from eidolon.sources.broker_scan import BrokerScan

JANE = {"name": "Jane Quackenbush", "city": "Albany", "state": "NY"}
NUWBER = "https://nuwber.com/person/1"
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
def scan_id(monkeypatch):
    """A scan in which no source found a people-search site."""
    monkeypatch.setattr(BrokerScan, "to_findings", lambda self, out: [])
    return runner.run_scan(ScanRequest(**JANE)).scan_id


def remember(scan_id, *pages):
    with subjects.edit(repository.load(scan_id)) as subject:
        subject.add(subjects.Subject(optouts=list(pages)))


def all_searched(scan_id):
    """Each site had a search that found nothing."""
    links = site_links(repository.load(scan_id))
    remember(scan_id, *(OptOut(site=site).to("not found") for site in links))


def add(scan_id, url, mine=True, address="12 Oak St, Albany"):
    page = SeenPage(url=url, name="Jane Quackenbush", addresses=[address])
    server.add_page(scan_id, page)
    if mine:
        server.update_plan(scan_id, mine=[url])


def sites(run):
    return [x["site"] for x in run["sites"]]


def test_a_run_starts_with_a_few_searches_and_continues_after_them(scan_id):
    first = server.get_run(scan_id)
    assert first["step"] == "search" and len(first["sites"]) == 5
    assert all(x["search"].startswith("https://") for x in first["sites"])
    assert server.get_run(scan_id) == first
    remember(scan_id, *(OptOut(site=s).to("not found") for s in sites(first)[:3]))
    second = server.get_run(scan_id)
    assert sites(second)[:2] == sites(first)[3:]
    assert second["left"]["search"] == first["left"]["search"] - 3
    all_searched(scan_id)
    last = server.get_run(scan_id)
    assert last["step"] == "wait" and "sites" not in last
    assert last["next_search"] == f"{date.today() + timedelta(days=120)}"


def test_each_page_gets_the_step_of_its_status(scan_id):
    all_searched(scan_id)
    add(scan_id, NUWBER, mine=False)
    run = server.get_run(scan_id)
    assert (run["step"], sites(run)) == ("ask", ["nuwber.com"])
    assert run["sites"][0]["shows"]["name"] == "Jane Quackenbush"
    server.update_plan(scan_id, mine=[NUWBER])
    page = OptOut(site="nuwber.com", page=NUWBER, status="found")
    run = server.get_run(scan_id)
    assert run["step"] == "approve" and run["sites"][0]["form"].endswith("/link")
    for status, step in (
        ("approved", "send"),
        ("sent", "confirm"),
        ("confirmed", "wait"),
        ("refused", "write"),
    ):
        page = page.to(status, days=7)
        remember(scan_id, page)
        assert server.get_run(scan_id)["step"] == step


def test_a_page_of_another_person_leaves_the_run(scan_id):
    all_searched(scan_id)
    add(scan_id, NUWBER)
    remember(scan_id, OptOut(site="nuwber.com", page=NUWBER, status="approved"))
    server.update_plan(scan_id, not_mine=[NUWBER])
    assert server.get_run(scan_id)["step"] == "wait"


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
        "nuwber.com": playbook_of("nuwber.com").model_copy(update={"level": "auto"}),
        "spokeo.com": playbook_of("spokeo.com").model_copy(update={"link_minutes": 10}),
    }
    monkeypatch.setattr(
        optouts, "playbook_of", lambda x: changed.get(x) or playbook_of(x)
    )
    assert sites(server.get_run(scan_id)) == ["nuwber.com"]
    remember(scan_id, OptOut(site="nuwber.com", page=links[-1], status="refused"))
    assert sites(server.get_run(scan_id)) == ["spokeo.com"] * 3


def test_a_request_gets_a_new_search_after_its_waiting_time(scan_id):
    all_searched(scan_id)
    add(scan_id, NUWBER)
    page = OptOut(site="nuwber.com", page=NUWBER, status="sent").to("confirmed")
    remember(scan_id, page.model_copy(update={"check_on": date.today()}))
    # the user looked today and the page is still there
    run = server.get_run(scan_id)
    assert (run["step"], run["sites"][0]["status"]) == ("approve", "back")
    tomorrow = date.today() + timedelta(days=1)
    remember(scan_id, page.model_copy(update={"check_on": tomorrow}))
    assert server.get_run(scan_id)["step"] == "wait"
    # nobody looked since the request
    page = page.model_copy(update={"page": NUWBER + "2", "check_on": date.today()})
    remember(scan_id, page)
    assert sites(server.get_run(scan_id)) == ["nuwber.com"]
    assert server.get_run(scan_id)["step"] == "search"


def test_a_page_that_comes_back_starts_again(scan_id):
    all_searched(scan_id)
    add(scan_id, NUWBER)
    old = OptOut(site="nuwber.com", page=NUWBER, status="sent").to("gone")
    early = old.changed_at - timedelta(days=30)
    remember(scan_id, old.model_copy(update={"changed_at": early}))
    run = server.get_run(scan_id)
    assert (run["step"], run["sites"][0]["status"]) == ("approve", "back")


def test_a_page_that_is_gone_asks_for_one_more_search(scan_id):
    all_searched(scan_id)
    remember(scan_id, OptOut(site="nuwber.com", page=NUWBER, status="sent").to("gone"))
    run = server.get_run(scan_id)
    assert (run["step"], sites(run)) == ("search", ["nuwber.com"])
    all_searched(scan_id)
    assert server.get_run(scan_id)["step"] == "wait"


def test_a_site_that_did_not_work_comes_again_the_next_day(scan_id):
    all_searched(scan_id)
    broken = OptOut(site="nuwber.com").to("broken")
    remember(scan_id, broken)
    assert server.get_run(scan_id)["step"] == "wait"
    early = broken.changed_at - timedelta(days=1)
    remember(scan_id, broken.model_copy(update={"changed_at": early}))
    assert sites(server.get_run(scan_id)) == ["nuwber.com"]


def approved(page=NUWBER, site="nuwber.com"):
    return OptOut(site=site, page=page, status="approved", playbook=version(site))


def status_of(scan_id, page=NUWBER):
    state = repository.load(scan_id)
    pages = optouts.pages_of(state, subjects.person_of(state).optouts)
    return next(p.status for p in pages if p.page == page)


def leak_of(scan_id, site="Nuwber"):
    leaks = server.get_plan(scan_id)["leaks"]
    return next(x["status"] for x in leaks if site in x["leak"])


def test_a_request_goes_from_the_search_to_the_proof(scan_id):
    all_searched(scan_id)
    add(scan_id, NUWBER)
    server.update_run(scan_id, "nuwber.com", "found")
    remember(scan_id, approved())
    assert server.update_run(scan_id, "nuwber.com", "sent", NUWBER)["step"] == "confirm"
    assert leak_of(scan_id) == "open"
    assert (
        server.update_run(scan_id, "nuwber.com", "confirmed", NUWBER)["step"] == "wait"
    )
    assert leak_of(scan_id) == "done"
    server.update_run(scan_id, "www.nuwber.com", "not found")
    assert (status_of(scan_id), leak_of(scan_id)) == ("gone", "closed")
    assert server.get_run(scan_id)["step"] == "wait"


def test_a_leak_waits_until_each_of_its_pages_is_done(scan_id):
    second = NUWBER + "2"
    for page in (NUWBER, second):
        add(scan_id, page)
        remember(scan_id, approved(page).to("sent"))
    server.update_run(scan_id, "nuwber.com", "confirmed", NUWBER)
    assert leak_of(scan_id) == "open"
    server.update_run(scan_id, "nuwber.com", "confirmed", second)
    assert leak_of(scan_id) == "done"


def test_a_wrong_order_is_an_error(scan_id):
    add(scan_id, NUWBER)
    for site, status, page, error in (
        ("nuwber.com", "sent", NUWBER, "cannot become 'sent'"),
        ("nuwber.com", "confirmed", NUWBER, "cannot become 'confirmed'"),
        ("nuwber.com", "sent", "", "cannot become 'sent'"),
        ("nuwber.com", "gone", NUWBER + "9", "add_page first"),
        ("xlek.com", "found", "", "call add_page"),
        ("evil.test", "found", "", "no playbook"),
        ("nuwber.com", "approved", NUWBER, "comes from the user"),
    ):
        with pytest.raises(ValueError, match=error):
            server.update_run(scan_id, site, status, page)
    assert subjects.everyone()[0].optouts == []


def test_a_changed_playbook_needs_a_new_approval(scan_id):
    add(scan_id, NUWBER)
    remember(scan_id, approved().model_copy(update={"playbook": "an older one"}))
    with pytest.raises(ValueError, match="changed after the approval"):
        server.update_run(scan_id, "nuwber.com", "sent", NUWBER)


def test_a_refusal_keeps_the_reason(scan_id):
    all_searched(scan_id)
    add(scan_id, NUWBER)
    remember(scan_id, approved())
    run = server.update_run(
        scan_id, "nuwber.com", "refused", NUWBER, "Not in your state"
    )
    assert (run["step"], run["sites"][0]["reason"]) == ("write", "Not in your state")


def test_a_page_that_the_user_saw_gone_needs_only_one_more_search(scan_id):
    all_searched(scan_id)
    add(scan_id, NUWBER)
    remember(scan_id, approved().to("sent"))
    server.add_page(scan_id, SeenPage(url=NUWBER, gone=True))
    assert status_of(scan_id) == "gone"
    assert server.get_run(scan_id)["step"] == "search"
    assert server.update_run(scan_id, "nuwber.com", "not found")["step"] == "wait"


def said(page=NUWBER, **more):
    batch = {"page": page, "fields": ["page link"], "receivers": ["nuwber.com"]}
    return Approval(**batch | more)


def test_only_what_the_user_approved_can_be_sent(scan_id):
    all_searched(scan_id)
    second = NUWBER + "2"
    add(scan_id, NUWBER)
    add(scan_id, second)
    run = server.approve_batch(scan_id, [said()])
    assert run["step"] == "send" and run["left"] == {"send": 1, "approve": 1}
    server.update_run(scan_id, "nuwber.com", "sent", NUWBER)
    with pytest.raises(ValueError, match="cannot become 'sent'"):
        server.update_run(scan_id, "nuwber.com", "sent", second)
    kept = next(x for x in subjects.everyone()[0].optouts if x.page == NUWBER)
    assert (kept.fields, kept.receivers) == (["page link"], ["nuwber.com"])


@pytest.mark.parametrize(
    "item, error",
    [
        (said(page=NUWBER + "9"), "not in this run"),
        (said(receivers=["evil.test"]), "does not name evil.test"),
        (said(page="https://www.spokeo.com/p/1", fields=["phone"]), "not need: phone"),
        (said(page="https://xlek.com/p/1"), "cannot become 'approved'"),
    ],
)
def test_a_wrong_batch_approves_nothing(scan_id, item, error):
    add(scan_id, NUWBER)
    add(scan_id, "https://www.spokeo.com/p/1")
    # nobody said yet that this page is about the user
    add(scan_id, "https://xlek.com/p/1", mine=False, address="1 Elm St, Troy")
    if "xlek" in item.page:
        item.receivers = ["xlek.com"]
    with pytest.raises(ValueError, match=error):
        server.approve_batch(scan_id, [said(), item])
    assert subjects.everyone()[0].optouts == []


def test_a_batch_names_only_known_fields():
    for wrong in ({"fields": ["ID number"]}, {"fields": []}, {"receivers": []}):
        with pytest.raises(ValueError):
            said(**wrong)


def test_a_site_is_done_when_a_new_search_shows_no_record(scan_id):
    all_searched(scan_id)
    second = NUWBER + "2"
    for page in (NUWBER, second):
        add(scan_id, page)
    server.approve_batch(scan_id, [said(), said(second)])
    server.update_run(scan_id, "nuwber.com", "sent", NUWBER)
    run = server.update_run(scan_id, "nuwber.com", "gone", NUWBER)
    # each record has its own state, and the next one continues
    assert (status_of(scan_id), status_of(scan_id, second)) == ("gone", "approved")
    assert run["left"] == {"send": 1, "search": 1}
    server.update_run(scan_id, "nuwber.com", "found")
    assert leak_of(scan_id) == "open"
    server.update_run(scan_id, "nuwber.com", "sent", second)
    run = server.update_run(scan_id, "nuwber.com", "not found")
    assert (run["step"], status_of(scan_id, second)) == ("wait", "gone")
    assert leak_of(scan_id) == "closed"
