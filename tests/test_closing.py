"""The paths to a private fact, the plan that breaks them, and the proof."""

import json
from datetime import date, datetime, timedelta, timezone
from itertools import combinations
from types import SimpleNamespace

import pytest
from hypothesis import given
from hypothesis import strategies as st

from eidolon import fix
from eidolon.app import runner
from eidolon.core import repository
from eidolon.core.authorization import Authorization
from eidolon.core.findings import (
    Account,
    Breach,
    BrokerExposure,
    BrokerRecord,
    CorporateRecord,
    Finding,
    GoogleFootprint,
    PersonRecord,
)
from eidolon.core.leaks import NEXT, next_status
from eidolon.core.request import ScanRequest
from eidolon.core.state import SourceResult
from eidolon.core.streets import label
from eidolon.mcp import server
from eidolon.pipeline import paths as search
from eidolon.pipeline.closing import close, due
from eidolon.pipeline.decisions import decision_node
from eidolon.pipeline.intake import intake
from eidolon.pipeline.paths import Fix, cheapest
from eidolon.report.builders import build_report_model
from eidolon.report.markdown import render_markdown

HOME = "12 Oak St, Albany, NY 12207"


@pytest.fixture(autouse=True)
def output(tmp_path, monkeypatch):
    monkeypatch.setenv("RESULTS_OUTPUT_PATH", str(tmp_path))


def account(site, handle="nightowl", links=(), level="confirmed", **profile):
    return Account(
        dedup_key=f"account:{site}",
        platform=site,
        url=f"https://{site.lower()}.com/{handle}",
        confidence=level,
        sources=["maigret"],
        payload={"profile": profile, "links": list(links)},
    )


def broker(level="probable", name="Jane Quackenbush"):
    return BrokerExposure(
        dedup_key="broker:spokeo.com",
        broker="Spokeo",
        domain="spokeo.com",
        opt_out_url="https://www.spokeo.com/optout",
        confidence=level,
        sources=["broker_scan"],
        records=[BrokerRecord(name=name, addresses=[HOME])],
    )


def record(level="confirmed"):
    return PersonRecord(
        dedup_key="voter",
        register_name="Voters",
        person="Jane Quackenbush",
        address=HOME,
        confidence=level,
        sources=["state_registers"],
    )


def scan(*findings, old=None, ran=("maigret", "broker_scan"), failed=(), **target):
    target = target or {"username": "nightowl"}
    request = ScanRequest(**({"hide": ["address"]} | target))
    state = intake(request, run_id="abcd1234")
    results = {n: SourceResult(name=n) for n in ran}
    results |= {n: SourceResult(name=n, status="error") for n in failed}
    state = state.model_copy(update={"findings": list(findings), "results": results})
    return close(state, *((old.paths, old.leaks) if old else ([], [])))


NAMED = {"fullname": "Jane Quackenbush", "location": "Albany, NY"}


def line(path):
    """your username > GitHub (same username) > Spokeo (same name) > the fact"""
    steps = [f"{s.label} ({', '.join(s.why)})" for s in path.steps]
    return " > ".join([path.start, *steps, f"your {path.hide}: {path.shown}"])


def titles(state, status="open"):
    """The changes that close a path."""
    return [x.fix.title for x in state.leaks if x.status == status and x.paths]


def change(state):
    return next(x for x in state.leaks if x.status == "open" and x.paths)


def test_the_path_goes_from_the_username_over_the_name_to_the_address():
    state = scan(account("GitHub", **NAMED), broker())
    assert [line(p) for p in state.paths] == [
        "your username > GitHub (your username) > Spokeo (same name as GitHub, same "
        f"city as GitHub) > your address: {HOME}"
    ]
    assert titles(state) == ["Remove your real name from GitHub"]
    first = state.leaks[0]
    assert first.leak == (
        "A stranger who knows your username can find your home address through GitHub"
    )
    assert [p.text for p in first.proof] == [
        "GitHub (your username)",
        f"Spokeo (same name as GitHub, same city as GitHub) shows your home address: "
        f"{HOME}",
    ]
    assert first.fix.inputs["github"] == ["name"]
    # the page is in the list one time
    pages = [p for x in state.leaks for p in x.pages]
    assert sorted(pages) == ["account:GitHub", "broker:spokeo.com"]


def test_the_first_question_has_the_most_effect():
    pages = [
        account("Chess", level="unverified"),
        account("Flickr", level="unverified", fullname="Rob Roe", location="Rome"),
        account("GitHub", level="unverified", **NAMED),
    ]
    state = scan(*pages, broker())
    [question] = [x for x in state.leaks if len(x.fix.inputs.get("values", [])) > 1]
    assert [v.split("/")[2] for v in question.fix.inputs["values"]] == [
        *("github.com", "flickr.com", "chess.com")
    ]
    assert "GitHub" in question.proof[0].text


def test_a_common_name_hides_the_person():
    page = broker(name="John Smith")
    state = scan(account("GitHub", fullname="John Smith"), page)
    assert state.paths == []


def test_one_word_is_no_name():
    page = account("GitHub", fullname="Janequack", location="Albany, NY")
    assert scan(page, broker(name="Janequack")).paths == []


def test_a_page_that_a_search_for_the_username_finds_is_on_the_path():
    page = account("Keybase", "other", fullname="Jane Quackenbush")
    assert scan(page, hide=["name"], username="nightowl").paths == []
    page.selector = "nightowl"
    assert len(scan(page, hide=["name"], username="nightowl").paths) == 1


def test_a_path_shows_each_home():
    second = "9 Elm St, Troy, NY 12180"
    page = broker()
    page.records[0].addresses.append(second)
    [path] = scan(account("GitHub", **NAMED), page).paths
    assert path.shown == f"{HOME}; {second}"


def test_the_plan_closes_the_longer_way_too():
    links = ["https://gitlab.com/other"]
    first = account("GitHub", links=links, **NAMED)
    second = account("GitLab", "other", **NAMED)
    state = scan(first, second, broker())
    assert titles(state) == ["Ask Spokeo to remove your page"]
    found = search.pages(state, "")
    start = search.start_page(state, state.classifications[0])
    left = [search.without(p, {Fix("edit", first.dedup_key, "name")}) for p in found]
    assert "account:GitLab" in search.reach(start, left)
    assert any(k.startswith("broker") for k in search.reach(start, left))


def test_no_change_closes_a_public_register():
    state = scan(record(), name="Jane Quackenbush", state="NY")
    assert [p.fixable for p in state.paths] == [False]
    [leak] = state.leaks
    assert leak.leak.endswith(
        "can find your home address, and no change closes this path"
    )
    assert leak.fix.skill == "public-record" and leak.pages == ["voter"]


def test_a_leak_shows_the_address_and_cannot_be_closed():
    leak = Breach(
        dedup_key="b",
        title="ParkMobile",
        data_classes=["Physical addresses"],
        confidence="confirmed",
        selector="j@b.com",
    )
    state = scan(leak, email="j@b.com")
    assert [(p.steps[0].label, p.fixable) for p in state.paths] == [
        ("the ParkMobile leak", False)
    ]


def test_a_result_for_the_exact_email_is_sure():
    request = ScanRequest(email="testuser@example.com", hide=["address"])
    state = repository.load(runner.run_scan(request).scan_id)
    ways = {p.steps[-1].label: p.status for p in state.paths}
    assert ways["the domain testuserconsulting.com"] == "open"
    assert ways["a leaked record of your email"] == "open"
    shown = {path for leak in state.leaks for path in leak.paths}
    assert shown == {p.id for p in state.paths}


def test_a_possible_page_gets_no_change_before_the_user_decides():
    target = {"name": "Jane Quackenbush", "city": "Albany", "state": "NY"}
    state = scan(broker("possible"), **target)
    assert [p.status for p in state.paths] == ["undecided"]
    [leak] = state.leaks
    assert leak.status == "undecided" and leak.fix.inputs["values"] == [HOME]
    assert "If yes, a stranger who knows your name and area can find" in leak.leak


def test_a_neighborhood_is_in_the_area_of_the_city():
    entry = record("possible")
    entry.address = "12 Oak St, Astoria, NY 11102"
    entry.payload = {"in_area": True}
    entry.person = "MAI, JANE"
    state = scan(entry, name="Jane Mai", city="New York", state="NY")
    assert [p.steps[0].why for p in state.paths] == [["your name and area"]]


def test_the_area_finds_a_person_with_a_more_common_name():
    entry = record()
    entry.address, entry.person = "12 Oak St, Astoria, NY 11102", "Jane Tran"
    for in_area, found in ((True, 1), (False, 0)):
        entry.payload = {"in_area": in_area}
        state = scan(entry, name="Jane Tran", city="New York", state="NY")
        assert len(state.paths) == found


def test_a_company_at_the_home_address_shows_the_employer():
    company = CorporateRecord(
        dedup_key="company",
        company_name="Quack Labs LLC",
        address=HOME,
        confidence="confirmed",
        sources=["opencorporates"],
    )
    pages = account("GitHub", **NAMED), broker(), company
    state = scan(*pages, hide=["employer"], username="nightowl")
    [path] = state.paths
    assert line(path).endswith("> your employer: quack labs")


def test_a_broker_that_only_names_the_phone_shows_it():
    page = broker()
    page.data_points = ["Phone numbers"]
    pages = account("GitHub", **NAMED), page
    [path] = scan(*pages, hide=["phone"], username="nightowl").paths
    assert line(path).endswith("> your phone: a phone number")


@pytest.mark.parametrize("site", ["GitHub", "GitLab"])
def test_the_link_goes_from_the_page_that_has_it(site):
    to = {"GitHub": "https://gitlab.com/jq", "GitLab": "https://github.com/nightowl"}
    first = account("GitHub", links=[to["GitHub"]] * (site == "GitHub"))
    second = account("GitLab", "jq", links=[to["GitLab"]] * (site == "GitLab"), **NAMED)
    state = scan(first, second, hide=["name"], username="nightowl")
    change_of_link = f"Remove the links to your other pages from {site}"
    assert titles(state) == [change_of_link]
    seen = set()
    while titles(state):
        seen |= {*titles(state)}
        old = answered(state, "accepted")
        state = scan(first, second, old=old, hide=["name"], username="nightowl")
    assert [x for x in seen if "links" in x] == [change_of_link]


def test_an_email_leads_to_the_name_of_a_google_account():
    page = GoogleFootprint(
        dedup_key="google",
        account_name="Jane Quackenbush",
        selector="j@b.com",
        confidence="confirmed",
        sources=["ghunt"],
    )
    state = scan(page, email="j@b.com", hide=["name"])
    assert titles(state) == ["Change the name on your Google account"]


def test_the_address_of_a_domain_leads_to_a_register():
    domain = Finding(
        kind="registered_domain",
        dedup_key="domain:q.com",
        title="q.com",
        selector="j@b.com",
        confidence="confirmed",
        sources=["whoxy"],
        payload={"address": HOME},
    )
    state = scan(domain, record(), email="j@b.com", hide=["name"])
    assert titles(state) == ["Turn on WHOIS privacy for q.com"]


def test_each_person_on_a_broker_page_is_a_page():
    page = broker()
    other = BrokerRecord(name=page.records[0].name, addresses=["1 Elm St, Reno, NV"])
    page.records.insert(0, other)
    [path] = scan(account("GitHub", **NAMED), page).paths
    assert path.shown == HOME


@pytest.mark.parametrize("mine", [True, False])
def test_the_user_decides_on_a_broker_page(mine):
    other = BrokerRecord(name="Jane Quackenbush", addresses=["9 Elm St, Troy, NY"])
    page = broker("possible")
    page.records.append(other)
    key = "mine" if mine else "not_mine"
    state = scan(page).model_copy(update={key: [HOME]})
    found = decision_node(state).findings
    assert [r.addresses[0] for r in found[0].records] == [
        HOME if mine else "9 Elm St, Troy, NY"
    ]
    assert len(found) == 1


def test_a_refused_change_gives_another_way():
    pages = account("GitHub", **NAMED), broker()
    first = scan(*pages)
    first = answered(first, "accepted")
    second = scan(*pages, old=first)
    assert titles(second) and titles(second) != titles(first, "accepted")
    assert titles(second, "accepted") == titles(first, "accepted")


def test_an_account_can_go_when_the_user_refuses_each_edit():
    pages = account("GitHub", **NAMED), record()
    state, skills = scan(*pages), []
    while titles(state):
        skills.append(change(state).fix.skill)
        state = scan(*pages, old=answered(state, "accepted"))
    assert skills == ["profile-cleanup"] * 3 + ["account-delete", "public-record"]


def answered(state, status, days_ago=0):
    leak = change(state).answered(status)
    if days_ago:
        leak.check_on = f"{date.today() - timedelta(days=days_ago)}"
    leaks = [leak if x.id == leak.id else x for x in state.leaks]
    return state.model_copy(update={"leaks": leaks})


def done(state, days_ago=0):
    return answered(state, "done", days_ago)


def test_the_next_scan_proves_the_change():
    first = done(scan(account("GitHub", **NAMED), broker()))
    second = scan(account("GitHub"), broker(), old=first)
    today = date.today().isoformat()
    assert [(p.status, p.closed_on) for p in second.paths] == [("closed", today)]
    assert titles(second, "closed") == ["Remove your real name from GitHub"]
    third = scan(account("GitHub", **NAMED), broker(), old=second)
    assert [(p.status, p.back) for p in third.paths] == [("open", True)]
    assert titles(third) == ["Remove your real name from GitHub"]
    assert change(third).back


def test_a_change_that_did_not_work_opens_again_after_its_check_date():
    pages = account("GitHub", **NAMED), broker()
    early = scan(*pages, old=done(scan(*pages)))
    assert titles(early, "done") and not titles(early)
    late = scan(*pages, old=done(scan(*pages), days_ago=1))
    assert titles(late) and change(late).back


def test_a_page_that_is_gone_is_closed_only_if_its_source_answered():
    page = account("GitHub", **NAMED)
    first = scan(page, username="nightowl", hide=[])
    assert [x.status for x in first.leaks] == ["open"]
    for ran, failed, status in (
        (["maigret"], [], "closed"),
        ([], ["maigret"], "unchecked"),
    ):
        after = scan(old=first, ran=ran, failed=failed, username="nightowl", hide=[])
        assert [x.status for x in after.leaks] == [status]
    back = scan(page, old=after, username="nightowl", hide=[])
    assert [(x.status, x.back) for x in back.leaks] == [("open", False)]


def test_a_failed_source_is_no_proof():
    first = done(scan(account("GitHub", **NAMED), broker()))
    second = scan(
        account("GitHub", **NAMED),
        old=first,
        ran=["maigret"],
        failed=["broker_scan"],
    )
    assert [p.status for p in second.paths] == ["unchecked"]
    assert titles(second, "done") and not titles(second, "closed")


def test_a_failed_source_of_another_page_changes_nothing():
    first = scan(account("GitHub", **NAMED), broker())
    second = scan(account("GitHub"), broker(), old=first, failed=["holehe"])
    assert [p.status for p in second.paths] == ["closed"]


@pytest.mark.parametrize("skipped, status", [([], "closed"), (["me"], "unchecked")])
def test_an_input_that_was_not_searched_is_no_proof(skipped, status):
    page = account("GitHub", **NAMED)
    page.selector = "me"
    first = scan(page, broker())
    second = close(scan(broker()), first.paths, first.leaks, skipped=skipped)
    assert [p.status for p in second.paths] == [status]


def test_a_new_list_without_a_scan_keeps_the_proof():
    pages = account("GitHub", **NAMED), broker()
    old = scan(account("GitHub"), broker(), old=scan(*pages))
    again = close(old, old.paths, old.leaks, scanned=False)
    assert [p.status for p in again.paths] == ["closed"]
    first = scan(*pages)
    assert close(scan(broker()), first.paths, [], scanned=False).paths == []


def test_a_stranger_starts_only_from_what_the_user_said():
    pages = account("GitHub", **NAMED), broker()
    target = {"username": "nightowl", "email": "j@b.com"}
    assert scan(*pages, start_from=["nightowl"], **target).paths
    assert scan(*pages, start_from=["j@b.com"], **target).paths == []


def test_the_setting_that_hides_an_address_on_github():
    page = account("GitHub", email="jane@home.org")
    (leak,) = scan(page, username="nightowl", hide=["email"]).leaks
    assert leak.fix.title == "Remove your email and phone number from GitHub"
    assert leak.fix.inputs["form"] == "https://github.com/settings/emails"


def test_a_start_that_the_scan_does_not_have_is_no_proof():
    first = scan(account("GitHub", **NAMED), broker())
    second = scan(old=first, email="j@b.com")
    assert [p.status for p in second.paths] == ["unchecked"]


def test_a_page_from_an_earlier_scan_is_no_proof():
    pages = account("GitHub", **NAMED), broker()
    first = scan(*pages)
    copied = first.model_copy(update={"carried": {"broker_scan": "2026-01-01"}})
    assert [p.status for p in close(copied, first.paths, first.leaks).paths] == [
        "unchecked"
    ]


def test_a_leak_that_becomes_part_of_a_path_is_not_closed():
    pages = account("GitHub", **NAMED), broker()
    first = scan(*pages, username="nightowl", hide=[])
    assert len(first.leaks) == 2
    second = scan(*pages, old=first)
    assert not [x.leak for x in second.leaks if x.status == "closed"]


def test_a_result_of_another_person_is_not_closed():
    target = {"name": "Jane Quackenbush", "state": "NY"}
    first = scan(record(), **target)
    second = scan(old=first, not_mine=[HOME], ran=["state_registers"], **target)
    assert second.paths == []


def _look(seen, change_state):
    """A second list, in which the results say ``seen`` about the leak."""
    alone = {"username": "nightowl", "hide": []}
    level = "possible" if seen == "unsure" else "confirmed"
    page, on_path = account("GitHub", level=level, **NAMED), seen == "elsewhere"
    first = scan(page, broker()) if on_path else scan(page, **alone)
    old = change_state(change(first) if on_path else first.leaks[0])
    if on_path:
        old = old.model_copy(update={"id": "another change"})
    first = first.model_copy(update={"leaks": [old]})
    if seen in ("shown", "again", "unsure"):
        now = scan(page, old=first, **alone)
    elif seen == "copied":
        now = first.model_copy(update={"carried": {"maigret": "2026-01-01"}})
        now = close(now, [], first.leaks)
    elif seen == "gone":
        now = scan(old=first, **alone)
    elif seen == "unknown":
        now = scan(old=first, ran=[], failed=["maigret"], **alone)
    elif seen in ("covered", "elsewhere"):
        now = scan(page, broker(), old=first)
    elif seen == "a stranger":
        now = first.model_copy(update={"findings": [], "rejected": [page]})
        now = close(now, [], first.leaks)
    else:
        now = close(scan(**alone), [], first.leaks, scanned=False)
    return {x.id: x.status for x in now.leaks}.get(old.id)


@pytest.mark.parametrize("seen", NEXT)
@pytest.mark.parametrize(
    "before", ["open", "undecided", "unchecked", "done", "accepted", "closed"]
)
def test_each_status_changes_as_the_table_says(before, seen):
    def said(leak):
        if before == "done":
            leak = leak.answered("done")
            leak.check_on = (
                f"{date.today() + timedelta(days=-1 if seen == 'again' else 1)}"
            )
        return leak.model_copy(update={"status": before})

    assert _look(seen, said) == next_status(before, seen)


def test_a_page_that_is_less_sure_now_is_not_closed():
    alone = {"username": "nightowl", "hide": []}
    first = scan(account("GitHub", **NAMED), **alone)
    second = scan(account("GitHub", level="possible", **NAMED), old=first, **alone)
    assert [x.status for x in second.leaks] == ["undecided"]


@pytest.mark.parametrize("failed, status", [([], "closed"), (["hibp"], "unchecked")])
def test_a_page_without_its_proof_is_not_closed_if_a_source_failed(failed, status):
    alone = {"username": "nightowl", "hide": []}
    first = scan(account("GitHub", **NAMED), **alone)
    page = account("GitHub", level="unverified")
    second = scan(page, old=first, failed=failed, **alone)
    assert {x.id: x.status for x in second.leaks}[first.leaks[0].id] == status


def test_a_leak_with_a_new_id_is_not_closed():
    target = {"name": "Jane Quackenbush", "state": "NY", "hide": []}
    first = scan(broker(), **target)
    first.leaks[0].id = "the id of an earlier version"
    second = scan(broker(), old=first, **target)
    assert [x.status for x in second.leaks] == ["open"]


def test_a_copy_does_not_say_that_a_change_failed():
    alone = {"username": "nightowl", "hide": []}
    first = scan(account("GitHub", **NAMED), **alone)
    leak = first.leaks[0].answered("done")
    leak.check_on = f"{date.today() - timedelta(days=1)}"
    copied = first.model_copy(update={"carried": {"maigret": "2026-01-01"}})
    (after,) = close(copied, [], [leak]).leaks
    assert (after.status, after.back) == ("done", False)


def clone(name):
    """A site of PeopleConnect: one form covers all of them."""
    domain = f"{name.lower()}.com"
    update = {"dedup_key": f"broker:{domain}", "broker": name, "domain": domain}
    return broker().model_copy(update=update)


@pytest.mark.parametrize(
    "found, more, status",
    [
        ([clone("Intelius"), clone("TruthFinder")], {}, "open"),
        ([clone("TruthFinder")], {}, "open"),
        ([], {}, "closed"),
        ([], {"failed": ["broker_scan"]}, "unchecked"),
        ([], {"ran": ["maigret"]}, "unchecked"),
    ],
)
def test_a_broker_page_closes_only_when_a_new_search_does_not_find_it(
    found, more, status
):
    """The user sent the form, and its waiting time is over."""
    target = {"name": "Jane Quackenbush", "state": "NY", "hide": []}
    first = scan(clone("Intelius"), clone("TruthFinder"), **target)
    leak = first.leaks[0].answered("done")
    assert "Intelius and TruthFinder" in leak.leak and leak.check_on
    leak.check_on = f"{date.today() - timedelta(days=1)}"
    first = first.model_copy(update={"leaks": [leak]})
    (now,) = scan(*found, old=first, **more, **target).leaks
    assert now.status == ("done" if status == "unchecked" else status)
    assert now.back == (status == "open")


def test_a_change_waits_before_the_check():
    state = done(scan(account("GitHub", **NAMED), broker()))
    assert not due(state)
    assert due(done(scan(account("GitHub", **NAMED), broker()), days_ago=1))


def test_one_change_that_breaks_two_paths_is_cheaper():
    a, b, both = (Fix("edit", x, "name") for x in ("a", "b", "both"))
    assert cheapest([{a, both}, {b, both}], set()) == {both}


FIXES = [
    *(Fix("edit", "a", "name"), Fix("edit", "a", "username"), Fix("optout", "b")),
    *(Fix("delete", "a"), Fix("ask", "c"), Fix("whois", "d")),
]


@given(
    st.lists(st.sets(st.sampled_from(FIXES), min_size=1), min_size=1, max_size=5),
    st.sets(st.sampled_from(FIXES), max_size=2),
)
def test_no_other_set_of_changes_is_cheaper(ways, done):
    def cost(chosen):
        return sum(search._cost(f, done) for f in chosen)

    every = [set(c) for n in range(1, 6) for c in combinations(FIXES, n)]
    enough = [c for c in every if all(way & c for way in ways)]
    best = cheapest(ways, done)
    assert all(way & best for way in ways)
    assert cost(best) == min(map(cost, enough))


def test_a_change_that_the_user_made_costs_nothing():
    delete, edit = Fix("delete", "a"), Fix("edit", "a", "name")
    assert cheapest([{delete, edit}], set()) == {edit}
    assert cheapest([{delete, edit}], {delete}) == {delete}


def test_many_separate_paths_are_fast():
    ways = [{Fix(m, str(n)) for m in ("edit", "delete", "ask")} for n in range(60)]
    assert {f.method for f in cheapest(ways, set())} == {"edit"}


def test_the_start_must_be_in_the_scan():
    with pytest.raises(ValueError, match="identifier of the scan"):
        ScanRequest(username="nightowl", start_from=["someone"])
    request = ScanRequest(phone="4155550100", start_from=["(415) 555-0100"])
    assert request.start_from == ["+14155550100"]


@pytest.fixture
def github(monkeypatch):
    """A GitHub account that the program gh reads and changes."""
    user = {"login": "nightowl", "name": "Jane Doe", "bio": None}

    def gh(command, **_):
        for field in command[7::2] if "PATCH" in command else []:
            name, _, value = field.partition("=")
            user[name] = value
        out = user["login"] + "\n" if "--jq" in command else json.dumps(user)
        return SimpleNamespace(returncode=0, stderr="", stdout=out)

    monkeypatch.setattr(fix.subprocess, "run", gh)
    return user


def test_fix_asks_before_each_change(monkeypatch, capsys, github):
    state = scan(account("GitHub", **NAMED), broker())
    answers = iter(["a", "q", "y"])
    monkeypatch.setattr("builtins.input", lambda _: next(answers))
    repository.save(state)
    fix.main(["fix"])
    assert github["name"] == ""
    saved = repository.load("abcd1234")
    assert titles(saved, "done") == ["Remove your real name from GitHub"]
    assert "eidolon verify" in capsys.readouterr().out
    fix.main(["undo"])
    assert github["name"] == "Jane Doe"
    with pytest.raises(SystemExit, match="no change"):
        fix.main(["undo"])


@pytest.mark.parametrize("email, status", [(None, "done"), ("j@b.com", "open")])
def test_fix_clears_a_plain_profile(monkeypatch, capsys, github, email, status):
    """A fact that the tool cannot clear keeps the leak open."""
    page = account(
        "GitHub", location="Albany, NY", **({"email": email} if email else {})
    )
    state = scan(page, username="nightowl", hide=[])
    [leak] = [x for x in state.leaks if x.fix.inputs.get("site") == "GitHub"]
    github["location"] = "Albany, NY"
    asked = []
    answers = iter(["a", "q"])
    monkeypatch.setattr("builtins.input", lambda q: asked.append(q) or next(answers))
    repository.save(state)
    fix.main(["fix"])
    assert github["location"] == ""
    if email:
        assert "[a]pply" not in asked[1]
        assert "Still on the page: your email address. " in capsys.readouterr().out
    else:
        state = repository.load("abcd1234")
    assert {x.id: x.status for x in state.leaks}[leak.id] == status


def test_nothing_changes_when_the_old_values_are_not_saved(monkeypatch, github):
    def full(*_):
        raise OSError("disk full")

    monkeypatch.setattr(repository, "write", full)
    assert not fix._github(["name"]) and github["name"] == "Jane Doe"


def test_fix_shows_the_steps_of_the_site(monkeypatch, capsys):
    target = {"name": "Jane Quackenbush", "state": "NY", "hide": []}
    monkeypatch.setattr("builtins.input", lambda _: "l")
    repository.save(scan(broker(), **target))
    fix.main(["fix"])
    shown = capsys.readouterr().out
    assert "  2. Give an email address, and send the form.\n" in shown
    assert "https://www.spokeo.com/optout" in shown


def test_fix_asks_which_pages_are_about_the_user(monkeypatch, capsys):
    pages = [account(x, level="unverified") for x in ("Chess", "Reddit")]
    state = scan(*pages, hide=[], username="nightowl")
    answers = iter(["7", "2", "q"])
    monkeypatch.setattr("builtins.input", lambda _: next(answers))
    repository.save(state)
    fix.main(["fix"])
    out = capsys.readouterr().out
    assert "1. https://chess.com/nightowl\n  2. https://reddit.com/nightowl" in out
    levels = {f.platform: f.confidence for f in repository.load("abcd1234").findings}
    assert levels == {"Chess": "unverified", "Reddit": "confirmed"}


def test_fix_does_not_choose_between_two_people(monkeypatch):
    for name in ("John Smith", "Mary Jones"):
        runner.run_scan(ScanRequest(name=name, state="CA"))
    monkeypatch.setattr("builtins.input", lambda _: pytest.fail("it asked"))
    with pytest.raises(SystemExit, match="more than one person"):
        fix.main(["fix"])


def test_fix_never_changes_the_github_account_of_somebody_else(monkeypatch):
    state = scan(account("GitHub", **NAMED), broker())
    asked = []

    class Done:
        returncode, stderr, stdout = 0, "", "another\n"

    monkeypatch.setattr(fix.subprocess, "run", lambda *_, **__: Done)
    monkeypatch.setattr("builtins.input", lambda q: asked.append(q) or "q")
    repository.save(state)
    fix.main(["fix"])
    assert "[a]pply" not in asked[0]


def test_a_full_scan_writes_the_plan_and_the_next_one_continues_it():
    john = ScanRequest(name="John Smith", state="CA")
    first = runner.run_scan(john.model_copy(update={"hide": ["address"]}))
    second = runner.verify_scan(first.scan_id, Authorization.unattested())
    state = repository.load(second.scan_id)
    assert state.hide == ["address"]
    assert state.run_id != first.scan_id
    text = render_markdown(build_report_model(state))
    assert "## How to Close the Leaks" in text
    third = runner.run_scan(john)
    assert repository.load(third.scan_id).hide == ["address"]


def test_verify_has_a_new_permission():
    john = ScanRequest(name="John Smith", state="CA", hide=["address"])
    old = datetime(2020, 1, 1, tzinfo=timezone.utc)
    auth = Authorization(operator="op", reason="audit", authorized_at=old)
    first = runner.run_scan(john, auth)
    fix.main(["verify", first.scan_id, "--reason", "check"])
    last = repository.load(repository.list_scans()[0].scan_id)
    assert last.run_id != first.scan_id
    assert (last.authorization.operator, last.authorization.reason) == ("op", "check")
    assert last.authorization.authorized_at > old and last.diff.compared


def test_the_mcp_tools_show_and_change_the_plan():
    first = scan(account("GitHub", **NAMED), broker())
    runner.replan(first)
    first = server.get_plan("abcd1234")["leaks"][0]
    after = server.update_plan("abcd1234", done=[first["id"]])
    assert {x["id"]: x["status"] for x in after["leaks"]}[first["id"]] == "done"
    with pytest.raises(ValueError, match="no leak nope"):
        server.update_plan("abcd1234", done=["nope"])
    server.update_plan("abcd1234", not_mine=[HOME])
    after = repository.load("abcd1234")
    assert after.paths == [] and titles(after) == []
    with pytest.raises(FileNotFoundError):
        server.get_plan("missing")


def test_a_private_fact_that_no_page_leads_to_gets_an_answer():
    text = "We found no way from nightowl to your address"
    safe, known = scan(account("GitHub", **NAMED)), scan(account("GitHub"), broker())
    found = scan(account("GitHub", **NAMED), broker())
    for state, says in ((safe, True), (known, True), (found, False)):
        assert (text in render_markdown(build_report_model(state))) == says
        repository.save(state)
        assert (server.get_plan("abcd1234").get("no_way") == text) == says
    same = scan(username=None, email="jane@b.com", hide=["email"])
    repository.save(same)
    assert "no_way" not in server.get_plan("abcd1234")


def test_an_answer_about_a_person_takes_no_id():
    state = scan(broker("possible"))
    repository.save(state)
    [leak] = state.leaks
    with pytest.raises(ValueError, match=f"{leak.id} is a leak: give its values"):
        server.update_plan("abcd1234", mine=[leak.id])


@pytest.mark.parametrize("status", ["undecided", "closed"])
def test_a_leak_that_takes_no_answer_gives_an_error(status):
    state = scan(broker("possible"))
    repository.save(
        state.model_copy(
            update={
                "leaks": [x.model_copy(update={"status": status}) for x in state.leaks]
            }
        )
    )
    [leak] = state.leaks
    with pytest.raises(ValueError, match=f"{leak.id} is {status}"):
        server.update_plan("abcd1234", not_wanted=[leak.id])
    assert repository.load("abcd1234").leaks[0].status == status


def test_the_plan_has_only_what_a_client_needs():
    runner.replan(scan(account("GitHub", **NAMED), broker()))
    first, second = server.get_plan("abcd1234")["leaks"]
    assert first == {
        "id": first["id"],
        "leak": "A stranger who knows your username can find your home address through "
        "GitHub",
        "proof": [
            {"text": "GitHub (your username)", "url": "https://github.com/nightowl"},
            {
                "text": "Spokeo (same name as GitHub, same city as GitHub) shows your "
                f"home address: {label(HOME)}"
            },
        ],
        "is_it_you": "confirmed",
        "status": "open",
        "severity": "high",
        "fix": {
            "skill": "profile-cleanup",
            "title": "Remove your real name from GitHub",
            "inputs": {
                "site": "GitHub",
                "page": "https://github.com/nightowl",
                "github": ["name"],
                "facts": ["name"],
            },
            "done_by": "the agent, after the OK of the user",
        },
        "back": False,
    }
    assert second["fix"]["skill"] == "broker-optout"


def test_each_answer_can_change():
    runner.replan(scan(account("GitHub", **NAMED), broker()))
    first = server.get_plan("abcd1234")["leaks"][0]["id"]

    def after(**said):
        leaks = server.update_plan("abcd1234", **said)["leaks"]
        return {x["id"]: x["status"] for x in leaks}

    for key, status in (
        ("done", "done"),
        ("not_wanted", "accepted"),
        ("open_again", "open"),
        ("done", "done"),
    ):
        assert after(**{key: [first]})[first] == status
    before = after()
    assert len(after(not_mine=[HOME])) < len(before)
    assert after(mine=[HOME]) == before


def test_the_command_and_the_mcp_tool_show_the_same_leaks(monkeypatch, capsys):
    runner.replan(scan(account("GitHub", **NAMED), broker(), account("Chess")))
    monkeypatch.setattr("builtins.input", lambda _: "l")
    fix.main(["fix", "abcd1234"])
    out = capsys.readouterr().out
    leaks = server.get_plan("abcd1234")["leaks"]
    assert len(leaks) == 3
    for leak in leaks:
        assert f"\n{leak['leak']}." in out and leak["fix"]["title"] in out


def test_fix_can_change_an_answer(monkeypatch):
    first = runner.replan(scan(broker(), hide=[], username="nightowl"))
    runner.answer(first, [first.leaks[0].id], "accepted")
    monkeypatch.setattr("builtins.input", lambda _: pytest.fail("it asked"))
    fix.main(["fix", "abcd1234"])
    monkeypatch.setattr("builtins.input", lambda _: "r")
    fix.main(["fix", "abcd1234", "--all"])
    assert repository.load("abcd1234").leaks[0].status == "open"
