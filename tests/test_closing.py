"""The list of leaks, the answers of the user, and the proof of a change."""

import json
from datetime import date, timedelta
from types import SimpleNamespace

import pytest

from eidolon import fix
from eidolon.app import runner
from eidolon.core import repository
from eidolon.core.findings import (
    Account,
    BrokerExposure,
    BrokerRecord,
    PersonRecord,
)
from eidolon.core.leaks import NEXT, next_status
from eidolon.core.request import ScanRequest
from eidolon.core.state import SourceResult
from eidolon.mcp import server
from eidolon.pipeline.closing import close, due
from eidolon.pipeline.decisions import decision_node
from eidolon.pipeline.steps import save_node
from eidolon.report.builders import build_report_model
from eidolon.report.markdown import render_markdown
from tests.invented import decide, intake, scan_person, shown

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
        sources=["browser"],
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
    state = intake(ScanRequest(**target))
    results = {n: SourceResult(name=n) for n in ran}
    results |= {n: SourceResult(name=n, status="error") for n in failed}
    state = state.model_copy(update={"findings": list(findings), "results": results})
    return close(state, old.leaks if old else [])


NAMED = {"fullname": "Jane Quackenbush", "location": "Albany, NY"}


def titles(state, status="open"):
    return [x.fix.title for x in state.leaks if x.status == status]


def change(state):
    return next(x for x in state.leaks if x.status == "open")


def test_the_first_question_has_the_most_effect():
    pages = [
        account("Chess", level="unverified"),
        account("Flickr", level="unverified", fullname="Rob Roe"),
        account("GitHub", level="unverified", **NAMED),
    ]
    state = scan(*pages)
    [question] = [x for x in state.leaks if len(x.fix.inputs.get("values", [])) > 1]
    assert [v.split("/")[2] for v in question.fix.inputs["values"]] == [
        *("github.com", "flickr.com", "chess.com")
    ]
    assert "GitHub" in question.proof[0].text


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


def answered(state, status, days_ago=0):
    leak = change(state).answered(status)
    if days_ago:
        leak.check_on = f"{date.today() - timedelta(days=days_ago)}"
    leaks = [leak if x.id == leak.id else x for x in state.leaks]
    return state.model_copy(update={"leaks": leaks})


def done(state, days_ago=0):
    return answered(state, "done", days_ago)


def test_the_next_scan_proves_the_change():
    first = done(scan(account("GitHub", **NAMED)))
    second = scan(account("GitHub"), old=first)
    assert titles(second, "closed") == [
        "Remove the real name and the place from GitHub"
    ]
    [closed] = [x for x in second.leaks if x.status == "closed"]
    assert closed.closed_on == date.today().isoformat()
    third = scan(account("GitHub", **NAMED), old=second)
    assert titles(third) == ["Remove the real name and the place from GitHub"]
    assert change(third).back


def test_a_change_that_did_not_work_opens_again_after_its_check_date():
    pages = [account("GitHub", **NAMED)]
    early = scan(*pages, old=done(scan(*pages)))
    assert titles(early, "done") and not titles(early)
    late = scan(*pages, old=done(scan(*pages), days_ago=1))
    assert titles(late) and change(late).back


def test_a_page_that_is_gone_is_closed_only_if_its_source_answered():
    page = account("GitHub", **NAMED)
    first = scan(page, username="nightowl")
    assert [x.status for x in first.leaks] == ["open"]
    for ran, failed, status in (
        (["maigret"], [], "closed"),
        ([], ["maigret"], "unchecked"),
    ):
        after = scan(old=first, ran=ran, failed=failed, username="nightowl")
        assert [x.status for x in after.leaks] == [status]
    back = scan(page, old=after, username="nightowl")
    assert [(x.status, x.back) for x in back.leaks] == [("open", False)]


def test_a_failed_source_is_no_proof():
    first = done(scan(account("GitHub", **NAMED)))
    second = scan(old=first, ran=[], failed=["maigret"])
    assert [x.status for x in second.leaks] == ["done"]


@pytest.mark.parametrize("skipped, status", [([], "closed"), (["me"], "unchecked")])
def test_an_input_that_was_not_searched_is_no_proof(skipped, status):
    page = account("GitHub", **NAMED)
    page.selector = "me"
    second = close(scan(), scan(page).leaks, skipped=skipped)
    assert [x.status for x in second.leaks] == [status]


def test_a_new_list_without_a_scan_keeps_the_proof():
    old = scan(old=scan(account("GitHub", **NAMED)))
    again = close(old, old.leaks, scanned=False)
    assert [x.status for x in again.leaks] == ["closed"]


def test_the_setting_that_hides_an_address_on_github():
    page = account("GitHub", email="jane@home.org")
    (leak,) = scan(page, username="nightowl").leaks
    assert leak.fix.title == "Remove the email address from GitHub"
    assert leak.fix.inputs["form"] == "https://github.com/settings/emails"
    assert "Keep my email addresses private" in leak.fix.how


def test_a_page_from_an_earlier_scan_is_no_proof():
    first = scan(account("GitHub", **NAMED))
    copied = first.model_copy(update={"carried": {"maigret": "2026-01-01"}})
    assert [x.status for x in close(copied, first.leaks).leaks] == ["unchecked"]


def _look(seen, change_state):
    """A second list, in which the results say ``seen`` about the leak."""
    alone = {"username": "nightowl"}
    level = "possible" if seen == "unsure" else "confirmed"
    page = account("GitHub", level=level, **NAMED)
    first = scan(page, **alone)
    old = change_state(first.leaks[0])
    if seen == "covered":
        old = old.model_copy(update={"id": "another change"})
    first = first.model_copy(update={"leaks": [old]})
    if seen in ("shown", "again", "unsure"):
        now = scan(page, old=first, **alone)
    elif seen == "copied":
        now = first.model_copy(update={"carried": {"maigret": "2026-01-01"}})
        now = close(now, first.leaks)
    elif seen == "gone":
        now = scan(old=first, **alone)
    elif seen == "unknown":
        now = scan(old=first, ran=[], failed=["maigret"], **alone)
    elif seen == "covered":
        now = scan(page, old=first, **alone)
    elif seen == "a stranger":
        now = first.model_copy(update={"findings": [], "rejected": [page]})
        now = close(now, first.leaks)
    else:
        now = close(scan(**alone), first.leaks, scanned=False)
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
    alone = {"username": "nightowl"}
    first = scan(account("GitHub", **NAMED), **alone)
    second = scan(account("GitHub", level="possible", **NAMED), old=first, **alone)
    assert [x.status for x in second.leaks] == ["undecided"]


@pytest.mark.parametrize("failed, status", [([], "closed"), (["hibp"], "unchecked")])
def test_a_page_without_its_proof_is_not_closed_if_a_source_failed(failed, status):
    alone = {"username": "nightowl"}
    first = scan(account("GitHub", **NAMED), **alone)
    page = account("GitHub", level="unverified")
    second = scan(page, old=first, failed=failed, **alone)
    assert {x.id: x.status for x in second.leaks}[first.leaks[0].id] == status


def test_a_leak_with_a_new_id_is_not_closed():
    alone = {"username": "nightowl"}
    first = scan(account("GitHub", **NAMED), **alone)
    first.leaks[0].id = "the id of an earlier version"
    second = scan(account("GitHub", **NAMED), old=first, **alone)
    assert [x.status for x in second.leaks] == ["open"]


def test_a_copy_does_not_say_that_a_change_failed():
    alone = {"username": "nightowl"}
    first = scan(account("GitHub", **NAMED), **alone)
    leak = first.leaks[0].answered("done")
    leak.check_on = f"{date.today() - timedelta(days=1)}"
    copied = first.model_copy(update={"carried": {"maigret": "2026-01-01"}})
    (after,) = close(copied, [leak]).leaks
    assert (after.status, after.back) == ("done", False)


@pytest.mark.parametrize(
    "found, more, status",
    [
        (["Chess", "Flickr"], {}, "open"),
        (["Flickr"], {}, "open"),
        ([], {}, "closed"),
        ([], {"failed": ["maigret"]}, "unchecked"),
        ([], {"ran": ["broker_scan"]}, "unchecked"),
    ],
)
def test_a_leak_of_several_pages_closes_only_when_a_new_search_finds_none(
    found, more, status
):
    """The user made the change, and its waiting time is over."""
    target = {"username": "nightowl"}
    first = scan(account("Chess"), account("Flickr"), **target)
    leak = first.leaks[0].answered("done")
    assert "Chess and Flickr" in leak.leak and leak.check_on
    leak.check_on = f"{date.today() - timedelta(days=1)}"
    first = first.model_copy(update={"leaks": [leak]})
    (now,) = scan(*map(account, found), old=first, **more, **target).leaks
    assert now.status == ("done" if status == "unchecked" else status)
    assert now.back == (status == "open")


def test_a_change_waits_before_the_check():
    state = done(scan(account("GitHub", **NAMED), broker()))
    assert not due(state)
    assert due(done(scan(account("GitHub", **NAMED), broker()), days_ago=1))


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
    answers = iter(["a", "y"])
    monkeypatch.setattr("builtins.input", lambda _: next(answers))
    repository.save(state)
    fix.main(["fix"])
    assert github["name"] == ""
    saved = runner.plan_of()
    assert titles(saved, "done") == ["Remove the real name and the place from GitHub"]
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
    state = scan(page, username="nightowl")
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
        assert "Still on the page: the email address. " in capsys.readouterr().out
    else:
        state = runner.plan_of()
    assert {x.id: x.status for x in state.leaks}[leak.id] == status


def test_nothing_changes_when_the_old_values_are_not_saved(monkeypatch, github):
    def full(*_):
        raise OSError("disk full")

    monkeypatch.setattr(repository, "write", full)
    assert not fix._github("abcd1234", ["name"]) and github["name"] == "Jane Doe"


def test_fix_names_the_command_for_the_pages_of_the_sites(monkeypatch, capsys):
    target = {"name": "Jane Quackenbush", "state": "NY"}
    monkeypatch.setattr("builtins.input", lambda _: pytest.fail("it asked"))
    repository.save(scan(broker("confirmed"), **target))
    fix.main(["fix"])
    shown = capsys.readouterr().out
    assert "PAGES ON PEOPLE-SEARCH SITES: 1 ready\n" in shown
    assert "'eidolon optout'" in shown


def test_fix_asks_which_pages_are_about_the_user(monkeypatch, capsys):
    pages = [account(x, level="unverified") for x in ("Chess", "Reddit")]
    state = scan(*pages, username="nightowl")
    answers = iter(["7", "2", "q"])
    monkeypatch.setattr("builtins.input", lambda _: next(answers))
    repository.save(state)
    fix.main(["fix"])
    out = capsys.readouterr().out
    assert "1. https://chess.com/nightowl\n  2. https://reddit.com/nightowl" in out
    levels = {f.platform: f.confidence for f in runner.plan_of().findings}
    assert levels == {"Chess": "unverified", "Reddit": "confirmed"}


def test_fix_does_not_choose_between_two_people(monkeypatch):
    for name in ("John Smith", "Mary Jones"):
        scan_person(ScanRequest(name=name, state="CA"))
    monkeypatch.setattr("builtins.input", lambda _: pytest.fail("it asked"))
    with pytest.raises(SystemExit, match="name the person"):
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
    first = scan_person(john)
    state = runner.scan_person(first.person)
    assert len(repository.scans(first.person)) == 2
    text = render_markdown(build_report_model(state))
    assert "## How to Close the Leaks" in text
    assert scan_person(john).person == first.person


def test_verify_scans_again_and_asks_nothing(monkeypatch):
    first = scan_person(ScanRequest(name="John Smith", state="CA"))
    monkeypatch.setattr("builtins.input", lambda _: pytest.fail("it asked"))
    fix.main(["verify"])
    last = runner.plan_of()
    assert last.diff.compared and len(repository.scans(first.person)) == 2


def test_the_mcp_tools_show_and_change_the_plan():
    first = scan(account("GitHub", **NAMED), broker())
    save_node(first)
    first = runner.state_of().leaks[0].id
    after = server.record(leaks={first: "done", "nope": "done"})
    assert after["changed"] == [f"{first}: done"]
    assert after["errors"] == ["no leak nope in this scan"]
    assert server.get_steps(first)["leak"]["status"] == "done"
    assert "a new scan can prove 1 change." in server.status()
    with pytest.raises(ValueError, match="^no leak nope in this scan$"):
        server.record(leaks={"nope": "done"})
    with pytest.raises(ValueError, match="give sites, leaks or both"):
        server.record()
    decide(not_mine=["https://github.com/nightowl"])
    assert runner.plan_of().leaks == []
    with pytest.raises(ValueError, match="no person 'missing'"):
        server.next_step("missing")


def test_an_answer_about_a_person_takes_no_id():
    state = scan(account("GitHub", level="possible", **NAMED))
    repository.save(state)
    [leak] = state.leaks
    with pytest.raises(ValueError, match=f"{leak.id} is a leak: give its values"):
        decide(mine=[leak.id])


@pytest.mark.parametrize("status", ["undecided", "closed"])
def test_a_leak_that_takes_no_answer_gives_an_error(status):
    state = scan(account("GitHub", level="possible", **NAMED))
    repository.save(
        state.model_copy(
            update={
                "leaks": [x.model_copy(update={"status": status}) for x in state.leaks]
            }
        )
    )
    [leak] = state.leaks
    with pytest.raises(ValueError, match=f"{leak.id} is {status}"):
        server.record(leaks={leak.id: "not wanted"})
    assert runner.plan_of().leaks[0].status == status


def test_the_plan_has_only_what_a_client_needs():
    save_node(scan(account("GitHub", **NAMED), broker("confirmed")))
    assert shown() == {"ready": 1}
    [first] = runner.state_of().leaks
    shows = "GitHub shows the real name (Jane Quackenbush) and the place "
    shows += "(Albany, NY)"
    assert server.get_steps(first.id)["leak"] == {
        "id": first.id,
        "leak": shows,
        "harm": "A stranger can join these facts with other pages, and learn more",
        "proof": [
            {
                "text": shows,
                "url": "https://github.com/nightowl",
            }
        ],
        "is_it_you": "confirmed",
        "status": "open",
        "severity": "medium",
        "fix": {
            "skill": "profile-cleanup",
            "title": "Remove the real name and the place from GitHub",
            "inputs": {
                "site": "GitHub",
                "page": "https://github.com/nightowl",
                "facts": ["name: Jane Quackenbush", "place: Albany, NY"],
                "github": ["name", "location"],
            },
            "done_by": "the agent, after the OK of the user",
        },
        "back": False,
    }


def test_each_answer_can_change():
    save_node(scan(account("GitHub", **NAMED), broker()))
    first = runner.state_of().leaks[0].id
    for said, status in (
        ("done", "done"),
        ("not wanted", "accepted"),
        ("open", "open"),
        ("done", "done"),
    ):
        server.record(leaks={first: said})
        assert {x.id: x.status for x in runner.state_of().leaks}[first] == status
    page = "https://github.com/nightowl"
    decide(not_mine=[page])
    assert runner.plan_of().leaks == []
    decide(mine=[page])
    assert len(runner.plan_of().leaks) == 1


def test_the_command_and_the_mcp_tool_show_the_same_leaks(monkeypatch, capsys):
    save_node(scan(account("GitHub", **NAMED), broker(), account("Chess")))
    monkeypatch.setattr("builtins.input", lambda _: "l")
    fix.main(["fix"])
    out = capsys.readouterr().out
    leaks, page = runner.state_of().leaks, server.status()
    assert len(leaks) == 2
    for leak in leaks:
        assert f"\n{leak.leak}." in out and leak.fix.title in out
        assert f"| {leak.leak} | {leak.fix.title} | {leak.id} |" in page


def test_fix_can_change_an_answer(monkeypatch):
    page = account("GitHub", **NAMED)
    first = save_node(scan(page, username="nightowl"))
    runner.answer(first, [first.leaks[0].id], "accepted")
    monkeypatch.setattr("builtins.input", lambda _: pytest.fail("it asked"))
    fix.main(["fix"])
    monkeypatch.setattr("builtins.input", lambda _: "r")
    fix.main(["fix", "--all"])
    assert runner.plan_of().leaks[0].status == "open"


def test_a_result_of_a_removed_source_leaves_the_list():
    first = scan(account("GitHub", **NAMED))
    both, gone = (
        first.leaks[0].model_copy(update={"id": x, "pages": [x], "sources": sources})
        for x, sources in (("a", ["maigret", "sec"]), ("b", ["sec"]))
    )
    left = close(scan(), [both, gone]).leaks
    assert [(x.id, x.status) for x in left] == [("a", "closed")]
