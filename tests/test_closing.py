"""The paths to a private fact, the plan that breaks them, and the proof."""

import json
from datetime import date, datetime, timedelta, timezone
from types import SimpleNamespace

import pytest

from eidolon import fix
from eidolon.core import repository, runner
from eidolon.core.authorization import Authorization
from eidolon.core.findings import (
    Account,
    Breach,
    BrokerExposure,
    BrokerRecord,
    PersonRecord,
)
from eidolon.core.request import ScanRequest
from eidolon.core.state import SourceResult
from eidolon.mcp import server
from eidolon.pipeline import paths as search
from eidolon.pipeline.closing import close, due, mark, path_line, undecided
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
    return close(state, *((old.paths, old.actions) if old else ([], [])))


NAMED = {"fullname": "Jane Quackenbush", "location": "Albany, NY"}


def titles(state, status="open"):
    return [a.title for a in state.actions if a.status == status]


def test_the_path_goes_from_the_username_over_the_name_to_the_address():
    state = scan(account("GitHub", **NAMED), broker())
    assert [path_line(p) for p in state.paths] == [
        "your username > GitHub (your username) > Spokeo (same name as GitHub, same "
        f"city as GitHub) > your address: {HOME}"
    ]
    assert titles(state) == ["Remove your real name from GitHub"]


def test_a_common_name_hides_the_person():
    page = broker(name="John Smith")
    state = scan(account("GitHub", fullname="John Smith"), page)
    assert state.paths == []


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
    assert state.actions == []
    assert "Paths That No Change Closes" in render_markdown(build_report_model(state))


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


def test_a_possible_page_gets_no_change_before_the_user_decides():
    target = {"name": "Jane Quackenbush", "city": "Albany", "state": "NY"}
    state = scan(broker("possible"), **target)
    assert [p.status for p in state.paths] == ["undecided"]
    assert state.actions == []
    assert [value for _, value in undecided(state)] == [HOME]


def test_a_neighborhood_is_in_the_area_of_the_city():
    entry = record("possible")
    entry.address = "12 Oak St, Astoria, NY 11102"
    entry.payload = {"in_area": True}
    entry.person = "MAI, JANE"
    state = scan(entry, name="Jane Mai", city="New York", state="NY")
    assert [p.steps[0].why for p in state.paths] == [["your name and area"]]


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
    first.actions = [mark(first.actions[0], "skipped")]
    second = scan(*pages, old=first)
    assert titles(second) and titles(second) != titles(first, "skipped")
    assert titles(second, "skipped") == titles(first, "skipped")


def done(state):
    state.actions = [mark(a, "done") for a in state.actions]
    return state


def test_the_next_scan_proves_the_change():
    first = done(scan(account("GitHub", **NAMED), broker()))
    second = scan(account("GitHub"), broker(), old=first)
    assert [p.status for p in second.paths] == ["closed"]
    assert titles(second, "proven") == ["Remove your real name from GitHub"]
    third = scan(account("GitHub", **NAMED), broker(), old=second)
    assert [(p.status, p.back) for p in third.paths] == [("open", True)]
    assert titles(third) == ["Remove your real name from GitHub"]


def test_a_failed_source_is_no_proof():
    first = done(scan(account("GitHub", **NAMED), broker()))
    second = scan(
        account("GitHub", **NAMED),
        old=first,
        ran=["maigret"],
        failed=["broker_scan"],
    )
    assert [p.status for p in second.paths] == ["unchecked"]
    assert titles(second, "done") and not titles(second, "proven")


def test_a_start_that_the_scan_does_not_have_is_no_proof():
    first = scan(account("GitHub", **NAMED), broker())
    second = scan(old=first, email="j@b.com")
    assert [p.status for p in second.paths] == ["unchecked"]


def test_a_result_of_another_person_is_not_closed():
    target = {"name": "Jane Quackenbush", "state": "NY"}
    first = scan(record(), **target)
    second = scan(old=first, not_mine=[HOME], ran=["state_registers"], **target)
    assert second.paths == []


def test_a_change_waits_before_the_check():
    state = done(scan(account("GitHub", **NAMED), broker()))
    assert not due(state)
    state.actions[0].check_on = (date.today() - timedelta(days=1)).isoformat()
    assert due(state)


def test_one_change_that_breaks_two_paths_is_cheaper():
    a, b, both = (Fix("edit", x, "name") for x in ("a", "b", "both"))
    assert cheapest([{a, both}, {b, both}], set()) == {both}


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
    answers = iter(["a", "y"])
    monkeypatch.setattr("builtins.input", lambda _: next(answers))
    fix._fix(state)
    assert github["name"] == ""
    saved = repository.load("abcd1234")
    assert [a.status for a in saved.actions] == ["done"]
    assert "eidolon verify" in capsys.readouterr().out
    fix.main(["undo"])
    assert github["name"] == "Jane Doe"
    with pytest.raises(SystemExit, match="no change"):
        fix.main(["undo"])


def test_nothing_changes_when_the_old_values_are_not_saved(monkeypatch, github):
    state = scan(account("GitHub", **NAMED), broker())

    def full(*_):
        raise OSError("disk full")

    monkeypatch.setattr(repository, "write", full)
    assert not fix._github(state.actions[0]) and github["name"] == "Jane Doe"


def test_fix_does_not_choose_between_two_people(monkeypatch):
    for name in ("John Smith", "Mary Jones"):
        runner.run_scan(ScanRequest(name=name, state="CA", hide=["address"]))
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
    fix._fix(state)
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
    plan = server.get_plan("abcd1234")
    change = plan["changes"][0]["id"]
    after = server.update_plan("abcd1234", done=[change])
    assert after["changes"][0]["status"] == "done"
    with pytest.raises(ValueError, match="no change 'nope'"):
        server.update_plan("abcd1234", done=["nope"])
    after = server.update_plan("abcd1234", not_mine=[HOME])
    assert after["paths"] == []
    with pytest.raises(FileNotFoundError):
        server.get_plan("missing")
