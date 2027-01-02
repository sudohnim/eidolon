"""The emails to the companies that sell data: one each, and only after the OK."""

from datetime import date, timedelta

import pytest

from eidolon.app import letters, optouts
from eidolon.app.optouts import SiteResult
from eidolon.app.runner import state_of
from eidolon.core import people
from eidolon.core.optout import OptOut
from eidolon.mcp import questions, server
from tests import invented

YES = {"reads_mail": "Yes", "letters": "Yes"}


@pytest.fixture
def person():
    """All sites are searched, so only the emails are left."""
    one = invented.tell().id
    _change(one, **YES)
    _search_all(one)
    return one


def _change(person, **details):
    with people.edit(person) as one:
        one.details = one.details.model_copy(update=details)


def _search_all(person):
    while "search" in (run := server.next_step(person)).get("left", {}):
        todo = optouts._todo(state_of(person))
        done = [p.to("not found") for s in ("search", "list") for p in todo[s]]
        with people.edit(person) as one:
            one.add(people.Person(optouts=done))
    return run


def _say(person, yes):
    state = state_of(person)
    assert [x["step"] for x in optouts.to_answer(state)] == ["letters"]
    optouts.answer(state, {("letters", "letters"): yes})


def test_each_company_gets_one_email_with_the_name_and_the_state(person, monkeypatch):
    assert server.next_step(person)["step"] == "approve"
    _say(person, True)
    sent, days, one = [], 1, people.load(person).details
    while True:
        run = server.next_step(person)
        if run["step"] != "letters":
            if not letters._left(people.load(person)):
                break
            # the rest goes on another day
            days += 1
            with people.edit(person) as known:
                for x in known.letters.values():
                    x.on -= timedelta(days=1)
            continue
        text = run["letter"]
        assert one.name in text and one.state in text and "{" not in text
        for value in (one.email, one.phone, one.address, one.zip, one.birth_date):
            assert not value or value not in text
        sent += [x["write_to"] for x in run["sites"]]
        said = [SiteResult(site=x["site"], status="sent") for x in run["sites"]]
        assert "errors" not in server.record(said, person)
    assert len(sent) == len({*sent}) == len(letters._companies())
    assert days == -(-len(sent) // letters.ONE_DAY)
    assert f"{len(sent)} sent, 0 left" in server.status(person)


def test_the_user_sees_the_email_and_the_number_before_the_ok(person):
    rows = optouts.to_answer(state_of(person))
    known = people.load(person)
    asked = questions.about_pages(known, rows, lambda x: x, {})
    [(title, about)] = [
        (x.title, x.description) for x in asked.form.model_fields.values()
    ]
    assert f"{len(letters._companies())} companies" in title
    assert letters.letter(known) in about and letters.FILE in about
    assert questions.said_of(rows, asked.form(page_0=True)) == {
        ("letters", "letters"): True
    }


@pytest.mark.parametrize("answer", [False, None])
def test_without_a_yes_the_box_goes_off(person, answer):
    _say(person, answer)
    assert people.load(person).details.letters == "No"
    assert server.next_step(person)["step"] not in ("letters", "approve")


@pytest.mark.parametrize(
    "details, said, why",
    [
        ({"letters": "No"}, "This is me", ""),
        ({"reads_mail": "No"}, "This is me", "mailbox"),
        ({"state": "CA"}, "This is me", "California"),
        ({"email": ""}, "This is me", "email address"),
        ({}, "This person agreed", "only for yourself"),
    ],
)
def test_nobody_gets_an_email_if_it_is_not_possible(person, details, said, why):
    _say(person, True)
    _change(person, **details)
    people.allow(person, people.Consent(said=said))
    one = people.load(person)
    assert letters.due(one) == letters.question(one) == []
    assert why in letters.progress(one)
    assert not letters.record(one, letters._companies()[0]["domain"], "sent")


def test_a_new_table_needs_a_new_ok(person, monkeypatch):
    _say(person, True)
    table = letters.load_data(letters.FILE) | {"day": f"{date.max}"}
    monkeypatch.setattr(letters, "load_data", lambda _: table)
    assert server.next_step(person)["step"] == "approve"


def test_an_agent_without_a_mail_tool_stops_the_emails(person):
    _say(person, True)
    site = server.next_step(person)["sites"][0]["site"]
    run = server.record([SiteResult(site=site, status="needs user")], person)
    assert run["step"] != "letters" and not people.load(person).letters


def test_a_run_without_the_user_sends_no_email(person, monkeypatch):
    _say(person, True)
    monkeypatch.setenv("EIDOLON_UNATTENDED", "true")
    assert server.next_step(person)["step"] != "letters"


def test_the_agent_sends_the_request_of_a_site_by_email(person):
    _change(person, letters="No")
    page = OptOut(site="superpages.com", page="https://superpages.com/p/1")
    with people.edit(person) as one:
        one.add(people.Person(optouts=[page.model_copy(update={"status": "approved"})]))
    run = server.next_step(person)
    assert run["step"] == "send" and "user" not in run["sites"][0]
    assert run["sites"][0]["request"].startswith("To: dpo@thryv.com\n")
    _change(person, reads_mail="No")
    assert server.next_step(person)["step"] == "list"
