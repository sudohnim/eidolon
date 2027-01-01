"""The server asks the user itself: an agent cannot answer for them."""

import asyncio

import pytest
from mcp.shared.memory import create_connected_server_and_client_session as connect
from mcp.types import ElicitResult

from eidolon.app import runner
from eidolon.core import repository, subjects
from eidolon.core.pages import SeenPage
from eidolon.core.request import ScanRequest
from eidolon.mcp import server

NUWBER = "https://nuwber.com/person/1"
ITEM = {"page": NUWBER, "fields": ["page link"], "receivers": ["nuwber.com"]}
HOME = "12 Oak St, Albany, NY 12207"


@pytest.fixture
def scan_id():
    who = ScanRequest(name="Jane Quackenbush", city="Albany", state="NY")
    scan_id = runner.run_scan(who).scan_id
    page = SeenPage(url=NUWBER, name="Jane Quackenbush", addresses=[HOME])
    server.add_page(scan_id, page)
    return scan_id


def call(name, answer, **arguments):
    """The result of a tool, and the questions that the user got."""
    asked = []

    async def user(context, params):
        asked.append(params.message)
        return ElicitResult(action=answer, content={} if answer == "accept" else None)

    async def run():
        ways = {"elicitation_callback": user} if answer else {}
        async with connect(server.mcp._mcp_server, **ways) as client:
            return await client.call_tool(name, arguments)

    return asyncio.run(run()), asked


def statuses(scan_id):
    state = repository.load(scan_id)
    return state.mine, [p.status for p in subjects.person_of(state).optouts]


CALLS = [
    ("update_plan", {"mine": [NUWBER]}, "about you"),
    ("approve_batch", {"batch": [ITEM]}, "page link. Goes to: nuwber.com"),
    ("add_page", {"page": {"url": NUWBER, "gone": True}}, "Is this page gone?"),
    (
        "add_page",
        {"page": {"url": "https://evil.test/1", "name": "J"}, "link_from_user": True},
        "Did you give this link?",
    ),
    ("update_run", {"site": "nuwber.com", "status": "not found"}, NUWBER),
    ("reveal_credentials", {}, "leaked passwords"),
]


@pytest.mark.parametrize("answer", ["decline", "cancel"])
@pytest.mark.parametrize("name, arguments, text", CALLS)
def test_without_the_yes_of_the_user_nothing_changes(
    scan_id, name, arguments, text, answer
):
    before = statuses(scan_id), repository.load(scan_id).leaks
    result, [asked] = call(name, answer, scan_id=scan_id, **arguments)
    assert result.isError and "did not say yes" in result.content[0].text
    assert text in asked and "Oak" not in asked
    assert (statuses(scan_id), repository.load(scan_id).leaks) == before


def test_the_yes_of_the_user_lets_the_call_go_on(scan_id):
    result, asked = call("update_plan", "accept", scan_id=scan_id, mine=[NUWBER])
    assert not result.isError and len(asked) == 1 and len(result.content) == 1
    call("approve_batch", "accept", scan_id=scan_id, batch=[ITEM])
    assert statuses(scan_id) == ([NUWBER], ["approved"])


def test_a_call_that_decides_nothing_asks_nothing(scan_id):
    for name, arguments in (
        ("get_plan", {}),
        ("update_plan", {"done": []}),
        ("update_run", {"site": "spokeo.com", "status": "not found"}),
        ("add_page", {"page": {"url": NUWBER + "2", "name": "Jane Quackenbush"}}),
    ):
        result, asked = call(name, "decline", scan_id=scan_id, **arguments)
        assert not result.isError and asked == []


@pytest.mark.parametrize("name, arguments, _", CALLS)
def test_a_client_without_questions_cannot_answer_for_the_user(
    scan_id, name, arguments, _
):
    before = statuses(scan_id), repository.load(scan_id).leaks
    result, _ = call(name, None, scan_id=scan_id, **arguments)
    [text] = result.content
    assert result.isError and "cannot show the question" in text.text
    command = "" if name == "reveal_credentials" else f"`eidolon optout {scan_id}`"
    assert command in text.text and ("`eidolon" in text.text) == bool(command)
    assert (statuses(scan_id), repository.load(scan_id).leaks) == before
    assert not call("get_plan", None, scan_id=scan_id)[0].isError


def test_an_answer_about_another_page_has_its_own_command(scan_id):
    said = ["https://github.com/jane"]
    result, _ = call("update_plan", None, scan_id=scan_id, mine=said)
    assert f"`eidolon fix {scan_id}`" in result.content[0].text


def test_the_user_sees_what_a_text_argument_does(scan_id):
    text = f'["{NUWBER}"]'
    _, [asked] = call("update_plan", "accept", scan_id=scan_id, not_mine=text)
    assert f"another person:\n- {NUWBER}" in asked


def test_a_wrong_call_gives_an_error_and_no_question(scan_id):
    wrong = [{**ITEM, "fields": ["ID number"]}]
    result, asked = call("approve_batch", "accept", scan_id=scan_id, batch=wrong)
    assert result.isError and asked == []
    result, asked = call("update_plan", "accept", scan_id="nope", mine=["x"])
    assert result.isError and asked == []


@pytest.mark.parametrize(
    "name, arguments",
    [
        *((name, arguments) for name, arguments, _ in CALLS),
        ("update_plan", {"done": ["x"]}),
        ("update_run", {"site": "nuwber.com", "status": "sent", "page": NUWBER}),
        ("update_run", {"site": "nuwber.com", "status": "confirmed", "page": NUWBER}),
        ("verify_plan", {"authorized_by": "me", "reason": "self"}),
    ],
)
def test_a_run_without_the_user_can_only_search(scan_id, monkeypatch, name, arguments):
    monkeypatch.setenv("EIDOLON_UNATTENDED", "true")
    before = statuses(scan_id), repository.load(scan_id).leaks
    # also when the client would say yes
    result, asked = call(name, "accept", scan_id=scan_id, **arguments)
    assert result.isError and "without the user" in result.content[0].text
    assert asked == []
    assert (statuses(scan_id), repository.load(scan_id).leaks) == before


def test_a_run_without_the_user_records_what_it_finds(scan_id, monkeypatch):
    monkeypatch.setenv("EIDOLON_UNATTENDED", "true")
    page = {"url": "https://www.spokeo.com/p/1", "name": "Jane Quackenbush"}
    for name, arguments in (
        ("get_run", {}),
        ("add_page", {"page": page}),
        ("update_run", {"site": "spokeo.com", "status": "found"}),
        ("update_run", {"site": "radaris.com", "status": "not found"}),
    ):
        result, _ = call(name, "", scan_id=scan_id, **arguments)
        assert not result.isError, result.content[0].text
    assert statuses(scan_id)[1] == ["found", "not found"]
