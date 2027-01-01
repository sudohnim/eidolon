"""The server asks the user itself: an agent cannot answer for them."""

import asyncio
import json

import pytest
from mcp.shared.memory import create_connected_server_and_client_session as connect
from mcp.types import ElicitResult

from eidolon.app import optouts, runner
from eidolon.app.optouts import SiteResult
from eidolon.core import repository, subjects
from eidolon.core.pages import SeenPage
from eidolon.core.request import ScanRequest
from eidolon.mcp import server
from eidolon.pipeline.look import site_links

NUWBER = "https://nuwber.com/person/1"
HOME = "12 Oak St, Albany, NY 12207"


@pytest.fixture
def scan_id():
    who = ScanRequest(name="Jane Quackenbush", city="Albany", state="NY")
    scan_id = runner.run_scan(who).scan_id
    page = SeenPage(url=NUWBER, name="Jane Quackenbush", addresses=[HOME])
    server.add_page(scan_id, page)
    return scan_id


def call(name, answer, said=None, **arguments):
    """The result of a tool, and the questions that the user got. Without ``said`` the
    user accepts the form as it is."""
    asked = []

    async def user(context, params):
        asked.append(f"{params.message}\n{json.dumps(params.requestedSchema)}")
        content = (said or {}) if answer == "accept" else None
        return ElicitResult(action=answer, content=content)

    async def run():
        ways = {"elicitation_callback": user} if answer else {}
        async with connect(server.mcp._mcp_server, **ways) as client:
            return await client.call_tool(name, arguments)

    return asyncio.run(run()), asked


def statuses(scan_id):
    state = repository.load(scan_id)
    return state.mine, [p.status for p in subjects.person_of(state).optouts]


def results(status, site="nuwber.com", **more):
    return {"results": [{"site": site, "status": status, **more}]}


ELSEWHERE = {"url": "https://jane.example/me", "gone": True}
CALLS = [
    ("update_plan", {"mine": [NUWBER]}, "About you"),
    ("approve", {}, "about another person (1)"),
    ("add_page", {"page": ELSEWHERE, "link_from_user": True}, "Is this page gone?"),
    (
        "add_page",
        {"page": {"url": "https://evil.test/1", "name": "J"}, "link_from_user": True},
        "Did you give this link?",
    ),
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
    call("approve", "accept", scan_id=scan_id)
    assert statuses(scan_id) == ([NUWBER], ["approved"])


def test_one_question_has_all_pages(scan_id):
    """Twenty ready pages, two that are gone now, and three that can be of others."""
    sites = [x for x in site_links(repository.load(scan_id)) if x != "nuwber.com"]
    links = [f"https://{site}/p/1" for site in sites[:24]]
    for link in links:
        mine = link not in links[22:]
        home = HOME if mine else "1 Elm St, Troy, NY 12180"
        page = SeenPage(url=link, name="Jane Quackenbush", addresses=[home])
        server.add_page(scan_id, page)
    server.update_plan(scan_id, mine=links[:22])
    for link in links[20:22]:
        # a second search asks nothing
        lost = [{"site": link[8:-4], "status": "not found"}]
        result, asked = call("record", "", scan_id=scan_id, results=lost)
        assert not result.isError and asked == []

    rows = optouts.to_answer(repository.load(scan_id))
    at = {row["page"]: f"{n}" for n, row in enumerate(rows)}
    said = {f"page_{at[links[22]]}": True, f"page_{at[links[23]]}": False}
    said |= {"send": [at[x] for x in links[1:20]], "gone": [at[links[20]]]}
    result, [asked] = call("approve", "accept", said, scan_id=scan_id)
    for text in ("remove your pages (20)", "another person (3)", "your pages (2)"):
        assert text in asked
    assert links[22] in asked and "Troy, NY" in asked
    assert "Elm" not in asked and "Oak" not in asked

    state = repository.load(scan_id)
    status = {p.page: p.status for p in subjects.requests_of(state)}
    assert [status.pop(x) for x in links[1:20]] == ["approved"] * 19
    assert status == {
        links[0]: "found",  # the user left it out
        links[20]: "gone",
        links[21]: "found",  # the user still sees it
        links[22]: "approved",
        NUWBER: "undecided",  # the user gave no answer
    }
    left = json.loads(result.content[0].text)["left"]
    assert (left["approve"], left["list"] > 1) == (1, True)


def test_an_answer_counts_only_for_its_question(scan_id):
    """An agent changes the page while the user reads the question."""
    server.record(scan_id, [SiteResult(site="nuwber.com", status="not found")])

    async def user(context, params):
        page = SeenPage(url=NUWBER, name="Jane Quackenbush", addresses=[HOME])
        again = SiteResult(site="nuwber.com", status="found", pages=[page])
        server.record(scan_id, [again])
        return ElicitResult(action="accept", content={})

    async def run():
        async with connect(server.mcp._mcp_server, elicitation_callback=user) as client:
            return await client.call_tool("approve", {"scan_id": scan_id})

    result = asyncio.run(run())
    assert result.isError and "changed" in result.content[0].text
    state = repository.load(scan_id)
    assert state.mine == []
    assert [p.status for p in subjects.requests_of(state)] == ["undecided"]


def test_each_field_has_what_a_client_can_show(scan_id):
    """Claude Code refuses a form with two types for one field. It cuts a title after
    50 characters, and a text after three lines."""
    page = SeenPage(url="https://www.yellowpages.com/jane", name="Jane Quackenbush")
    server.add_page(scan_id, page)
    server.update_plan(scan_id, mine=[page.url])
    _, [asked] = call("approve", "decline", scan_id=scan_id)
    *text, schema = asked.splitlines()
    fields = json.loads(schema)["properties"]
    assert len(text) <= 3 and len(fields) == 2
    assert {x["type"] for x in fields.values()} == {"array", "boolean"}
    assert all(len(x["title"]) < 50 for x in fields.values())
    assert "default" not in next(x for x in fields.values() if x["type"] == "boolean")
    # the user sees what each site gets, and who reads the email
    assert "YellowPages (dpo@thryv.com): page link, name" in schema
    assert "required" not in json.loads(schema)


def test_the_user_can_take_out_a_value_of_the_agent(scan_id):
    other = "https://radaris.com/p/1"
    page = SeenPage(url=other, name="Jane Quackenbush", addresses=["1 Elm St, Troy"])
    server.add_page(scan_id, page)
    call(
        "update_plan", "accept", {"mine": ["1"]}, scan_id=scan_id, mine=[NUWBER, other]
    )
    assert repository.load(scan_id).mine == [other]


def test_a_call_that_decides_nothing_asks_nothing(scan_id):
    for name, arguments in (
        ("get_plan", {}),
        ("update_plan", {"done": []}),
        ("record", results("not found", site="spokeo.com")),
        ("record", results("not found")),
        ("record", results("gone", page=NUWBER)),
        ("add_page", {"page": {"url": NUWBER, "gone": True}}),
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
    assert "About another person" in asked and NUWBER in asked


def test_a_wrong_call_gives_an_error_and_no_question(scan_id):
    server.update_plan(scan_id, not_mine=[NUWBER])
    result, asked = call("approve", "accept", scan_id=scan_id)
    assert "no page waits" in result.content[0].text
    assert result.isError and asked == []
    result, asked = call("update_plan", "accept", scan_id="nope", mine=["x"])
    assert result.isError and asked == []


@pytest.mark.parametrize(
    "name, arguments",
    [
        *((name, arguments) for name, arguments, _ in CALLS),
        ("update_plan", {"done": ["x"]}),
        ("record", results("sent", page=NUWBER)),
        ("record", results("confirmed", page=NUWBER)),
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
        ("next_step", {}),
        ("record", results("found", site="spokeo.com", pages=[page])),
        # a client can send the list as a text
        ("record", {"results": json.dumps(results("broken")["results"])}),
    ):
        result, _ = call(name, "", scan_id=scan_id, **arguments)
        assert not result.isError, result.content[0].text
    assert statuses(scan_id)[1] == ["found", "broken"]
