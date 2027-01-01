"""The server asks the user itself: an agent cannot answer for them."""

import asyncio
import json
import re

import pytest
from mcp.shared.memory import create_connected_server_and_client_session as connect
from mcp.types import ElicitResult

from eidolon.app import optouts
from eidolon.app.optouts import SiteResult
from eidolon.core import people, repository
from eidolon.core.findings import PersonRecord
from eidolon.core.leaks import Leak
from eidolon.core.optout import OptOut
from eidolon.core.pages import SeenPage
from eidolon.core.request import ScanRequest
from eidolon.mcp import server
from eidolon.pipeline.look import site_links
from eidolon.sources.fec import Fec
from tests.invented import JANE, decide, scan_person, scan_without_leaks, see, tell

NUWBER = "https://nuwber.com/person/1"
HOME = "12 Oak St, Albany, NY 12207"
WHO = ScanRequest(name="Jane Quackenbush", city="Albany", state="NY")


@pytest.fixture
def person():
    person = tell(JANE, scan_without_leaks(WHO)).id
    page = SeenPage(url=NUWBER, name="Jane Quackenbush", addresses=[HOME])
    see(person, page)
    return person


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


def statuses(person):
    state = repository.load(person)
    return state.mine, [p.status for p in people.load(state.person).optouts]


def results(status, site="nuwber.com", **more):
    return {"sites": [{"site": site, "status": status, **more}]}


CLUB = "https://club.example/jane"
LINK = {"site": "club.example", "pages": [{"url": CLUB, "name": WHO.name}]}
CALLS = [
    ("approve", {}, "1 page can be about another person"),
    ("record", results("gone", "club.example", page=CLUB), "Is this page gone?"),
    ("record", results("found", **LINK), "Did you give this link?"),
]


@pytest.mark.parametrize("answer", ["decline", "cancel"])
@pytest.mark.parametrize("name, arguments, text", CALLS)
def test_without_the_yes_of_the_user_nothing_changes(
    person, name, arguments, text, answer
):
    before = statuses(person), repository.load(person).leaks
    result, [asked] = call(name, answer, person=person, **arguments)
    assert result.isError and "did not say yes" in result.content[0].text
    assert text in asked and "Oak" not in asked
    assert (statuses(person), repository.load(person).leaks) == before


def test_the_yes_of_the_user_lets_the_call_go_on(person):
    result, asked = call("approve", "accept", {"page_0": True}, person=person)
    assert not result.isError and len(asked) == 1 and len(result.content) == 1
    assert statuses(person) == ([NUWBER], ["approved"])
    # a client can send a list as a text, and the user still sees what it does
    said = json.dumps(results("found", **LINK)["sites"])
    result, [asked] = call("record", "accept", person=person, sites=said)
    assert not result.isError and CLUB in asked
    assert [x.url for x in people.load(person).pages] == [NUWBER, CLUB]


def test_the_question_has_the_leaks_too(monkeypatch):
    """The pages come first, and a leak alone never starts a question."""
    places = "3 Ash St, Albany, NY", "5 Fir St, Albany, NY", "7 Yew St, Buffalo, NY"
    more = [
        PersonRecord(
            dedup_key=x,
            register_name="Voters",
            person=WHO.name,
            address=x,
            confidence="unverified" if "Buffalo" in x else "possible",
        )
        for x in places
    ]
    found = Fec.to_findings
    monkeypatch.setattr(Fec, "to_findings", lambda *x: [*found(*x), *more])
    person = tell(JANE, scan_person(WHO).person).id
    unsure = [x for x in repository.load(person).leaks if x.status == "undecided"]
    one, other, *_, many = [optouts.values_of(x) for x in unsure]
    assert len(unsure) == 5 and len(one) == len(other) == 1 < len(many)
    see(person, SeenPage(url=NUWBER, name=WHO.name))
    said = {"page_0": True, "page_1": True, "page_2": False, "page_5": ["none"]}
    _, [asked] = call("approve", "accept", said, person=person)
    *text, schema = asked.splitlines()
    assert text == [
        f"{JANE.name}, Albany, NY: 1 page can be about another person. A yes is also "
        "the OK.",
        "5 leaks can be about another person.",
    ]
    fields = json.loads(schema)["properties"]
    assert [x["title"] for x in fields.values()] == ["Is this you?"] * 5 + [
        "Which are you?"
    ]
    last = [x["title"] for x in fields["page_5"]["items"]["anyOf"]]
    assert len(last) == len(many) + 1 and last[-1] == "None of these"
    assert "what the site gets" not in fields["page_1"]["description"]

    state = repository.load(person)
    assert {NUWBER, *one} <= {*state.mine} and {*other, *many} <= {*state.not_mine}
    left = [x for x in state.leaks if x.status == "undecided"]
    assert [x.id for x in left] == [x.id for x in unsure[2:4]]
    # these two have no answer, and only the user asks for the next question
    with people.edit(person) as known:
        sites = site_links(state)
        known.add(
            people.Person(optouts=[OptOut(site=x).to("not found") for x in sites])
        )
    call("record", "", **results("sent", page=NUWBER), person=person)
    call("record", "", **results("confirmed", page=NUWBER))
    run = server.next_step(person)
    assert run["step"] == "list" and "sites" not in run
    assert {x.id for x in left} <= {x["id"] for x in run["leaks"]}


def test_a_list_of_the_question_has_an_end(person):
    """A name that many pages have: the rest comes with the next question."""
    values = [f"https://s{n}.example/jane" for n in range(30)]
    fix = {"skill": "confirm-identity", "title": "Say it", "inputs": {"values": values}}
    leak = Leak(id="a1", leak="30 pages", status="undecided", fix=fix)
    state = repository.load(person).model_copy(update={"leaks": [leak]})
    [row] = [x for x in optouts.to_answer(state) if x["step"] == "leak"]
    assert row["values"] == values[:20]


def test_the_user_can_correct_an_answer(person):
    other, home = "https://radaris.com/p/1", "1 Elm St, Troy, NY 12180"
    see(person, SeenPage(url=other, name=WHO.name, addresses=[home]))
    decide(person, mine=[NUWBER], not_mine=[other, home])
    result, [asked] = call("approve", "accept", person=person, again=True)
    assert not result.isError and "Is this right?" in asked and "Elm" not in asked
    yours = json.loads(asked.splitlines()[-1])["properties"]["yours"]
    shown = {x["title"]: x["const"] for x in yours["items"]["anyOf"]}
    assert yours["default"] == [shown[NUWBER]] and "Troy, NY (address" in str(shown)
    # the form as it is changes nothing
    assert statuses(person)[0] == [NUWBER]

    call("approve", "accept", {"yours": [shown[other]]}, person=person, again=True)
    state = repository.load(person)
    assert state.mine == [other] and {NUWBER, home} <= {*state.not_mine}
    assert [p.page for p in people.requests_of(state)] == [other]


def test_the_user_can_say_that_a_profile_is_of_another_person():
    """The scan counts it, and no question had it."""
    person = scan_person(ScanRequest(username="testuser", name="Test User")).person
    link = "https://www.chess.com/member/testuser"
    chess = "Chess shows the real name (Test User)"
    assert chess in [x.leak for x in repository.load(person).leaks]
    _, [asked] = call("approve", "accept", person=person, again=True)
    yours = json.loads(asked.splitlines()[-1])["properties"]["yours"]
    shown = {x["title"]: x["const"] for x in yours["items"]["anyOf"]}
    ticked = [x for x in yours["default"] if x != shown[link]]
    assert len(ticked) == len(yours["default"]) - 1

    call("approve", "accept", {"yours": ticked}, person=person, again=True)
    state = repository.load(person)
    assert state.not_mine == [link] and chess not in [x.leak for x in state.leaks]


def test_one_question_has_all_pages(person):
    """Twenty ready pages, two that are gone now, and three that can be of others."""
    sites = [x for x in site_links(repository.load(person)) if x != "nuwber.com"]
    links = [f"https://{site}/p/1" for site in sites[:24]]
    for link in links:
        mine = link not in links[22:]
        home = HOME if mine else "1 Elm St, Troy, NY 12180"
        page = SeenPage(url=link, name="Jane Quackenbush", addresses=[home])
        see(person, page)
    decide(person, mine=links[:22])
    for link in links[20:22]:
        # a second search asks nothing
        lost = [{"site": link[8:-4], "status": "not found"}]
        result, asked = call("record", "", person=person, sites=lost)
        assert not result.isError and asked == []

    rows = optouts.to_answer(repository.load(person))
    at = {row["page"]: f"{n}" for n, row in enumerate(rows)}
    said = {f"page_{at[links[22]]}": True, f"page_{at[links[23]]}": False}
    said |= {"send": [at[x] for x in links[1:20]], "gone": [at[links[20]]]}
    result, [asked] = call("approve", "accept", said, person=person)
    *text, schema = asked.splitlines()
    assert text == [
        f"{JANE.name}, Albany, NY: Ask to remove 20 pages? Nobody can take it back.",
        "3 pages can be about another person. A yes is also the OK.",
        "A new search does not show 2 pages.",
    ]
    assert links[22] in asked and "Troy, NY" in asked and "Elm" not in asked
    # each value is there one time, with its sites
    said = json.loads(schema)["properties"]["send"]["description"]
    for value in (JANE.email, JANE.address, JANE.zip, JANE.birth_date):
        assert asked.count(value) == said.count(value) == 1
    assert JANE.phone not in asked  # none of these sites wants it
    assert len([*text, *said.splitlines()]) <= 15

    state = repository.load(person)
    status = {p.page: p.status for p in people.requests_of(state)}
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


def test_the_question_says_the_same_facts_one_time(person):
    shown = {"name": "Jane Quackenbush", "age": "41", "addresses": [HOME]}
    pages = {
        "https://radaris.com/p/1": shown,
        "https://www.spokeo.com/p/1": shown,
        "https://www.yellowpages.com/p/1": shown | {"name": "Jane R Quackenbush"},
    }
    for link, facts in pages.items():
        see(person, SeenPage(url=link, **facts))
    decide(person, mine=[*pages], not_mine=[NUWBER])
    _, [asked] = call("approve", "decline", person=person)
    send = json.loads(asked.splitlines()[-1])["properties"]["send"]
    assert {x["title"] for x in send["items"]["anyOf"]} == {
        *("Radaris", "Spokeo"),
        "YellowPages: Jane R Quackenbush, 41, Albany, NY",
    }
    first, *values = send["description"].splitlines()
    usual = "Jane Quackenbush, 41, Albany, NY"
    assert first == f"A page without another text shows {usual}"
    assert not any("Oak" in x for x in values)  # none of these sites wants it


def test_an_answer_counts_only_for_its_question(person):
    """An agent changes the page while the user reads the question."""
    server.record([SiteResult(site="nuwber.com", status="not found")], person)

    async def user(context, params):
        page = SeenPage(url=NUWBER, name="Jane Quackenbush", addresses=[HOME])
        again = SiteResult(site="nuwber.com", status="found", pages=[page])
        server.record([again], person)
        return ElicitResult(action="accept", content={})

    async def run():
        async with connect(server.mcp._mcp_server, elicitation_callback=user) as client:
            return await client.call_tool("approve", {"person": person})

    result = asyncio.run(run())
    assert result.isError and "changed" in result.content[0].text
    state = repository.load(person)
    assert state.mine == []
    assert [p.status for p in people.requests_of(state)] == ["undecided"]


def test_each_field_has_what_a_client_can_show(person):
    """Claude Code refuses a form with two types for one field. It cuts a title after
    50 characters, and a text after three lines."""
    page = SeenPage(url="https://www.yellowpages.com/jane", name="Jane Quackenbush")
    see(person, page)
    decide(person, mine=[page.url])
    _, [asked] = call("approve", "decline", person=person)
    *text, schema = asked.splitlines()
    fields = json.loads(schema)["properties"]
    assert len(text) <= 3 and len(fields) == 2
    assert {x["type"] for x in fields.values()} == {"array", "boolean"}
    assert all(len(x["title"]) < 50 for x in fields.values())
    assert "default" not in next(x for x in fields.values() if x["type"] == "boolean")
    # the user sees what each site gets, and who reads the email
    assert "By email, without a form: YellowPages (dpo@thryv.com)" in schema
    assert "required" not in json.loads(schema)


def test_a_call_that_decides_nothing_asks_nothing(person):
    for name, arguments in (
        ("next_step", {}),
        ("status", {}),
        ("record", results("not found", site="spokeo.com")),
        ("record", results("not found")),
        ("record", results("gone", page=NUWBER)),
    ):
        result, asked = call(name, "decline", person=person, **arguments)
        assert not result.isError and asked == []


@pytest.mark.parametrize("name, arguments, _", CALLS)
def test_a_client_without_questions_cannot_answer_for_the_user(
    person, name, arguments, _
):
    before = statuses(person), repository.load(person).leaks
    result, _ = call(name, None, person=person, **arguments)
    [text] = result.content
    assert result.isError and "cannot show the question" in text.text
    commands = re.findall("`eidolon (.+?)`", text.text)
    again = " --again" * arguments.get("again", False)
    assert commands == [f"answer {person}{again}"] * (name == "approve")
    assert (statuses(person), repository.load(person).leaks) == before
    assert not call("next_step", None, person=person)[0].isError


def test_the_form_has_its_own_command():
    result, _ = call("start", None)
    assert "`eidolon answer`" in result.content[0].text and people.everyone() == []


def test_a_wrong_call_gives_an_error_and_no_question(person):
    decide(person, not_mine=[NUWBER])
    result, asked = call("approve", "accept", person=person)
    assert "nothing waits" in result.content[0].text
    assert result.isError and asked == []
    for name in ("approve", "record"):
        more = results("found", **LINK) if name == "record" else {}
        result, asked = call(name, "accept", person="nope", **more)
        assert result.isError and asked == []
    links = [LINK["pages"][0] | {"url": f"{CLUB}/{n}"} for n in range(4)]
    many = results("found", "club.example", pages=links)
    result, asked = call("record", "accept", person=person, **many)
    assert "at most three links" in result.content[0].text and asked == []


@pytest.mark.parametrize(
    "name, arguments",
    [
        *((name, arguments) for name, arguments, _ in CALLS),
        ("record", {"leaks": {"x": "done"}}),
        ("record", results("sent", page=NUWBER)),
        ("record", results("confirmed", page=NUWBER)),
        ("scan", {}),
        ("start", {}),
    ],
)
def test_a_run_without_the_user_can_only_search(person, monkeypatch, name, arguments):
    monkeypatch.setenv("EIDOLON_UNATTENDED", "true")
    before = statuses(person), repository.load(person).leaks
    # also when the client would say yes
    result, asked = call(name, "accept", person=person, **arguments)
    assert result.isError and "without the user" in result.content[0].text
    assert asked == []
    assert (statuses(person), repository.load(person).leaks) == before


def test_a_run_without_the_user_records_what_it_finds(person, monkeypatch):
    monkeypatch.setenv("EIDOLON_UNATTENDED", "true")
    page = {"url": "https://www.spokeo.com/p/1", "name": "Jane Quackenbush"}
    for name, arguments in (
        ("next_step", {}),
        ("record", results("found", site="spokeo.com", pages=[page])),
        # a client can send the list as a text
        ("record", {"sites": json.dumps(results("broken")["sites"])}),
    ):
        result, _ = call(name, "", person=person, **arguments)
        assert not result.isError, result.content[0].text
    assert statuses(person)[1] == ["found", "broken"]
