"""The details of a person: one form, one file, and no later question for a value."""

import asyncio
import json
from datetime import date

import pytest
from mcp.shared.memory import create_connected_server_and_client_session as connect
from mcp.types import ElicitResult

from eidolon import main as cli
from eidolon.app import optouts, runner
from eidolon.app.optouts import SiteResult
from eidolon.core import fields, people, repository
from eidolon.core.details import Details, field_of
from eidolon.core.optout import OptOut
from eidolon.core.pages import SeenPage
from eidolon.core.playbooks import playbooks
from eidolon.mcp import server
from eidolon.pipeline.look import site_links
from tests.invented import JANE, decide, tell, typed

SPOKEO = "https://www.spokeo.com/p/1"
#: the site asks for the name, the birth date, the street and the city
PEOPLEFINDERS = "https://www.peoplefinders.com/p/1"


@pytest.mark.parametrize(
    "field, text, value",
    [
        ("name", "  Jane   Doe ", "Jane Doe"),
        ("email", " Jane@Example.com", "jane@example.com"),
        ("phone", "(518) 555-0123", "+15185550123"),
        ("state", "new york", "NY"),
        ("zip", "12207-1234", "12207"),
        ("birth_date", "2/28/1980", "1980-02-28"),
        ("birth_date", "02-28-1980", "1980-02-28"),
        ("birth_date", "February 28, 1980", "1980-02-28"),
        ("birth_date", 1980, "1980"),
        ("username", "@janed", "janed"),
        ("past_places", "Reno, NV; Troy, NY", ["Reno, NV", "Troy, NY"]),
        ("past_places", "Reno, NV, Troy, NY", ["Reno, NV", "Troy, NY"]),
        ("relatives", "Ann Doe, Mark Doe", ["Ann Doe", "Mark Doe"]),
        ("employers", "Acme, Inc., Globex", ["Acme, Inc.", "Globex"]),
    ],
)
def test_each_value_has_one_form(field, text, value):
    assert getattr(Details(**{field: text}), field) == value


@pytest.mark.parametrize(
    "field, text",
    [
        ("birth_date", "1980-02-30"),
        ("birth_date", f"{date.today().year + 1}"),
        ("birth_date", "90"),
        ("email", "jane"),
        ("phone", "555"),
        ("state", "Pensylvania"),
        ("zip", "1220"),
        ("street", "12 Oak St"),
    ],
)
def test_a_wrong_value_is_an_error(field, text):
    with pytest.raises(ValueError, match=field):
        Details(**{field: text})


def test_a_form_gets_only_what_the_user_said():
    assert JANE.age == "41"
    for site in playbooks().values():
        assert JANE.lacks(site.needs) == []
    year = Details(name="Jane Doe", birth_date=1980)
    needs = ["page link", "name", "age", "birth date", "other names", "zip"]
    # a form asks for the day, and most people have no other name
    assert year.lacks(needs) == ["age", "birth date", "zip"]
    assert (year.known.birth_year, year.value("birth date")) == (1980, "")


def test_the_user_can_change_the_file():
    person = tell(JANE).id
    path = repository.folder(person) / "details.toml"
    text = path.read_text()
    assert 'name = "Jane Quackenbush"' in text and "# Birth date." in text
    assert "jane@" not in (path.parent / "person.json").read_text().split("signs")[0]
    path.write_text(text.replace('"Albany"', '"Troy"').replace('"12 Oak', '"21 Oak'))
    known = people.load(person).details
    assert (known.city, known.address, known.state) == ("Troy", "21 Oak St", "NY")
    assert runner.state_of().location_city == "Troy"
    path.write_text(text.replace(JANE.birth_date, "1986-13-01"))
    with pytest.raises(ValueError, match="correct birth_date in the file") as error:
        runner.state_of()
    assert "1986" not in str(error.value)
    path.write_text("name = Jane")
    with pytest.raises(ValueError, match="correct the file .*details.toml"):
        runner.state_of()


def call(name, *answers, **arguments):
    """The result of a tool, and the forms that the user got. The last answer comes
    again for each later form."""
    asked = []

    async def user(context, params):
        said = answers[min(len(asked), len(answers) - 1)]
        asked.append(params)
        return ElicitResult(action="accept", content=said)

    async def run():
        client = connect(server.mcp._mcp_server, elicitation_callback=user)
        async with client as session:
            return await session.call_tool(name, arguments)

    result = asyncio.run(run())
    text = result.content[0].text
    assert not result.isError, text
    return json.loads(text), asked


def test_one_form_has_all_details():
    said, [form] = call("start", typed(), person="Jane Quackenbush, Albany, NY")
    fields = form.requestedSchema["properties"]
    needs = {field_of(x) for b in playbooks().values() for x in b.needs}
    assert needs - {"page_link", "account"} <= {*fields}
    assert {x["type"] for x in fields.values()} == {"string"}
    # nobody answers it for the user
    assert form.requestedSchema["required"] == ["consent"]
    assert fields["city"]["default"] == "Albany"
    assert "sites ask for it." in fields["email"]["description"]
    assert len(form.message.splitlines()) <= 3 and "password" in form.message
    # the agent gets the names of the fields, and no value
    assert {"email", "address", "birth_date"} < {*said["user_gave"]}
    assert said["name"] == "Jane Quackenbush, Albany, NY"
    # the id is random, and can have the digits of a value
    del said["person"]
    for value in (JANE.email, JANE.phone, JANE.birth_date, JANE.address, JANE.zip):
        assert value not in json.dumps(said)
    assert people.named().details == JANE


def test_a_wrong_value_comes_back_to_the_user():
    wrong = typed(email="jane", zip="89501")
    _, forms = call("start", wrong, typed(zip="89501"))
    assert [x.message for x in forms[1:]] == [
        "email: invalid email address: 'jane'.",
        "89501 is a ZIP code of NV, and not of NY. Correct it, or send it again if it "
        "is right.",
    ]
    # the form keeps what the user typed
    assert forms[2].requestedSchema["properties"]["zip"]["default"] == "89501"
    assert people.named().details.zip == "89501"


def test_a_name_alone_needs_a_place():
    alone = typed(Details(name="Jane Quackenbush"))
    _, forms = call("start", alone, typed())
    assert "needs a city" in forms[1].message


def test_a_known_person_corrects_the_details():
    person = tell(JANE).id
    said, [form] = call("start", typed(city="Troy", phone=""))
    assert "Is this right for Jane Quackenbush, Albany, NY?" in form.message
    fields = form.requestedSchema["properties"]
    assert fields["email"]["default"] == JANE.email
    assert fields["consent"]["default"] == "This is me"
    assert said["person"] == person and "phone" not in said["user_gave"]
    [one] = people.everyone()
    assert (one.details.city, one.details.phone) == ("Troy", "")
    assert not [x for x in one.signs if "albany" in x or "phone" in x]
    # another name is another person
    said, [form] = call("start", typed(**BOB), person="Bob Roe, Reno, NV")
    assert "Who is it?" in form.message and said["person"] != person
    assert len(people.everyone()) == 2


BOB = {"name": "Bob Roe", "email": "bob@example.com", "phone": "", "address": ""}
BOB |= {"city": "Reno", "state": "NV", "zip": "89501"}


def ready(person, *links, **shows):
    """Each site had its search, and these pages are of the user."""
    sites = {SeenPage(url=x).site.site for x in links}
    done = [OptOut(site=x) for x in site_links(runner.state_of(person))]
    with people.edit(person) as one:
        searched = [x.to("not found") for x in done if x.site not in sites]
        one.add(people.Person(optouts=searched))
    for link in links:
        page = SeenPage(url=link, name=JANE.name, **shows)
        found = SiteResult(site=page.site.site, status="found", pages=[page])
        server.record([found], person)
    decide(person, mine=[*links])


def statuses():
    return {p.site: p.status for p in people.requests_of(runner.state_of())}


def test_a_missing_value_is_in_the_same_question():
    left = JANE.model_copy(update={"birth_date": "", "email": ""})
    person = tell(left).id
    ready(person, SPOKEO, PEOPLEFINDERS)
    assert server.next_step()["step"] == "approve"
    _, [form] = call("approve", {"birth_date": "1/1/1986", "email": ""})
    fields = form.requestedSchema["properties"]
    assert {*fields} == {"birth_date", "email", "send"}
    assert "Needed by PeopleFinders." in fields["birth_date"]["description"]
    assert "Spokeo" in fields["email"]["description"]
    assert people.named().details.birth_date == "1986-01-01"
    # without the email, no request goes out
    assert statuses() == {"spokeo.com": "found", "peoplefinders.com": "found"}
    assert server.next_step()["left"] == {"list": 2}
    run, [form] = call("approve", {"email": JANE.email})
    assert {*form.requestedSchema["properties"]} == {"email", "send"}
    assert {*statuses().values()} == {"approved"}
    # now the agent gets the names of the values that the forms need, and no value
    names = {x.strip("{}").partition(".")[2] for x in run["values"]}
    assert {"birth_date", "birth_month", "address", "email"} <= names
    assert "phone" not in names and "1986" not in json.dumps(run)


def test_no_value_goes_out_before_the_ok():
    person = tell(JANE).id
    searches = server.next_step()
    names = {x.strip("{}").partition(".")[2] for x in searches.get("values", [])}
    assert names <= {*fields.SEARCH}
    ready(person, SPOKEO)
    assert "values" not in server.next_step()
    run, _ = call("approve", {})
    assert run["values"] == [f"{{{{{person}.email}}}}"]


def test_a_value_that_the_pages_do_not_show_is_in_the_question():
    person = tell(JANE).id
    home = ["21 Oak Street, Albany, NY 12207"]
    ready(person, SPOKEO, PEOPLEFINDERS, age="42, born in 1985", addresses=home)
    _, [form] = call("approve", {"address": "21 Oak St"})
    fields = form.requestedSchema["properties"]
    assert {*fields} == {"birth_date", "address", "send"}
    assert "2 pages show the age 42, and this gives 41." in (
        fields["birth_date"]["description"]
    )
    # the user sees only their own number
    assert "21 Oak" not in json.dumps(form.requestedSchema)
    assert people.named().details.address == "21 Oak St"
    assert {*statuses().values()} == {"approved"}
    ready(person, SPOKEO + "2", addresses=["21 Oak St, Troy, NY 12180"])
    state = runner.state_of()
    assert optouts.to_correct(state, optouts.to_answer(state)) == {
        "zip": "The pages show another ZIP code for this address."
    }


def test_a_site_that_finds_nobody_gets_the_corrected_value():
    person = tell(JANE).id
    ready(person, PEOPLEFINDERS)
    call("approve", {})
    refused = SiteResult(
        site="peoplefinders.com",
        status="refused",
        page=PEOPLEFINDERS,
        reason="no record",
    )
    assert server.record([refused])["step"] == "list"
    run, [form] = call("approve", {"address": "21 Oak St"})
    about = form.requestedSchema["properties"]["address"]["description"]
    assert "Nobody found with it by PeopleFinders." in about
    assert [x["step"] for x in run["sites"]] == ["send"]
    assert fields.fill(people.named(), "{{%s.address}}" % person) == "21 Oak St"


def test_the_terminal_has_the_same_form(monkeypatch, capsys):
    said = ["1", "", "R", "", "1/1/1986", "jane", JANE.email, "2", "", "12 Oak St"]
    given = iter([*said[:8], "", *said[8:], "", "", "12207", *[""] * 7, "y"])
    monkeypatch.setattr("builtins.input", lambda _: next(given))
    cli.main(["answer", "Jane Quackenbush, Albany, NY"])
    out = capsys.readouterr().out
    assert next(given, None) is None and "invalid email address" in out
    known = people.named().details
    assert (known.middle_name, known.birth_date) == ("R", "1986-01-01")
    assert (known.city, known.zip, known.phone) == ("Albany", "12207", "")
    assert known.reads_mail == "Yes"
    given = iter(["", "", "-", *[""] * 17, "y"])
    cli.main(["answer", "--details"])
    assert "Is this right for Jane Quackenbush" in capsys.readouterr().out
    assert next(given, None) is None
    assert people.named().details == known.model_copy(update={"middle_name": ""})
    assert people.named().consent.said == "This is me"
