"""Nobody is searched before the user says who it is."""

import asyncio
import json
from datetime import date

import pytest
from mcp.shared.memory import create_connected_server_and_client_session as connect
from mcp.types import ElicitResult

from eidolon import main as cli
from eidolon.app import jobs, runner
from eidolon.app.optouts import SiteResult
from eidolon.core import people, repository
from eidolon.core.details import Details
from eidolon.core.pages import SeenPage
from eidolon.core.request import ScanRequest
from eidolon.mcp import server
from tests.invented import JANE, decide, remember, scan_person, see, tell

BOB = {"name": "Bob Roe", "state": "NV", "email": "bob@example.com"}
SPOKEO = "https://www.spokeo.com/p/1"


@pytest.fixture
def started(monkeypatch):
    """The scans that started, and none of them runs."""
    found = []
    monkeypatch.setattr(jobs, "start", found.extend)
    return found


def call(name, answer, said=None, **arguments):
    """The result of a tool, and the questions that the user got. Without an answer,
    the client shows no question."""
    asked = []

    async def user(context, params):
        asked.append(params)
        return ElicitResult(action=answer, content=said)

    async def run():
        client = connect(
            server.mcp._mcp_server, elicitation_callback=user if answer else None
        )
        async with client as session:
            return await session.call_tool(name, arguments)

    return asyncio.run(run()), asked


@pytest.fixture
def old():
    """A person from a version that did not ask."""
    one = tell()
    with people.edit(one.id) as known:
        known.consent = None
    return one.id


@pytest.mark.parametrize("answer", [None, "decline"])
def test_an_agent_cannot_scan_a_new_person_alone(started, answer):
    result, _ = call("scan", answer, person="Bob Roe, NV")
    assert result.isError and "no person yet" in result.content[0].text
    result, asked = call("scan_batch", answer, targets=[BOB])
    assert result.isError and len(asked) == bool(answer)
    assert (started, people.everyone()) == ([], [])


@pytest.mark.parametrize("answer", [None, "decline"])
def test_an_agent_cannot_scan_a_person_of_an_older_version_alone(started, old, answer):
    for tool in ("scan", "approve"):
        result, asked = call(tool, answer)
        assert result.isError and len(asked) == bool(answer)
    assert started == [] and people.load(old).consent is None
    with pytest.raises(ValueError, match="the user did not say"):
        runner.scan_person(old)


def test_the_user_says_it_one_time(started, old):
    said = {"consent": "This person agreed"}
    _, [form] = call("scan", "accept", said)
    who = f"Jane Quackenbush, Albany, NY, {JANE.email}, {JANE.phone}"
    assert form.message == f"Who is {who}?"
    [field] = form.requestedSchema["properties"].values()
    assert field["enum"] == ["This is me", "This person agreed"]
    assert "default" not in field and form.requestedSchema["required"] == ["consent"]
    _, asked = call("scan_batch", "accept", said, targets=[BOB])
    assert len(asked) == 1
    _, asked = call("scan_batch", "decline", targets=[BOB, JANE.model_dump()])
    assert asked == [] and len(started) == 4
    for one in people.everyone():
        assert one.consent == people.Consent(said=said["consent"], on=date.today())


def test_another_email_of_a_known_person_needs_an_answer(started):
    """An agent cannot hide a stranger behind the name of the user."""
    known = tell().id
    target = JANE.model_dump() | {"email": "bob@example.com"}
    result, [form] = call("scan_batch", "decline", targets=[target])
    assert result.isError and "bob@example.com" in form.message
    assert started == [] and people.load(known).details == JANE


def test_a_client_without_questions_names_the_command(old):
    tell(Details(**BOB))
    for name, arguments, command in (
        ("scan", {"person": old}, f"`eidolon start {old}`"),
        ("scan_batch", {"targets": [BOB | {"state": "CA"}]}, "start 'Bob Roe, CA'`"),
        ("start", {"person": "Ann Roe, TX"}, "`eidolon start 'Ann Roe, TX'`"),
    ):
        result, _ = call(name, None, **arguments)
        assert command in result.content[0].text


def test_an_answer_that_is_not_in_the_list_is_no_consent(started):
    result, _ = call("scan_batch", "accept", {"consent": "yes"}, targets=[BOB])
    assert result.isError and people.everyone() == started == []


def test_no_tool_and_no_command_has_the_old_fields(capsys):
    tools = asyncio.run(server.mcp.list_tools())
    assert "authoriz" not in json.dumps([x.model_dump() for x in tools]).lower()
    with pytest.raises(SystemExit):
        cli.build_parser().parse_args(["--email", "a@b.com", "--reason", "x"])
    assert "--reason" in capsys.readouterr().err


def scan_in_terminal(monkeypatch, *options, answer):
    questions = []

    def said(question):
        questions.append(question)
        return answer

    monkeypatch.setattr("builtins.input", said)
    monkeypatch.setattr("sys.argv", ["eidolon", *options])
    cli.main()
    return len(questions)


def test_the_terminal_asks_one_time(monkeypatch, capsys):
    who = ["--email", "test@example.com"]
    with pytest.raises(SystemExit, match="eidolon does nothing for this person"):
        scan_in_terminal(monkeypatch, *who, answer="q")
    assert people.everyone() == []
    assert scan_in_terminal(monkeypatch, *who, answer="a") == 1
    assert "Who is test@example.com? Eidolon works only for" in capsys.readouterr().out
    assert people.named().consent.said == "This person agreed"
    assert scan_in_terminal(monkeypatch, *who, answer="q") == 0


def test_the_terminal_asks_for_each_person_of_a_file(monkeypatch, tmp_path):
    (tmp_path / "people.txt").write_text("email:test@example.com\nphone:+14155550100\n")
    options = ["--targets-file", str(tmp_path / "people.txt")]
    assert scan_in_terminal(monkeypatch, *options, answer="m") == 2
    assert [x.consent.said for x in people.everyone()] == ["This is me"] * 2


def test_a_site_gets_the_name_of_the_helper(monkeypatch):
    """Who sends the request for a person who agreed."""
    person = tell().id
    page = SeenPage(url=SPOKEO, name=JANE.name)
    server.record([SiteResult(site="spokeo.com", status="found", pages=[page])])
    decide(mine=[SPOKEO])
    people.allow(person, people.Consent(said="This person agreed"))
    _, [form] = call("approve", "accept", {})
    fields = form.requestedSchema["properties"]
    assert {*fields} == {"helper_name", "helper_email", "send"}
    assert "Who sends it: as above" in fields["send"]["description"]
    assert "values" not in server.next_step()
    helper = {"helper_name": "Ann Roe", "helper_email": "ann@example.com"}
    result, _ = call("approve", "accept", helper)
    values = json.loads(result.content[0].text)["values"]
    assert (values["helper name"], values["helper email"]) == (*helper.values(),)
    see(person, SeenPage(url=SPOKEO + "2", name=JANE.name))
    _, [form] = call("approve", "decline")
    fields = form.requestedSchema["properties"]
    [about] = [x for name, x in fields.items() if name.startswith("page_")]
    assert about["title"] == "Is this Jane Quackenbush?"
    assert "Who sends it: Ann Roe, ann@example.com" in about["description"]
    # nobody else gets the name of a helper
    people.allow(person, people.Consent(said="This is me"))
    assert server.next_step()["values"] == {"email": JANE.email}


def test_each_scan_and_each_look_at_the_passwords_is_in_the_log():
    person = scan_person(ScanRequest(email="test@example.com")).person
    assert "hunter2" in server.reveal_credentials()
    text = (repository.folder(person) / repository.LOG_NAME).read_text()
    rows = [json.loads(line) for line in text.splitlines()]
    assert [x.pop("event") for x in rows] == ["scan", "reveal_credentials"]
    assert all({*x} == {"at"} for x in rows)


def test_without_a_line_in_the_log_nothing_happens(monkeypatch):
    from eidolon.pipeline import steps

    person = remember(ScanRequest(email="test@example.com")).id
    monkeypatch.setattr(steps, "run_steps", lambda _: pytest.fail("it started"))
    (repository.folder(person) / repository.LOG_NAME).mkdir()
    with pytest.raises(OSError):
        runner.scan_person(person)
