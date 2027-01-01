"""One folder for each person: it keeps what the user said over all scans."""

import json
import subprocess
import sys
from datetime import datetime, timedelta

import pytest

from eidolon import main as cli
from eidolon.app import optouts, runner
from eidolon.app.optouts import SiteResult
from eidolon.core import people, repository
from eidolon.core.leaks import Leak
from eidolon.core.pages import SeenPage
from eidolon.core.request import ScanRequest
from eidolon.mcp import server
from eidolon.pipeline import steps
from eidolon.pipeline.look import site_links
from eidolon.pipeline.steps import save_node
from tests.invented import decide, intake, remember, scan_person, shown

JANE = {"name": "Jane Doe", "city": "Queens", "state": "NY"}
PAGE = "https://x.com/janed"

MARK = {
    "id": "a",
    "leak": "A",
    "status": "done",
    "fix": {"skill": "broker-optout", "title": "A"},
}


def scan(**request):
    return save_node(intake(ScanRequest(**request)))


def before(state):
    """The time of the scan that this one is compared with."""
    return datetime.fromisoformat(repository.last_scan(state)["scanned_at"])


def known():
    return len(people.everyone())


def test_one_identifier_in_common_keeps_what_the_user_said():
    first = scan(**JANE, mine=[PAGE])
    assert repository.last_scan(first) == {}
    both = scan(**JANE, email="jane@b.com")
    assert before(both) == first.scanned_at
    last = scan(email="Jane@b.com", employers=["Acme"])
    for state in (both, last):
        assert state.mine == [PAGE]
    again = scan(**JANE)
    assert again.known.employers == ["Acme"]
    assert known() == 1
    assert before(again) == last.scanned_at


def test_a_leak_of_a_path_leaves_the_list():
    """An older version wrote it. The next scan finds its page again."""
    person = scan(**JANE).person
    path = repository.folder(person) / "person.json"
    page = {**MARK, "id": "b", "fix": {"skill": "profile-cleanup", "title": "B"}}
    old = {
        "hide": ["address"],
        "leaks": [page | {"paths": ["p"]}, page | {"paths": []}],
    }
    path.write_text(json.dumps(json.loads(path.read_text()) | old))
    assert [x.status for x in people.load(person).leaks] == ["done"]


@pytest.mark.parametrize(
    "other",
    [
        {**JANE, "city": "Reno", "state": "NV"},
        {"name": "Jane Doe", "email": "jane@b.com"},
        {**JANE, "birth_date": 1950},
        {**JANE, "middle_name": "Zoe"},
    ],
)
def test_a_namesake_has_another_folder(other):
    scan(**JANE, mine=[PAGE], birth_date=1990, middle_name="Ann")
    state = scan(**other)
    assert (state.mine, repository.last_scan(state), known()) == ([], {}, 2)


@pytest.mark.parametrize(
    "place", [{"state": "New York", "city": "queens "}, {"zip": "11102"}]
)
def test_one_place_has_more_than_one_form(place):
    scan(**JANE, zip="11102-1234", mine=[PAGE])
    assert scan(name="jane doe", **place).mine == [PAGE]


def test_a_scan_with_the_identifiers_of_two_folders_joins_them():
    scan(email="jane@b.com", mine=[PAGE], not_mine=["1 Oak St"])
    scan(username="janed", not_mine=[PAGE])
    assert known() == 2
    for one in people.everyone():
        repository.log(one.id, "scan")
    state = scan(email="jane@b.com", username="janed")
    assert (state.mine, state.not_mine) == ([], ["1 Oak St", PAGE])
    assert (known(), len(repository.scans(state.person))) == (1, 2)
    log = repository.folder(state.person) / repository.LOG_NAME
    assert len(log.read_text().splitlines()) == 2


def test_a_shared_phone_does_not_mix_two_people():
    phone = {"phone": "+15185550123"}
    scan(**JANE, **phone, mine=[PAGE])
    mark = scan(**{**JANE, "name": "Mark Doe"}, **phone, not_mine=["1 Oak St"])
    assert (mark.mine, known()) == ([], 2)
    assert scan(**JANE, **phone).not_mine == []
    # the scan of the phone alone belongs to the newest one
    alone = scan(**phone)
    assert (alone.mine, alone.not_mine, known()) == ([PAGE], [], 2)
    # a deletion leaves the other person
    people.delete(mark.person)
    assert known() == 1 and scan(**JANE).mine == [PAGE]


@pytest.mark.parametrize("name", ["M. Doe", "Mike Doe", "Michael Smith"])
def test_another_form_of_the_name_is_the_same_person(name):
    scan(**{**JANE, "name": "Michael Doe"}, email="jane@b.com", mine=[PAGE])
    state = scan(**{**JANE, "name": name}, email="jane@b.com")
    assert (state.mine, known()) == ([PAGE], 1)


def test_the_file_keeps_the_last_answer_to_a_leak():
    person = scan(username="janed").person
    for status in ("done", "open"):
        with people.edit(person) as one:
            one.add(people.Person(leaks=[Leak(**MARK | {"status": status})]))
        assert [x.status for x in people.load(person).leaks] == [status]


def test_the_requests_start_without_a_scan():
    """From the search to "sent" with only the name, and a later scan keeps it."""
    who = ScanRequest(name="Jane Quackenbush", city="Albany", state="NY")
    person = remember(who).id
    assert server.next_step()["step"] == "search"
    link = "https://nuwber.com/person/1"
    page = SeenPage(url=link, name=who.name, addresses=["12 Oak St, Albany, NY"])
    sites = [x for x in site_links(runner.state_of()) if x != "nuwber.com"]
    rows = [SiteResult(site=x, status="not found") for x in sites]
    found = SiteResult(site="nuwber.com", status="found", pages=[page])
    server.record([*rows, found])
    decide(mine=[link])
    state = runner.state_of()
    yes = {(x["step"], x["page"]): True for x in optouts.to_answer(state)}
    optouts.answer(state, yes)
    assert [x["step"] for x in server.next_step()["sites"]] == ["send"]
    server.record([SiteResult(site="nuwber.com", status="sent", page=link)])
    assert repository.scans(person) == [] and "1 sent." in server.status()
    runner.scan_person(person)
    assert shown() == {"sent": 1}


def test_delete_removes_all_data_of_a_person(output_folder, monkeypatch, capsys):
    jane = {"name": "Jane Quackenbush", "city": "Albany", "state": "NY"}
    jane |= {"email": "jane.q@example.com"}
    scan_person(ScanRequest(**jane))
    other = scan(email="other@b.com").person
    monkeypatch.setattr("builtins.input", lambda _: "n")
    cli.main(["delete", "jane"])
    assert known() == 2
    cli.main(["delete", "jane", "--yes"])
    assert (
        "Deleted: all data of Jane Quackenbush, Albany, NY" in capsys.readouterr().out
    )
    assert [x.id for x in people.everyone()] == [other]
    for path in output_folder.rglob("*"):
        if path.is_file():
            text = path.read_bytes().lower()
            assert b"quackenbush" not in text and b"jane.q" not in text


def test_a_scan_that_ends_after_the_delete_writes_nothing(monkeypatch):
    def leave(state):
        people.delete(state.person)
        return state

    monkeypatch.setattr(steps, "STEPS", (("", leave), ("", save_node)))
    with pytest.raises(FileNotFoundError, match="the user deleted this person"):
        scan_person(ScanRequest(**JANE))
    assert known() == 0


def test_only_the_two_newest_scans_of_a_person_stay():
    other = scan(email="mark@b.com").person
    every = []
    for _ in range(4):
        state = scan(email="jane@b.com", mine=[PAGE])
        every.append(repository.path_of(state))
        every[-1].with_suffix(".pdf").write_text("an old report")
    assert repository.scans(state.person) == every[-2:]
    assert len([*every[0].parent.glob("*.pdf")]) == 2
    # the answers and the scans of other people stay
    assert repository.load(state.person).mine == [PAGE]
    assert len(repository.scans(other)) == 1


def test_delete_can_remove_only_the_old_scans(capsys):
    new = scan(email="jane@b.com")
    with pytest.raises(SystemExit, match="there is no such scan"):
        cli.main(["delete", "--older-than", "1", "--yes"])
    for days in (9, 5):
        old = new.model_copy(
            update={"scanned_at": new.scanned_at - timedelta(days=days)}
        )
        repository.save(old).with_suffix(".pdf").write_text("an old report")
    cli.main(["delete", "--older-than", "7", "--yes"])
    assert "Deleted: 1 scan.\n" in capsys.readouterr().out
    folder = repository.folder(new.person)
    assert len(repository.scans(new.person)) == 2
    assert len(list(folder.glob("*.pdf"))) == known() == 1


def programs(*codes):
    """Run each code in its own program. All of them start their work together."""
    head = (
        "from eidolon.app import runner\n"
        "from eidolon.core import people, repository\n"
        "from eidolon.core.pages import SeenPage\n"
        "input(print('ready', flush=True) or '')\n"
    )
    started = [
        subprocess.Popen(
            [sys.executable, "-c", head + code],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            text=True,
        )
        for code in codes
    ]
    for program in started:
        assert program.stdout.readline() == "ready\n"
    for program in started:
        program.stdin.write("\n")
        program.stdin.flush()
    assert [program.wait() for program in started] == [0] * len(codes)


def test_two_programs_keep_every_answer():
    person = remember(ScanRequest(**JANE)).id
    code = """
for number in range(40):
    with people.edit("PERSON") as person:
        person.mine.append(f"WHO{number}")
"""
    code = code.replace("PERSON", person)
    programs(code.replace("WHO", "a"), code.replace("WHO", "b"))
    assert len(people.load(person).mine) == 80


def test_two_programs_change_one_scan_at_the_same_time():
    """Each one has read the scan before the other one changes it."""
    who = {"name": "Jane Quackenbush", "city": "Albany", "state": "NY"}
    person = scan_person(ScanRequest(email="you@example.com", **who)).person
    leaks = repository.load(person).leaks
    answers = [x.id for x in leaks if x.status == "open"]
    values = [x.fix.inputs["values"][0] for x in leaks if x.status == "undecided"]
    assert len(answers) >= 10 and len(values) >= 4
    code = """
state = repository.load("PERSON")
for id_ in ANSWERS:
    runner.answer(state, [id_], "done")
for value in VALUES:
    runner.decide(state, [], [value])
for number in range(5):
    url = f"https://nuwber.com/person/WHO{number}"
    page = SeenPage(url=url, name="Jane Quackenbush", addresses=["Albany, NY"])
    runner.add_pages(state, [page])
"""
    code = code.replace("PERSON", person)
    programs(
        *(
            code.replace("ANSWERS", str(answers[n:10:2]))
            .replace("VALUES", str(values[n:4:2]))
            .replace("WHO", "ab"[n])
            for n in (0, 1)
        )
    )
    state = repository.load(person)
    status = {x.id: x.status for x in state.leaks}
    assert {status[x] for x in answers[:10]} == {"done"}
    assert set(values[:4]) <= set(state.not_mine)
    pages = {r.url for f in state.findings for r in getattr(f, "records", [])}
    assert {
        f"https://nuwber.com/person/{w}{n}" for w in "ab" for n in range(5)
    } <= pages
