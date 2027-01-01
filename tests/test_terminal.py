"""The command answer asks in a terminal what the server asks in a client."""

import pytest

from eidolon import main as cli
from eidolon.core import people
from eidolon.core.pages import SeenPage
from eidolon.core.request import ScanRequest
from tests.invented import JANE, decide, scan_without_leaks, see, tell

WHO = ScanRequest(name="Jane Quackenbush", city="Albany", state="NY")
NUWBER, CLUB = "https://nuwber.com/person/1", "https://clubset.com/profile/2"
SPOKEO = "https://www.spokeo.com/Jane-Quackenbush/p1"


@pytest.fixture
def typed(monkeypatch):
    """What the user types, line after line."""
    lines = []

    def read(prompt):
        if not lines:
            raise EOFError
        return lines.pop(0)

    monkeypatch.setattr("builtins.input", read)
    return lines


def states(person):
    return {x.page: x.status for x in people.load(person).optouts if x.page}


@pytest.fixture
def person():
    return tell(JANE, scan_without_leaks(WHO)).id


def test_a_yes_to_a_page_is_also_the_ok(person, typed, capsys):
    see(person, *(SeenPage(url=x, name=WHO.name) for x in (NUWBER, CLUB)))
    typed += ["x", "y", "n", "y"]
    cli.main(["answer"])
    out = capsys.readouterr().out
    assert typed == [] and "what the site gets" not in out
    assert "Look at each value: with a wrong one, a site finds nobody." in out
    assert states(person) == {NUWBER: "approved"}
    assert CLUB in people.load(person).not_mine
    cli.main(["answer"])
    assert capsys.readouterr().out == "No question waits for you.\n"
    # a wrong answer can change
    typed += ["7", "0", "y"]
    cli.main(["answer", "--again"])
    assert NUWBER in people.load(person).not_mine


@pytest.mark.parametrize("last", [["n"], []])
def test_nothing_changes_without_the_last_yes(person, typed, last):
    see(person, SeenPage(url=NUWBER, name=WHO.name))
    typed += ["y", *last]
    with pytest.raises(SystemExit, match="nothing changed"):
        cli.main(["answer"])
    assert states(person) == {} and people.load(person).mine == []


def test_the_user_picks_the_requests(person, typed, capsys):
    """Each page that is surely theirs has a tick, and the numbers replace it."""
    see(person, *(SeenPage(url=x, name=WHO.name) for x in (NUWBER, SPOKEO)))
    decide(person, mine=[NUWBER, SPOKEO])
    typed += ["9", "2", "y"]
    cli.main(["answer"])
    out = capsys.readouterr().out
    assert typed == [] and out.count("[x]") == 2
    picked = NUWBER if "2 [x] Nuwber" in out else SPOKEO
    assert states(person) == {NUWBER: "found", SPOKEO: "found"} | {picked: "approved"}
