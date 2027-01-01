"""Invented results: each source gives its file in tests/fixtures, and sends nothing."""

import json
import os
from datetime import date
from pathlib import Path

from eidolon import config
from eidolon.app import optouts, runner
from eidolon.core import people
from eidolon.core.details import Details
from eidolon.core.optout import numbers
from eidolon.core.pages import SeenPage
from eidolon.core.request import ScanRequest
from eidolon.core.state import ScanState
from eidolon.mcp import questions
from eidolon.pipeline import intake as first
from eidolon.pipeline import pictures
from eidolon.sources.base import Tool
from eidolon.sources.blackbird import Blackbird
from eidolon.sources.ghunt import Ghunt

FIXTURES = Path(__file__).parent / "fixtures"
#: a person who gave each value that a form can ask for
JANE = Details(
    name="Jane Quackenbush",
    middle_name="R",
    birth_date=f"{date.today().year - 41}-01-01",
    email="jane@example.com",
    phone="+15185550123",
    address="12 Oak St",
    city="Albany",
    state="NY",
    zip="12207",
)


ME = people.Consent(said="This is me")


def load_fixture(name):
    return json.loads((FIXTURES / f"{name}_response.json").read_text())


def remember(request: ScanRequest) -> people.Person:
    return people.remember(request, ME)


def tell(details: Details = JANE, person: str = "") -> people.Person:
    """The user filled in the form of ``start``."""
    return people.tell(people.Person(consent=ME, details=details), person)


def typed(details: Details = JANE, **changes: str) -> dict[str, str]:
    """What the user types into this form."""
    return questions.typed(people.Person(consent=ME, details=details)) | changes


def scan_without_leaks(request: ScanRequest) -> str:
    """The user said that each result of this scan is about another person."""
    state = scan_person(request)
    others = [value for x in state.leaks for value in optouts.values_of(x)]
    return decide(state.person, not_mine=others).person


def see(person: str, *pages: SeenPage) -> ScanState:
    """The agent recorded these pages."""
    return runner.add_pages(runner.state_of(person), [*pages])


def decide(person: str = "", mine=(), not_mine=()) -> ScanState:
    """The user said which results are about them."""
    return runner.decide(runner.state_of(person), [*mine], [*not_mine])


def shown(person: str = "") -> dict[str, int]:
    """How many pages on people-search sites are in each state."""
    return numbers(people.requests_of(runner.state_of(person)))


def intake(request: ScanRequest) -> ScanState:
    """The first state of a scan of this person."""
    return first.intake(remember(request))


def scan_person(request: ScanRequest) -> ScanState:
    return runner.scan_person(remember(request).id)


def _answer(source, inp):
    if source.name == "public_records":  # its vendors have the files
        return REAL[Tool, "run"](source, inp)
    return source.output_schema.model_validate(load_fixture(source.name))


_FAKE = {
    (Tool, "run"): _answer,
    (Blackbird, "available"): lambda source: True,
    (Ghunt, "available"): lambda source: True,
    (pictures, "_fetch"): lambda url: None,
}
REAL = {(owner, name): getattr(owner, name) for owner, name in _FAKE}


def install():
    os.environ |= dict.fromkeys(config.SOURCE_KEYS, "test")
    for (owner, name), fake in _FAKE.items():
        setattr(owner, name, fake)


if __name__ == "__main__":
    from eidolon.mcp.__main__ import main

    install()
    main()
