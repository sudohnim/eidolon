"""One email to each company that sells data and shows no page of a person.

The box for it is off. The AI client sends the emails from the mailbox of the user.
"""

from __future__ import annotations

from collections import Counter
from datetime import date
from typing import Any

from eidolon.core.people import Letter, Person
from eidolon.core.places import state_code
from eidolon.pipeline.leaks.brokers import deletion_request
from eidolon.utils import load_data

FILE = "companies.json"
#: how many emails one step gives, and how many can go in one day
ONE_STEP, ONE_DAY = 25, 100


def _companies() -> list[dict[str, str]]:
    """Some companies share one address, and it gets one email."""
    return [*{x["email"]: x for x in load_data(FILE)["companies"]}.values()]


def problem(one: Person) -> str:
    """Why no email can go, or "" if nothing stops them."""
    said = one.details
    if not one.consent or one.consent.said != "This is me":
        return "only for yourself"
    if state_code(said.state) == "ca":
        return "one request to the state of California reaches them"
    if not state_code(said.state) or not said.name or not said.email:
        return "they need the name, the email address and the state"
    if said.reads_mail != "Yes":
        return "your AI app cannot use the mailbox"
    return ""


def _left(one: Person) -> list[dict[str, str]]:
    if one.details.letters != "Yes" or problem(one):
        return []
    return [x for x in _companies() if x["email"] not in one.letters]


def _approved(one: Person) -> bool:
    return one.letters_ok == load_data(FILE)["day"]


def question(one: Person) -> list[dict[str, Any]]:
    """What the user sees before the first email: a new table needs a new OK."""
    if _approved(one) or not (left := _left(one)):
        return []
    count, text = len(left), letter(one)
    row = {"step": "letters", "page": "letters", "name": "", "count": count}
    return [row | {"letter": text, "file": f"eidolon/data/{FILE}"}]


def due(one: Person) -> list[dict[str, str]]:
    """The companies that get an email now."""
    if not _approved(one):
        return []
    today = sum(x.on == date.today() for x in one.letters.values())
    return _left(one)[: max(0, min(ONE_STEP, ONE_DAY - today))]


def letter(one: Person) -> str:
    """The email, the same for each company. The sender is the email address."""
    place = one.details.state
    text = deletion_request(place, "", needs=["name", "state"]).split("\n", 1)[1]
    return text.replace("{name}", one.details.name).replace("{state}", place)


def decide(one: Person, yes: bool | None) -> None:
    """Keep the OK. Without a yes, the box goes off."""
    if yes:
        one.letters_ok = load_data(FILE)["day"]
    else:
        one.details = one.details.model_copy(update={"letters": "No"})


def record(one: Person, site: str, status: str) -> bool:
    """Keep what happened with one email. False if ``site`` gets none."""
    found = next((x for x in _left(one) if x["domain"] == site), None)
    if not found or not _approved(one):
        return False
    if status == "needs user":
        decide(one, None)
    elif status in ("sent", "refused"):
        one.letters[found["email"]] = Letter.model_validate({"status": status})
    else:
        raise ValueError(f"{site} gets an email: record sent, refused or needs user")
    return True


def progress(one: Person) -> str:
    """One line for the page of the user."""
    said = Counter(x.status for x in one.letters.values())
    parts = [f"{n} {status}" for status, n in said.items()]
    if one.details.letters == "Yes":
        why = problem(one)
        parts.append(f"not possible: {why}" if why else f"{len(_left(one))} left")
    return ", ".join(parts)
