"""What the server asks the user itself, so that no agent can answer for them."""

from __future__ import annotations

import json
import shlex
from collections import Counter
from collections.abc import Callable, Collection, Sequence
from typing import Any, NamedTuple, get_args
from urllib.parse import urlsplit

from pydantic import BaseModel, Field, ValidationError, create_model

from eidolon.app.optouts import SiteResult
from eidolon.app.runner import state_of
from eidolon.core import people, repository
from eidolon.core.details import Details, field_of
from eidolon.core.pages import SeenPage
from eidolon.core.playbooks import Need, playbook_of, playbooks
from eidolon.core.request import problems
from eidolon.core.streets import hider, town
from eidolon.pipeline.leaks.common import listed
from eidolon.report.sanitize import sanitize_inline
from eidolon.utils import counted

Row = dict[str, Any]
Hide = Callable[[Any], Any]
#: the arguments that a client can send as a JSON text
_NESTED = ("page", "mine", "not_mine", "results")


class Yes(BaseModel):
    """The yes of the user is the answer, so the form has no field."""


class Question(NamedTuple):
    """Claude Code shows only three lines of a text, but each box of a form."""

    text: str
    form: type[BaseModel] = Yes


def parsed(name: str, arguments: dict[str, Any]) -> dict[str, Any]:
    """The arguments as the tool reads them: the user must see what it does."""
    out = dict(arguments)
    for key in _NESTED if name in (*_QUESTIONS, "record") else ():
        if isinstance(value := out.get(key), str) and value[:1] in ("[", "{"):
            out[key] = json.loads(value)
    return out


def question(name: str, arguments: dict[str, Any]) -> Question | None:
    """The question that a call needs."""
    if name not in _QUESTIONS:
        return None
    # a wrong person gives its error before the user gets a question
    person = people.named(str(arguments.get("person") or "")).id
    return _QUESTIONS[name](**arguments | {"person": person})


def answered(arguments: dict[str, Any], said: BaseModel) -> dict[str, Any]:
    """The arguments with only the values that the user left in the form."""
    left = {
        key: [x for n, x in enumerate(arguments[key]) if f"{n}" in ticked]
        for key, ticked in said
    }
    return arguments | left


#: what a run without the user can call: it searches and prepares
_SEARCHES = (
    *("get_plan", "get_steps", "next_step", "check_link"),
    *("add_page", "record", "status"),
)
ALONE = (
    "This run is without the user, so it only searches and prepares. Leave this step "
    "for the user, and go on with the next search."
)


def is_alone(name: str, arguments: dict[str, Any]) -> bool:
    """If a run without the user can do this call."""
    results = ("found", "not found", "gone", "broken", "needs user")
    said = [SiteResult.model_validate(x) for x in arguments.get("results", [])]
    searched = all(x.status in results for x in said)
    return name in _SEARCHES and searched and not question(name, arguments)


_NO_FORM = (
    "This client cannot show the question of eidolon to the user, so eidolon "
    "stopped this call."
)


def unasked(name: str, arguments: dict[str, Any]) -> str:
    """The error for a client that cannot show the question of a call."""
    if name in ("start", "scan", "scan_batch"):
        who = shlex.join(["eidolon", "start", *filter(None, [arguments["person"]])])
        return (
            f"{_NO_FORM} Ask the user to run `{who}` in a terminal. Then call "
            "next_step or scan. Never run it yourself."
        )
    person = people.hint(people.named(str(arguments.get("person") or "")).id)
    said = [*(arguments.get("mine") or []), *(arguments.get("not_mine") or [])]
    about_pages = any(playbook_of(urlsplit(x).hostname or "") for x in said)
    if name == "reveal_credentials":
        return _NO_FORM
    command, then = (
        ("fix", "get_plan")
        if name == "update_plan" and not about_pages
        else ("optout", "next_step")
    )
    return (
        f"{_NO_FORM} Ask the user to run `eidolon {command}{person}` in a terminal, "
        f"and to answer there. Then call {then}. Never run it yourself."
    )


def _boxes(title: str, about: str, options: dict[str, str], ticked: list[str]) -> Any:
    """A list with one box for each option."""
    items = {"anyOf": [{"const": key, "title": x} for key, x in options.items()]}
    more: dict[str, Any] = {"json_schema_extra": {"items": items}}
    return list[str], Field(default=ticked, title=title, description=about, **more)


def _box(title: str, about: str) -> Any:
    """One box for a yes, a no, or no answer."""

    def one_type(schema: dict[str, Any]) -> None:
        # a client refuses a field with two types
        del schema["anyOf"], schema["default"]
        schema["type"] = "boolean"

    more: dict[str, Any] = {"json_schema_extra": one_type}
    return bool | None, Field(default=None, title=title, description=about, **more)


def typed(one: people.Person) -> dict[str, str]:
    """What the user said about a person, as the texts of a form."""
    values = {name: getattr(one.details, name) for name in Details.model_fields}
    texts = {k: "; ".join(v) if isinstance(v, list) else v for k, v in values.items()}
    return {"consent": one.consent.said if one.consent else ""} | texts


def told(said: dict[str, str], seen: str = "") -> people.Person:
    """The person whom the user typed, or an error for the user. ``seen`` is a doubt
    that they saw, so a second time it is their answer."""
    given = dict(said)
    try:
        consent = people.Consent.model_validate({"said": given.pop("consent")})
        details = Details.model_validate(given)
    except ValidationError as exc:
        raise ValueError(problems(exc)) from None
    details.check()
    if details.doubt not in ("", seen):
        raise ValueError(details.doubt)
    return people.Person(consent=consent, details=details)


def _who(said: str) -> Any:
    """The line of a form for the consent."""
    options: dict[str, Any] = {"enum": [*get_args(people.Said)]}
    return str, Field(
        # without an answer, a client does not send the form
        default=said or ...,
        title="Who is this?",
        description="Eidolon works only for you, or for a person who agreed.",
        json_schema_extra=options,
    )


def about_consent(one: people.Person) -> Question:
    """Asked one time, if no form of ``start`` has the answer."""
    said = one.details
    each = [one.label, said.email, said.phone, said.username]
    who = sanitize_inline(", ".join(dict.fromkeys(filter(None, each))))
    return Question(f"Who is {who}?", create_model("Who", consent=_who("")))


#: Claude Code shows three lines of it
_PERSON = (
    "{} Give all that you know: no later step asks for it.\n"
    "Before your OK, a site gets only the name, the city and the state.\n"
    "Never write a password, an ID number or a card here."
)


def about_person(said: dict[str, str], known: str = "", problem: str = "") -> Question:
    """The form with all details that a playbook can need, and why it needs them.
    ``known`` is the label of a person who has a folder."""
    books = {x.site: x for x in playbooks().values()}.values()
    asks = Counter(x for b in books for x in {field_of(n) for n in b.needs})
    fields = {"consent": _who(said["consent"])}
    for name in Details.model_fields:
        why = f"{asks[name]} of {len(books)} sites ask for it." if asks[name] else ""
        fields[name] = _line_of(name, said[name], why)
    text = _PERSON.format(f"Is this right for {known}?" if known else "Who is it?")
    return Question(f"{problem}." if problem else text, create_model("Who", **fields))


def _line_of(name: str, value: str, why: str) -> Any:
    """One line of a form for a detail."""
    field = Details.model_fields[name]
    about = " ".join(filter(None, [why, field.description]))
    return str, Field(default=value, title=field.title, description=about)


#: what the user says about a page -> the line of the question
_PAGES = {
    "approve": "Ask to remove {}? Nobody can take it back.",
    "ask": "{} can be about another person. A yes is also the OK.",
    "gone": "A new search does not show {}.",
    "check": "The sites of {} found nobody. Correct a value first.",
}


def about_pages(
    one: people.Person, rows: list[Row], hide: Hide, look: dict[str, str]
) -> Question:
    """One question for all pages: which requests go out, which pages are theirs, and
    which pages are gone. ``look`` has the details that the user corrects first, and
    the reason. ``said_of`` reads the answer."""
    count = Counter("approve" if x["step"] == "add" else x["step"] for x in rows)
    text = "\n".join(
        x.format(counted(count[step], "page"))
        for step, x in _PAGES.items()
        if count[step]
    )
    asked = {f"{n}": row for n, row in enumerate(rows)}
    send = {n: x for n, x in asked.items() if x["step"] in ("approve", "add", "check")}
    gone = {n: x for n, x in asked.items() if x["step"] == "gone"}
    said, facts = typed(one), {n: hide(_facts(x)) for n, x in asked.items()}
    fields = {x: _line_of(x, said[x], look[x]) for x in said if x in look}
    gets = [what_sites_get(one, [x for x in rows if x["step"] != "gone"], look)]
    if send:
        # most pages show the same, so the question says it one time
        [(usual, _)] = Counter(facts[n] for n in send).most_common(1)
        gets.insert(0, f"A page without another text shows {usual}")
        # what the user left out before stays out until they tick it
        ticked = [n for n, x in send.items() if x["correct"] or not x["user"]]
        lines = {
            n: x["name"] + f": {facts[n]}" * (facts[n] != usual)
            for n, x in send.items()
        }
        fields["send"] = _boxes("Pages", "\n".join(gets), lines, ticked)
        gets = []
    if gone:
        lines = {n: f"{x['name']}: {facts[n]}" for n, x in gone.items()}
        about = "Untick a page that you still see"
        fields["gone"] = _boxes("Gone", about, lines, list(gone))
    for n, x in asked.items():
        if x["step"] == "ask":
            # the first field has the values
            link = sanitize_inline(hide(x["page"]))
            about = "\n".join([f"{x['name']}: {facts[n]}", link, *gets])
            gets = []
            fields[f"page_{n}"] = _box(f"Is this {you(one)}?", about)
    label = sanitize_inline(one.label)
    return Question(f"{label}: {text}", create_model("Pages", **fields))


def you(one: people.Person) -> str:
    """The word for the person in a question to the user."""
    return sanitize_inline(one.details.name or one.label) if one.helper else "you"


def what_sites_get(
    one: people.Person, rows: list[Row], look: Collection[str] = ()
) -> str:
    """Each value one time, and the sites that get it. ``look`` has the details that the
    user corrects in the same form."""
    said, every = one.details, {x["name"]: x for x in rows}
    basic = ", ".join(filter(None, [said.name, said.city, said.state]))
    lines = [
        "Look at each value: with a wrong one, a site finds nobody.",
        f"{basic}: each site can get this, and the link of the page",
    ]
    groups: dict[tuple[str, ...], list[str]] = {}
    for need in get_args(Need):
        names = [name for name, x in every.items() if need in x["needs"]]
        value = "as above" if field_of(need) in look else said.value(need)
        if names and value and need not in ("name", "city", "state"):
            field = Details.model_fields.get(need.replace(" ", "_"))
            title = field.title if field else need.capitalize()
            groups.setdefault((*names,), []).append(f"{title}: {value}")
    for sites, values in groups.items():
        lines.append(f"{'; '.join(values)} (for {_sites(sites, [*every])})")
    if one.helper:
        own = "as above" if "helper_name" in look else said.helper_name
        lines.append(f"Who sends it: {own}, {said.helper_email}".rstrip(", "))
    letters = [f"{k} ({x['write_to']})" for k, x in every.items() if x.get("request")]
    if letters:
        lines.append(f"By email, without a form: {listed(letters)}")
    return "\n".join(lines)


def _sites(names: Sequence[str], every: list[str]) -> str:
    """The sites that get a value, or the others, if they are fewer."""
    others = [x for x in every if x not in names]
    if len(names) == 1 or len(others) >= len(names):
        return listed(names)
    return f"all but {listed(others)}" if others else "all"


def said_of(rows: list[Row], said: BaseModel) -> dict[tuple[str, str], bool | None]:
    """(the step of a page, the page) -> yes, no or nothing"""
    lists = [value for _, value in said if isinstance(value, list)]
    ticked = {key for keys in lists for key in keys}
    return {
        (row["step"], row["page"]): (
            getattr(said, f"page_{n}") if row["step"] == "ask" else f"{n}" in ticked
        )
        for n, row in enumerate(rows)
    }


def _facts(row: Row) -> str:
    """Jane Doe, 41, Albany, NY"""
    shows = row.get("shows") or {}
    places = [town(x) for x in shows.get("addresses", [])[:1]]
    facts = filter(None, [shows.get("name"), shows.get("age"), *places])
    return sanitize_inline(", ".join(facts)) or "no name"


def _decisions(
    person: str, mine: Any = None, not_mine: Any = None, **_: Any
) -> Question | None:
    hide = hider(state_of(person))
    said = {
        "mine": ("About you", mine),
        "not_mine": ("About another person", not_mine),
    }
    fields = {}
    for name, (title, values) in said.items():
        if values:
            shown = {f"{n}": sanitize_inline(x) for n, x in enumerate(hide([*values]))}
            fields[name] = _boxes(title, "Untick what is wrong", shown, list(shown))
    if not fields:
        return None
    return Question("Is this correct?", create_model("Said", **fields))


def _page(page: Any, link_from_user: bool = False, **_: Any) -> Question | None:
    seen = SeenPage.model_validate(page)
    if seen.gone and not seen.site:
        return Question(f"Is this page gone?\n{sanitize_inline(seen.url)}")
    if link_from_user:
        return Question(f"Did you give this link?\n{sanitize_inline(seen.url)}")
    return None


def _passwords(person: str, **_: Any) -> Question:
    repository.load(person)
    return Question(
        "Show your leaked passwords in this chat? The AI service then gets them too."
    )


_QUESTIONS: dict[str, Callable[..., Question | None]] = {
    "update_plan": _decisions,
    "add_page": _page,
    "reveal_credentials": _passwords,
}
