"""What the server asks the user itself, so that no agent can answer for them."""

from __future__ import annotations

import json
from collections import Counter
from collections.abc import Callable
from typing import Any, NamedTuple, get_args
from urllib.parse import urlsplit

from pydantic import BaseModel, Field, create_model

from eidolon.app.optouts import SiteResult
from eidolon.app.runner import plan_of
from eidolon.core import repository
from eidolon.core.pages import SeenPage
from eidolon.core.playbooks import Need, playbook_of
from eidolon.core.streets import hider, town
from eidolon.report.sanitize import sanitize_inline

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
    if name not in _QUESTIONS or not (scan_id := arguments.get("scan_id")):
        return None
    # a wrong scan gives its error before the user gets a question
    repository.load(str(scan_id))
    rest = {k: v for k, v in arguments.items() if k != "scan_id"}
    return _QUESTIONS[name](str(scan_id), **rest)


def answered(arguments: dict[str, Any], said: BaseModel) -> dict[str, Any]:
    """The arguments with only the values that the user left in the form."""
    left = {
        key: [x for n, x in enumerate(arguments[key]) if f"{n}" in ticked]
        for key, ticked in said
    }
    return arguments | left


#: what a run without the user can call: it searches and prepares
_SEARCHES = (
    *("list_scans", "get_plan", "get_steps", "next_step", "get_playbook"),
    *("check_link", "add_page", "record", "status"),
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


def unasked(name: str, arguments: dict[str, Any]) -> str:
    """The error for a client that cannot show the question of a call."""
    scan_id = arguments["scan_id"]
    said = [*(arguments.get("mine") or []), *(arguments.get("not_mine") or [])]
    about_pages = any(playbook_of(urlsplit(x).hostname or "") for x in said)
    error = (
        "This client cannot show the question of eidolon to the user, so eidolon "
        "stopped this call."
    )
    if name == "reveal_credentials":
        return error
    command, then = (
        ("fix", "get_plan")
        if name == "update_plan" and not about_pages
        else ("optout", "next_step")
    )
    return (
        f"{error} Ask the user to run `eidolon {command} {scan_id}` in a terminal, and "
        f"to answer there. Then call {then}. Never run it yourself."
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


#: what the user says about a page -> the line of the question
_PAGES = {
    "approve": "Ask these sites to remove your pages ({})? Nobody can take it back.",
    "ask": "Some pages can be about another person ({}). A yes is also the OK.",
    "gone": "A new search does not show some of your pages ({}).",
    "check": "Some sites found nobody with your values ({}). Correct a value first.",
}


def about_pages(rows: list[Row], hide: Hide) -> Question:
    """One question for all pages: which requests go out, which pages are theirs, and
    which pages are gone. ``said_of`` reads the answer."""
    count = Counter(row["step"] for row in rows)
    text = "\n".join(x.format(count[step]) for step, x in _PAGES.items() if count[step])
    asked = {f"{n}": row for n, row in enumerate(rows)}
    send = {n: x for n, x in asked.items() if x["step"] in ("approve", "check")}
    gone = {n: x for n, x in asked.items() if x["step"] == "gone"}
    fields = {}
    if send:
        about = f"What each site gets:\n{_gets(list(send.values()))}"
        # what the user left out before stays out until they tick it
        ticked = [n for n, x in send.items() if not x["user"]]
        lines = {n: hide(_line(x)) for n, x in send.items()}
        fields["send"] = _boxes("Send", about, lines, ticked)
    if gone:
        lines = {n: hide(_line(x)) for n, x in gone.items()}
        about = "Untick a page that you still see"
        fields["gone"] = _boxes("Gone", about, lines, list(gone))
    for n, x in asked.items():
        if x["step"] == "ask":
            facts = [hide(_line(x)), sanitize_inline(hide(x["page"])), _gets([x])]
            fields[f"page_{n}"] = _box("Is this you?", "\n".join(facts))
    return Question(text, create_model("Pages", **fields))


def _gets(rows: list[Row]) -> str:
    """The sites, and the fields that each one gets."""
    groups: dict[str, list[str]] = {}
    for row in rows:
        fields = [x for x in get_args(Need) if x in row["needs"]]
        name = f"{row['name']} ({row['write_to']})" if row["write_to"] else row["name"]
        groups.setdefault(", ".join(fields), []).append(name)
    return "\n".join(
        f"{', '.join(dict.fromkeys(groups[fields]))}: {fields}"
        for fields in sorted(groups, key=len, reverse=True)
    )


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


def _line(row: Row) -> str:
    """Spokeo: Jane Doe, 41, Albany, NY"""
    shows = row.get("shows") or {}
    places = [town(x) for x in shows.get("addresses", [])[:1]]
    facts = filter(None, [shows.get("name"), shows.get("age"), *places])
    return sanitize_inline(f"{row['name']}: {', '.join(facts)}")


def _decisions(
    scan_id: str, mine: Any = None, not_mine: Any = None, **_: Any
) -> Question | None:
    hide = hider(plan_of(scan_id))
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


def _page(
    _: str, page: Any, link_from_user: bool = False, **__: Any
) -> Question | None:
    seen = SeenPage.model_validate(page)
    if seen.gone and not seen.site:
        return Question(f"Is this page gone?\n{sanitize_inline(seen.url)}")
    if link_from_user:
        return Question(f"Did you give this link?\n{sanitize_inline(seen.url)}")
    return None


def _passwords(_: str, **__: Any) -> Question:
    return Question(
        "Show your leaked passwords in this chat? The AI service then gets them too."
    )


_QUESTIONS: dict[str, Callable[..., Question | None]] = {
    "update_plan": _decisions,
    "add_page": _page,
    "reveal_credentials": _passwords,
}
