"""The talks with the user. The server and the terminal ask the same questions."""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from typing import Any

from pydantic import BaseModel

from eidolon.app import optouts
from eidolon.app.runner import decide, state_of
from eidolon.core import people
from eidolon.core.state import ScanState
from eidolon.core.streets import hider
from eidolon.mcp import questions

#: shows a question for a tool with its arguments, and gives the answer or raises
Ask = Callable[[questions.Question, str, dict[str, Any]], Awaitable[BaseModel]]


async def _told(ask: Ask, said: dict[str, str], seen: str = "") -> people.Person:
    """The person whom the user typed. A wrong value gives them the form again."""
    while True:
        try:
            return questions.told(said, seen)
        except ValueError as exc:
            seen = str(exc)
        question = questions.about_person(said, problem=seen)
        said = (await ask(question, "start", {"person": ""})).model_dump()


async def consent(ask: Ask, one: people.Person, tool: str) -> people.Consent:
    """What the user said about a person. eidolon asks only one time."""
    if one.consent:
        return one.consent
    who = {"person": one.id or one.label}
    said = await ask(questions.about_consent(one), tool, who)
    return people.Consent.model_validate({"said": said.model_dump()["consent"]})


async def start(ask: Ask, person: str = "") -> people.Person:
    """One form with all details of a new person, or of a known one."""
    one = people.meant(person)
    label = one.label if one.id else ""
    question = questions.about_person(questions.typed(one), label)
    said = (await ask(question, "start", {"person": person})).model_dump()
    return people.tell(await _told(ask, said), one.id)


async def approve(ask: Ask, person: str = "", again: bool = False) -> ScanState:
    """One question for all pages and leaks that wait for the user. With ``again``,
    the user corrects the answers that they gave."""
    state = state_of(person)
    one = people.load(state.person)
    people.allow(one.id, await consent(ask, one, "approve"))
    known = people.load(one.id)
    if again:
        return await _correct(ask, state, known)
    rows, typed = optouts.to_answer(state), questions.typed(known)
    look = optouts.to_correct(state, rows)
    question = questions.about_pages(known, rows, hider(state), look)
    said = await ask(question, "approve", {"person": state.person})
    new = typed | {name: getattr(said, name) for name in look}
    told = await _told(ask, new, known.details.doubt) if new != typed else None
    return optouts.answer(state, questions.said_of(rows, said), told)


async def _correct(ask: Ask, state: ScanState, one: people.Person) -> ScanState:
    """The user looks at the pages that have an answer, and changes a wrong one."""
    was = optouts.answers(state)
    question = questions.about_answers(one, was, hider(state))
    said = await ask(question, "approve", {"person": state.person, "again": True})
    now = {x: f"{n}" in getattr(said, "yours") for n, x in enumerate(was)}
    mine = [x for x in was if now[x] and not was[x]]
    not_mine = [x for x in was if was[x] and not now[x]]
    return decide(state, mine, not_mine) if mine or not_mine else state
