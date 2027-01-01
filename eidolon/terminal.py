"""The questions of Eidolon in a terminal, one line for each field of a form."""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, ValidationError
from pydantic.fields import FieldInfo

from eidolon.core.details import Details
from eidolon.core.request import problems
from eidolon.mcp.questions import Question


def _read(prompt: str) -> str:
    try:
        return input(f"  {prompt}: ").strip()
    except (EOFError, KeyboardInterrupt):
        print()
        raise ValueError("there was no answer, so nothing changed") from None


def yes(question: str) -> bool:
    while True:
        said = _read(f"{question} [y]es [n]o").lower()[:1]
        if said and said in "yn":
            return said == "y"


async def ask(question: Question, *_: object) -> BaseModel:
    """The answer of the user to all fields, after their last yes."""
    print(f"\n{question.text}\nCtrl-C stops, and then nothing changes.")
    fields = question.form.model_fields
    said = {name: _field(name, field) for name, field in fields.items()}
    print()
    # who a person is needs no second question
    if [*said] != ["consent"] and not yes("Is this right?"):
        raise ValueError("you did not say yes, so nothing changed")
    return question.form.model_validate(said)


def _field(name: str, field: FieldInfo) -> Any:
    title = f"{field.title}" + "." * (not f"{field.title}".endswith("?"))
    print(f"\n{title} {field.description}")
    more: Any = field.json_schema_extra or {}
    if callable(more):
        return _box()
    if items := more.get("items"):
        options = {x["const"]: x["title"] for x in items["anyOf"]}
        return _boxes(options, field.default)
    if choices := more.get("enum"):
        return _choice([f"{x}" for x in choices], field.default)
    return _text(name, field.default)


def _box() -> bool | None:
    while True:
        said = _read("[y]es  [n]o  [l]ater").lower()[:1]
        if said and said in "ynl":
            return {"y": True, "n": False}.get(said)


def _boxes(options: dict[str, str], ticked: list[str]) -> list[str]:
    """The numbers that the user gives replace all ticks."""
    keys = [*options]
    for number, (key, text) in enumerate(options.items(), 1):
        print(f"  {number:>3} [{'x' if key in ticked else ' '}] {text}")
    while True:
        said = _read("Enter keeps this, numbers tick only those, 0 ticks nothing")
        numbers = said.replace(",", " ").split()
        if not numbers:
            return ticked
        if numbers == ["0"]:
            return []
        if all(x.isdecimal() and 1 <= int(x) <= len(keys) for x in numbers):
            return [keys[int(x) - 1] for x in numbers]


def _choice(options: list[str], old: Any) -> str:
    for number, text in enumerate(options, 1):
        print(f"  {number:>3} {text}")
    now = f" [{options.index(old) + 1}]" if old in options else ""
    while True:
        said = _read(f"Number{now}")
        if not said and now:
            return f"{old}"
        if said.isdecimal() and 1 <= int(said) <= len(options):
            return options[int(said) - 1]


def _text(name: str, old: str) -> str:
    """The value that the user types, or the old one. A wrong value comes again."""
    while True:
        said = (
            _read(f"[{old}] Enter keeps it, - removes it" if old else "Enter skips it")
            or old
        )
        said = "" if said == "-" else said
        try:
            Details.model_validate({name: said})
            return said
        except ValidationError as exc:
            print(f"  {problems(exc)}")
