"""The details of a person by their names, such as {{3f1196e3.email}}.

The model types the name, and eidolon-browser puts in the value. In each answer of the
browser, the value becomes its name again.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable
from datetime import date
from typing import Any

from eidolon.core.details import Details
from eidolon.core.people import Person
from eidolon.core.places import STATES, state_code
from eidolon.core.streets import TYPES

NAME = re.compile(r"\{\{(\w+)\.(\w+)\}\}")
#: what the search of a site gets before the OK of the user
SEARCH = ("name", "first_name", "last_name", "city", "state")
#: one need of a form can be several fields
_PARTS = {
    "name": ("name", "first_name", "last_name"),
    "birth date": ("birth_date", "birth_month", "birth_day", "birth_year"),
    "helper name": ("helper_name", "helper_first_name", "helper_last_name"),
}
#: the signs between two words, also as a link writes them
_GAP = r"(?:%[0-9A-Fa-f]{2}|[\W_])"
_START, _END = r"(?:(?<!\w)|(?<=%[0-9A-Fa-f]{2}))", r"(?!\w)"


def parts(needs: Iterable[str]) -> list[str]:
    """The fields of the needs of a playbook."""
    return [x for need in needs for x in _PARTS.get(need, (need.replace(" ", "_"),))]


def forms(details: Details) -> dict[str, list[str]]:
    """field -> each way to write its value. A text gets the first one."""
    out = {}
    for field in ("email", "address", "city", "zip", "age", "helper_email"):
        out[field] = [getattr(details, field)]
    out["other_names"] = ["; ".join(details.other_names)]
    for prefix in ("", "helper_"):
        name = getattr(details, f"{prefix}name")
        first, _, last = name.partition(" ")
        out[f"{prefix}name"] = [name]
        out |= {f"{prefix}first_name": [first], f"{prefix}last_name": [last]}
    code = state_code(details.state)
    full = [x.title() for x, short in STATES.items() if short == code]
    out["state"] = [details.state, *full]
    digits = details.phone.removeprefix("+1")
    out["phone"] = [digits, details.phone]
    if len(digits) == 10:
        a, b, c = digits[:3], digits[3:6], digits[6:]
        out["phone"] += [f"({a}) {b}-{c}", f"{a}-{b}-{c}"]
    if details.age:
        out |= _birth(date.fromisoformat(details.birth_date))
    return {k: every for k, v in out.items() if (every := [x for x in v if x])}


def _birth(day: date) -> dict[str, list[str]]:
    return {
        # a field for a date takes only the second one
        "birth_date": [f"{day:%m/%d/%Y}", f"{day}"],
        "birth_month": [f"{day:%m}", f"{day.month}", f"{day:%B}", f"{day:%b}"],
        "birth_day": [f"{day:%d}", f"{day.day}"],
        "birth_year": [f"{day.year}"],
    }


def names(person: Person, needs: Iterable[str]) -> list[str]:
    """What the model types for these needs, if the person has a value."""
    known = forms(person.details)
    found = [x for x in parts(needs) if x in known]
    return [f"{{{{{person.id}.{x}}}}}" for x in dict.fromkeys(found)]


def _patterns(details: Details) -> dict[str, str]:
    """What nobody has to read in an answer: field -> each way to write it."""
    out = {}
    for field in ("email", "helper_email"):
        if value := getattr(details, field):
            out[field] = f"{_GAP}{{1,3}}".join(re.findall(r"[^\W_]+", value))
    if words := re.findall(r"[^\W_]+", details.address):
        ends = rf"(?:{_GAP}{{1,3}}(?:{TYPES}))?"
        if len(words) > 2 and re.fullmatch(TYPES, words[-1], re.I):
            words.pop()
        out["address"] = f"{_GAP}{{1,3}}".join(words) + ends
    if digits := re.sub(r"\D", "", details.phone.removeprefix("+1")):
        code = rf"(?:(?:\+|%2B)?1{_GAP}{{0,3}})?" if len(digits) == 10 else ""
        out["phone"] = rf"(?:\(|%28)?{code}(?:\(|%28)?" + f"{_GAP}{{0,3}}".join(digits)
    if details.age:
        day = date.fromisoformat(details.birth_date)
        month = rf"(?:0?{day.month}|{day:%B}|{day:%b})"
        gap, number = f"{_GAP}{{1,3}}", f"0?{day.day}(?:st|nd|rd|th)?"
        out["birth_date"] = (
            rf"(?:{month}{gap}{number}{gap}{day.year}"
            rf"|{number}{gap}{month}{gap}{day.year}"
            rf"|{day.year}{gap}{month}{gap}{number})"
        )
    return out


def hider(people: Iterable[Person]) -> Callable[[Any], Any]:
    """A function that puts the names in place of the values, in a tree of texts."""
    known = [
        (re.compile(_START + pattern + _END, re.I), f"{{{{{one.id}.{field}}}}}")
        for one in people
        for field, pattern in _patterns(one.details).items()
    ]

    def hide(text: str) -> str:
        for pattern, name in known:
            text = pattern.sub(name, text)
        return text

    return lambda node: _each(node, hide)


def _each(node: Any, use: Callable[[str], str]) -> Any:
    if isinstance(node, str):
        return use(node)
    if isinstance(node, list):
        return [_each(x, use) for x in node]
    if isinstance(node, dict):
        return {k: _each(v, use) for k, v in node.items()}
    return node


def fill(person: Person, node: Any) -> Any:
    """The values in place of the names of one person. Another name stays."""
    known = forms(person.details)

    def value(found: re.Match[str]) -> str:
        ours = found[1] == person.id and found[2] in known
        return known[found[2]][0] if ours else found[0]

    return _each(node, lambda text: NAME.sub(value, text))
