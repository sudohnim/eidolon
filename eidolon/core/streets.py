"""No report and no tool shows a street: only the city, the state and a mark.

The person who asks can have the email of one person and the name of another. The mark
names an address in an answer. Who types a street learns only if it matches.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterator
from typing import Any
from urllib.parse import unquote_plus, urlsplit

from eidolon.core.names import name_words
from eidolon.core.places import STATES
from eidolon.core.repository import private_mark
from eidolon.core.state import ScanState

_TYPES = (
    "street|st|avenue|ave|road|rd|boulevard|blvd|drive|dr|lane|ln|court|ct|place|pl|"
    "way|terrace|ter|parkway|pkwy|highway|hwy|circle|cir|square|sq|trail|trl"
)
_STREET = re.compile(rf"\w\s+(?:{_TYPES})\b|\bp\.? ?o\.? box\b", re.I)
#: a street in the text of a page: "12-34 31st Ave Apt 2", but not "3 on the way"
_IN_TEXT = re.compile(
    r"\b\d{1,6}(?:-\d+)?\s+(?:[A-Z0-9][\w'.]*\s+){1,4}"
    rf"(?:{'|'.join(f'{t.title()}|{t.upper()}' for t in _TYPES.split('|'))})\b\.?"
    r"(?:,?\s*(?:(?:Apt|APT|Unit|UNIT|Suite|STE|Ste)\b\.?|#)\s*\w+)?"
)
_MARK = re.compile(r"\(address ([0-9a-f]{6})\)\s*$")
_LINK = re.compile(r"https?://[^\s)>\]\"]+")
#: "12 Oak", but not an email address or an IP address
_HOUSE = re.compile(r"\b\d\S*\s+\S*[a-z]", re.I)
_COUNTRY = re.compile(r"[\s,]+(?:USA?|United States)\s*$", re.I)


def _split(address: str) -> tuple[list[str], str]:
    """The parts before the state, and the code of the state."""
    text = _COUNTRY.sub("", address)
    text = re.sub(r"[\s,]+\d{5}(?:-?\d{4})?\s*$", "", text)
    found = re.search(r"[\s,]+([A-Za-z]{2})\s*$", text)
    code = found[1].lower() if found else ""
    if found and code in STATES.values():
        text = text[: found.start()]
    else:
        code = ""
    return [p for x in re.split(r"[,\n]", text) if (p := x.strip())], code.upper()


def is_street(text: str) -> bool:
    parts, code = _split(text)
    if code and len(parts) == 1 and not re.search(r"\d", parts[0]):
        return False  # a town, such as "Federal Way, WA"
    return any(_HOUSE.search(p) or _STREET.search(p) for p in parts)


def home(address: str) -> tuple[str, str, str] | None:
    """(house number, first word of the street, zip code or city)."""
    street, _, rest = address.partition(",")
    found = re.match(r"\s*(\d+(?:-\d+)?[a-z]?)\s+(.+)", street, re.I)
    words = name_words(found[2]) if found else []
    first = next(
        (w for w in words if not re.fullmatch("[nsew]|north|south|east|west", w)), ""
    )
    zips = re.findall(r"\b\d{5}\b", rest)
    where = zips[-1] if zips else " ".join(name_words(rest.split(",")[0]))
    if not (found and first and where):
        return None
    return found[1].replace("-", "").lower(), first, where


def town(address: str) -> str:
    parts, code = _split(address)
    city = parts[-1] if len(parts) > 1 else ""
    if re.search(r"\d", city) or _STREET.search(city):
        city = ""
    return ", ".join(filter(None, [city.title(), code])) or "Unknown place"


def _numbers(address: str) -> tuple[str, list[str]]:
    """The first word of the street, and the numbers without a zip code of 9 digits."""
    text = re.sub(r"\b(\d{5})-?\d{4}\s*(?=$|,)", r"\1", address.lower())
    text = re.sub(r"^\s*(\d+)-(\d+)\b", r"\1\2", text)
    word = re.search(r"\b[a-z]{2,}\b", text)
    return word[0] if word else "", re.findall(r"\d+", text)


def _mark(address: str) -> str:
    word, numbers = _numbers(address)
    return private_mark(" ".join([word, *numbers, town(address)]))[:6]


def label(address: str) -> str:
    """Astoria, NY (address 3f9c2a)"""
    return f"{town(address)} (address {_mark(address)})"


def _found(node: Any, field: str = "") -> Iterator[str]:
    if isinstance(node, dict):
        for key, value in node.items():
            yield from _found(value, key)
    elif isinstance(node, list):
        for value in node:
            yield from _found(value, field)
    elif (
        isinstance(node, str) and field in ("address", "addresses") and is_street(node)
    ):
        yield node


def streets(state: ScanState) -> list[str]:
    """Each street address in the results, also in those that the user rejected."""
    every = [*state.findings, *state.rejected]
    every += state.found.findings if state.found else []
    return list(dict.fromkeys(a for f in every for a in _found(f.model_dump())))


def _pattern(text: str) -> str:
    """The same words with other signs between them, as in a key or a title."""
    return r"(?<!\w)" + r"[\W_]{1,3}".join(re.findall(r"\w+", text)) + r"(?!\w)"


def _words(text: str) -> str:
    return " ".join(re.findall(r"[^\W_]+", text.lower()))


def hider(state: ScanState) -> Callable[[Any], Any]:
    """A function that takes each street out of a text, or out of a tree of texts."""
    labels: dict[str, str] = {}
    for address in streets(state):
        parts = [p for p in _split(address)[0] if is_street(p)]
        for text in (address, _COUNTRY.sub("", address), *parts):
            labels.setdefault(_words(text), label(address))
    longest = sorted(labels, key=len, reverse=True)
    known = re.compile("|".join(map(_pattern, longest)) or r"(?!)", re.I)

    def clean(text: str) -> str:
        text = known.sub(lambda m: labels[_words(m[0])], text)
        return _IN_TEXT.sub("(street hidden)", text)

    def link(match: re.Match[str]) -> str:
        """Without its street a link opens nothing, so only the site stays."""
        plain = re.sub(r"[-_+/]+", " ", unquote_plus(match[0]))
        if known.search(plain) or _IN_TEXT.search(plain):
            return f"https://{urlsplit(match[0]).hostname}"
        return match[0]

    def text_of(text: str) -> str:
        out, end = "", 0
        for found in _LINK.finditer(text):
            out += clean(text[end : found.start()]) + link(found)
            end = found.end()
        return out + clean(text[end:])

    def hide(node: Any) -> Any:
        if isinstance(node, str):
            return text_of(node)
        if isinstance(node, list):
            return [hide(x) for x in node]
        if isinstance(node, dict):
            return {hide(k): hide(v) for k, v in node.items()}
        return node

    return hide


def resolve(state: ScanState, value: str) -> list[str]:
    """The addresses in the results that an answer means: a mark, or a street that the
    user typed. Another answer stays as it is."""
    if mark := _MARK.search(value):
        return [a for a in streets(state) if _mark(a) == mark[1]]
    if "://" in value or not is_street(value):
        return [value]
    return [a for a in streets(state) if _same(value, a)]


def _same(typed: str, address: str) -> bool:
    (word, numbers), (word2, numbers2) = _numbers(typed), _numbers(address)
    (parts, code), (parts2, code2) = _split(typed), _split(address)
    if word != word2 or (code and code2 and code != code2):
        return False
    if len(parts) > 1 and len(parts2) > 1 and _words(parts[-1]) != _words(parts2[-1]):
        return False
    # a person can type the street without the zip code
    zipped = re.search(r"[\s,]\d{5}(-?\d{4})?\s*$", _COUNTRY.sub("", address))
    return numbers in (numbers2, numbers2[:-1] if zipped else numbers2)
