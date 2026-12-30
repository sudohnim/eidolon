"""Compare the names of people."""

from __future__ import annotations

import re
import unicodedata
from functools import cache
from typing import cast

from eidolon.utils import load_data


def fold(text: str) -> str:
    """The text without accents, as US registers write a name."""
    text = text.translate(str.maketrans("đĐłŁøØ’", "dDlLoO'"))
    parts = unicodedata.normalize("NFKD", text)
    return "".join(c for c in parts if not unicodedata.combining(c))


@cache
def given_names(first: str) -> list[str]:
    """The first name, then its short and long forms: mike, michael, mikey."""
    first = fold(first).lower()
    groups = [g for g in cast(list, load_data("nicknames.json")) if first in g]
    return list(dict.fromkeys([first, *(name for g in groups for name in g)]))


def name_words(text: str) -> list[str]:
    return re.findall(r"[a-z0-9]+", fold(text).lower().replace("'", ""))


#: mailboxes of a team, not of a person
_ROLES = frozenset(
    "abuse accounts admin administrator billing careers contact enquiries finance "
    "hello help helpdesk hostmaster hr info inquiries it jobs legal mail marketing "
    "media news newsletter noreply no-reply office orders postmaster press privacy "
    "root sales security service support team webmaster".split()
)


def guess_username(kind: str, value: str) -> str:
    """The username that a person with this email address or name can have."""
    if kind == "email":
        local = value.split("@")[0].split("+")[0]
        return "" if local.lower() in _ROLES else local
    return "".join(name_words(value)) if kind == "name" else ""


def same_person(name: str, listed: str) -> bool:
    """First name before last name, as whole words; middle names can differ and
    the first name can be a short form."""
    wanted, words = name_words(name), name_words(listed)
    if len(wanted) < 2:
        return False
    return any(
        first in words and wanted[-1] in words[words.index(first) + 1 :]
        for first in given_names(wanted[0])
    )


#: a word after the first name that is not a middle name
NO_MIDDLE = frozenset(
    "jr sr ii iii iv tr trs trust trustee trustees estate est heirs etal et etux "
    "living revocable family life rev md phd esq".split()
)


def other_middle(name: str, listed: str) -> bool:
    """Whether the entry shows a middle name that is not the one of the target."""
    if len(words := name_words(name)) < 3:
        return False
    first, *middle, last = words
    for part in re.split(r"[&/]|\band\b", listed, flags=re.I):
        shown = name_words(part)
        at = next((shown.index(g) for g in given_names(first) if g in shown), None)
        after = shown[at + 1 :][:1] if at is not None else []
        if after and after[0] != last and after[0] not in NO_MIDDLE:
            short, long = sorted((after[0], middle[0]), key=len)
            return not long.startswith(short)
    return False
